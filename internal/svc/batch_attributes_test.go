package svc_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/pkg/reqctx"
)

type legacyAttrs struct {
	repo.AttributeStore
	reads int
}

func (s *legacyAttrs) GetAttributes(ctx context.Context, tenant string, kind domain.EntityType, id string) (domain.AttributeSet, error) {
	s.reads++
	return s.AttributeStore.GetAttributes(ctx, tenant, kind, id)
}

type bulkAttrs struct {
	*legacyAttrs
	groups [][]string
	err    error
}

func (s *bulkAttrs) GetAttributesBatch(ctx context.Context, tenant string, kind domain.EntityType, ids []string) (map[string]domain.AttributeSet, error) {
	s.groups = append(s.groups, ids)
	if s.err != nil {
		return nil, s.err
	}
	store, ok := s.AttributeStore.(repo.BatchAttributeStore)
	if !ok {
		return nil, errors.New("missing batch store")
	}
	return store.GetAttributesBatch(ctx, tenant, kind, ids)
}

func TestBatchAttributeReadPlan(t *testing.T) {
	ctx := t.Context()
	e, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, e.ABAC().AddPolicy(abac.Policy{ID: "owner", Effect: abac.EffectAllow, Expression: `"owner" in resource && resource.owner == subject.id`}))
	mem := repo.NewMemoryAttributeStore()
	_, err = mem.UpsertAttributes(ctx, domain.AttributeSet{TenantID: "default", EntityType: domain.EntityTypeResource, EntityID: "doc", Attrs: map[string]any{"owner": "a"}})
	require.NoError(t, err)
	read := core.Request{Subject: "a", Resource: "doc", Action: "read"}
	pushed := read
	pushed.ResourceAttrs = map[string]any{"owner": "b"}
	other := read
	other.TenantID = "other"
	missing := read
	missing.Resource = "missing"
	items := []core.Request{read, pushed, other, missing, missing}
	for _, bulk := range []bool{false, true} {
		legacy := &legacyAttrs{AttributeStore: mem}
		batch := &bulkAttrs{legacyAttrs: legacy}
		var store repo.AttributeStore = legacy
		if bulk {
			store = batch
		}
		service := svc.NewService(e, svc.WithServiceAttributeStore(store))
		results, err := service.BatchCheck(ctx, items)
		require.NoError(t, err)
		require.Len(t, results, 5)
		for i, d := range results {
			require.Equal(t, i == 0, d.Allowed)
		}
		if bulk {
			require.Zero(t, legacy.reads)
			require.Equal(t, [][]string{{"a"}, {"doc", "missing"}, {"a"}, {"doc"}}, batch.groups)
		} else {
			require.Equal(t, 5, legacy.reads)
		}
		bound := reqctx.WithCaller(ctx, reqctx.Caller{TenantID: "default", KeyID: "app"})
		ds, err := service.BatchCheck(bound, items[:2])
		require.NoError(t, err)
		require.True(t, ds[1].Allowed)
		require.Equal(t, "b", pushed.ResourceAttrs["owner"])
	}
}

func TestBatchBulkReadFailureAndValidation(t *testing.T) {
	e, err := core.NewEngine()
	require.NoError(t, err)
	store := &bulkAttrs{err: errors.New("unavailable")}
	s := svc.NewService(e, svc.WithServiceAttributeStore(store))
	req := core.Request{TenantID: "t", Subject: "a", SubjectKind: "user", Resource: "1", ResourceKind: "doc", Action: "read"}
	ds, err := s.BatchCheck(t.Context(), []core.Request{req, {}})
	require.Error(t, err)
	require.Nil(t, ds)
	require.Empty(t, store.groups)
	ds, err = s.BatchCheck(t.Context(), []core.Request{req, req})
	require.ErrorIs(t, err, store.err)
	require.ErrorContains(t, err, "items[0]")
	require.Nil(t, ds)
	require.Equal(t, [][]string{{"user:a"}}, store.groups)
}

func TestHundredChecksUseTwoAttributeReads(t *testing.T) {
	e, err := core.NewEngine()
	require.NoError(t, err)
	store := &bulkAttrs{legacyAttrs: &legacyAttrs{AttributeStore: repo.NewMemoryAttributeStore()}}
	s := svc.NewService(e, svc.WithServiceAttributeStore(store))
	items := make([]core.Request, 100)
	for i := range items {
		items[i] = core.Request{Subject: "a", Resource: "doc", Action: "read"}
	}
	ds, err := s.BatchCheck(t.Context(), items)
	require.NoError(t, err)
	require.Len(t, ds, 100)
	require.Equal(t, [][]string{{"a"}, {"doc"}}, store.groups)
	require.Zero(t, store.reads)
}

type decisionStore struct {
	*legacyAttrs
	calls [][]string
	err   error
}

func (s *decisionStore) GetDecisionAttributes(ctx context.Context, tenant string, subjects, resources []string) (repo.DecisionAttributes, error) {
	s.calls = append(s.calls, []string{tenant}, subjects, resources)
	if s.err != nil {
		return repo.DecisionAttributes{}, s.err
	}
	batch, ok := s.AttributeStore.(repo.BatchAttributeStore)
	if !ok {
		return repo.DecisionAttributes{}, errors.New("missing batch store")
	}
	a, err := batch.GetAttributesBatch(ctx, tenant, domain.EntityTypeSubject, subjects)
	if err != nil {
		return repo.DecisionAttributes{}, err
	}
	b, err := batch.GetAttributesBatch(ctx, tenant, domain.EntityTypeResource, resources)
	return repo.DecisionAttributes{Subjects: a, Resources: b}, err
}

func TestDecisionAttributes(t *testing.T) {
	ctx := t.Context()
	e, err := core.NewEngine()
	require.NoError(t, err)
	const expr = `"team" in subject && "owner" in resource && subject.team == resource.owner`
	require.NoError(t, e.ABAC().AddPolicy(abac.Policy{ID: "team", Effect: abac.EffectAllow, Expression: expr}))
	store := &decisionStore{legacyAttrs: &legacyAttrs{AttributeStore: repo.NewMemoryAttributeStore()}}
	for _, a := range []domain.AttributeSet{
		{TenantID: "default", EntityType: domain.EntityTypeSubject, EntityID: "same", Attrs: map[string]any{"team": "blue"}},
		{TenantID: "default", EntityType: domain.EntityTypeResource, EntityID: "same", Attrs: map[string]any{"owner": "blue"}},
	} {
		_, err = store.UpsertAttributes(ctx, a)
		require.NoError(t, err)
	}
	s := svc.NewService(e, svc.WithServiceAttributeStore(store))
	item := core.Request{Subject: "same", Resource: "same", Action: "read"}
	other := item
	other.TenantID = "other"
	pushed := item
	pushed.ResourceAttrs = map[string]any{"owner": "red"}
	ds, err := s.BatchCheck(ctx, []core.Request{item, other, pushed, item})
	require.NoError(t, err)
	require.Len(t, ds, 4)
	for i, d := range ds {
		require.Equal(t, i == 0 || i == 3, d.Allowed)
	}
	require.Equal(t, [][]string{{"default"}, {"same"}, {"same"}, {"other"}, {"same"}, {"same"}}, store.calls)
	bound := reqctx.WithCaller(ctx, reqctx.Caller{TenantID: "default", KeyID: "app"})
	d, err := s.Check(bound, pushed)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	matched, err := s.Simulate(bound, expr, pushed)
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, "red", pushed.ResourceAttrs["owner"])
	require.Len(t, store.calls, 12)
	require.Zero(t, store.reads)

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.BatchCheck(canceled, []core.Request{item})
	require.ErrorIs(t, err, context.Canceled)
	_, err = s.Check(bound, other)
	require.Error(t, err)
	require.Len(t, store.calls, 12)
	store.err = errors.New("decision lookup failed")
	d, err = s.Check(ctx, item)
	require.ErrorIs(t, err, store.err)
	require.False(t, d.Allowed)
	ds, err = s.BatchCheck(ctx, []core.Request{item, other})
	require.ErrorIs(t, err, store.err)
	require.Nil(t, ds)
	matched, err = s.Simulate(ctx, expr, item)
	require.ErrorIs(t, err, store.err)
	require.False(t, matched)
}

func TestHundredChecksUseOneDecisionRead(t *testing.T) {
	e, err := core.NewEngine()
	require.NoError(t, err)
	store := &decisionStore{legacyAttrs: &legacyAttrs{AttributeStore: repo.NewMemoryAttributeStore()}}
	s := svc.NewService(e, svc.WithServiceAttributeStore(store))
	items := make([]core.Request, 100)
	for i := range items {
		items[i] = core.Request{Subject: "a", Resource: "doc", Action: "read"}
	}
	ds, err := s.BatchCheck(t.Context(), items)
	require.NoError(t, err)
	require.Len(t, ds, 100)
	require.Equal(t, [][]string{{"default"}, {"a"}, {"doc"}}, store.calls)
	require.Zero(t, store.reads)

	store.calls = nil
	store.err = errors.New("unavailable")
	typed := core.Request{SubjectKind: "user", Subject: "42", ResourceKind: "doc", Resource: "42", Action: "read"}
	_, err = s.BatchCheck(t.Context(), []core.Request{typed, typed})
	require.ErrorIs(t, err, store.err)
	require.Equal(t, [][]string{{"default"}, {"user:42"}, {"doc:42"}}, store.calls)
	// Partial legacy simulations may lack a resource key.
	matched, err := s.Simulate(t.Context(), "true", core.Request{Subject: "a"})
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, 1, store.reads)
}
