package cache_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
)

type measuredStore struct {
	*repo.MemoryStore
	loads, checks atomic.Int64
	afterCheck    func(tenant string)
}

func (s *measuredStore) LoadTenantSnapshot(ctx context.Context, tenant string) (*domain.TenantSnapshot, error) {
	s.loads.Add(1)
	return s.MemoryStore.LoadTenantSnapshot(ctx, tenant)
}

func (s *measuredStore) CheckRevision(ctx context.Context, tenant string, rev int64, boundary *time.Time) (valid bool, current int64, err error) {
	s.checks.Add(1)
	valid, current, err = s.MemoryStore.CheckRevision(ctx, tenant, rev, boundary)
	if s.afterCheck != nil {
		s.afterCheck(tenant)
	}
	return valid, current, err
}

func testRequest(tenant string) core.Request {
	return core.Request{TenantID: tenant, Subject: "alice", Resource: "doc", Action: "read"}
}

func change(t *testing.T, s *measuredStore, effect string) int64 {
	t.Helper()
	rev, err := s.AddABACPolicy("default", domain.ABACPolicy{ID: effect, Enabled: true, Effect: domain.Effect(effect), Expression: "true"})
	require.NoError(t, err)
	return rev
}

func TestInvalidEffectFailsClosedAcrossOperations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(store)
	require.NoError(t, err)
	_, err = store.AddABACPolicy("default", domain.ABACPolicy{
		ID: "read", Enabled: true, Effect: domain.EffectAllow, Expression: "true",
	})
	require.NoError(t, err)
	req := testRequest("default")
	d, err := mgr.Check(ctx, req)
	require.NoError(t, err)
	require.True(t, d.Allowed)

	_, err = store.AddRolePolicy("default", domain.RolePolicyRule{
		RoleCode: "reader", Resource: "doc", Action: "read", Effect: "unknown",
	})
	require.NoError(t, err)
	d, err = mgr.Check(ctx, req)
	require.Error(t, err)
	require.False(t, d.Allowed)
	batch, err := mgr.BatchCheck(ctx, []core.Request{req})
	require.Error(t, err)
	require.Nil(t, batch)
	ok, err := mgr.Simulate(ctx, "true", req)
	require.Error(t, err)
	require.False(t, ok)
}

func TestBatchPinsRevisionPerTenant(t *testing.T) {
	s := &measuredStore{MemoryStore: repo.NewMemoryStore()}
	s.UpsertTenant(domain.Tenant{ID: "other"})
	s.UpsertTenant(domain.Tenant{ID: "off", Status: domain.TenantStatusDisabled})
	mgr, err := cache.NewTenantManager(s)
	require.NoError(t, err)
	change(t, s, "allow")
	s.afterCheck = func(tenant string) {
		if tenant == "other" {
			rev := change(t, s, "deny")
			mgr.Invalidate(domain.PolicyChangeEvent{TenantID: "default", Revision: rev})
		}
	}
	items := []core.Request{testRequest(""), testRequest("other"), testRequest(" default "), testRequest("other"), testRequest("missing"), testRequest("off"), testRequest("missing")}
	ds, err := mgr.BatchCheck(t.Context(), items)
	require.NoError(t, err)
	require.Equal(t, int64(4), s.loads.Load())
	require.Equal(t, int64(2), s.checks.Load())
	for i, d := range ds {
		require.Equal(t, i == 0 || i == 2, d.Allowed)
	}
	require.Equal(t, "tenant not found", ds[4].Reason)
	require.Equal(t, "tenant disabled", ds[5].Reason)
	d, err := mgr.Check(t.Context(), items[0])
	require.NoError(t, err)
	require.False(t, d.Allowed)
	_, err = mgr.BatchCheck(t.Context(), []core.Request{items[0], items[2]})
	require.NoError(t, err)
	require.Equal(t, int64(4), s.checks.Load())
}

func TestInvalidationDuringVerification(t *testing.T) {
	s := &measuredStore{MemoryStore: repo.NewMemoryStore()}
	change(t, s, "allow")
	mgr, err := cache.NewTenantManager(s, cache.WithConsistencyMode(cache.ConsistencyEventDriven), cache.WithFallbackInterval(time.Hour))
	require.NoError(t, err)
	paused, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.afterCheck = func(string) {
		if s.checks.Load() == 1 {
			close(paused)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}
	const readers = 16
	type outcome struct {
		d   core.Decision
		err error
	}
	out := make(chan outcome, readers)
	for range readers {
		go func() {
			d, checkErr := mgr.Check(ctx, testRequest(""))
			out <- outcome{d, checkErr}
		}()
	}
	select {
	case <-paused:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	waiter, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	_, err = mgr.Check(waiter, testRequest(""))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	rev := change(t, s, "deny")
	mgr.Invalidate(domain.PolicyChangeEvent{TenantID: "default", Revision: rev})
	close(release)
	for range readers {
		got := <-out
		require.NoError(t, got.err)
		require.False(t, got.d.Allowed)
		require.Equal(t, "deny", got.d.MatchedPolicyID)
	}
	require.Equal(t, int64(2), s.loads.Load())
}

func TestFallbackAndBrokenPublication(t *testing.T) {
	s := &measuredStore{MemoryStore: repo.NewMemoryStore()}
	now := time.Now()
	rev := change(t, s, "allow")
	mgr, err := cache.NewTenantManager(s, cache.WithConsistencyMode(cache.ConsistencyEventDriven), cache.WithClock(func() time.Time { return now }))
	require.NoError(t, err)
	for _, offset := range []time.Duration{0, time.Second, time.Second + time.Millisecond} {
		now = now.Add(offset)
		d, checkErr := mgr.Check(t.Context(), testRequest(""))
		require.NoError(t, checkErr)
		require.True(t, d.Allowed)
		mgr.Invalidate(domain.PolicyChangeEvent{TenantID: "default", Revision: rev})
	}
	require.Equal(t, int64(1), s.loads.Load())
	require.Equal(t, int64(3), s.checks.Load())
	_, err = mgr.Check(t.Context(), testRequest(""))
	require.NoError(t, err)
	require.Equal(t, int64(3), s.checks.Load())
	_, err = s.AddABACPolicy("default", domain.ABACPolicy{ID: "bad", Enabled: true, Effect: domain.EffectAllow, Expression: "123"})
	require.NoError(t, err)
	mgr.Invalidate(domain.PolicyChangeEvent{TenantID: "default"})
	for range 2 {
		d, err := mgr.Check(t.Context(), testRequest(""))
		require.ErrorContains(t, err, "must return bool")
		require.False(t, d.Allowed)
	}
}

type notificationStream struct {
	cache.NoopNotifier
	handled chan struct{}
}

func (n notificationStream) Subscribe(ctx context.Context, handler func(domain.PolicyChangeEvent)) error {
	handler(domain.PolicyChangeEvent{TenantID: "default"})
	close(n.handled)
	<-ctx.Done()
	return ctx.Err()
}

func TestSubscriberInvalidatesAndStops(t *testing.T) {
	s := &measuredStore{MemoryStore: repo.NewMemoryStore()}
	mgr, err := cache.NewTenantManager(s, cache.WithConsistencyMode(cache.ConsistencyEventDriven), cache.WithFallbackInterval(time.Hour))
	require.NoError(t, err)
	_, err = mgr.Check(t.Context(), testRequest(""))
	require.NoError(t, err)
	change(t, s, "allow")
	stream := notificationStream{handled: make(chan struct{})}
	sub := cache.NewSubscriber(stream, mgr)
	require.NoError(t, sub.StartContext(t.Context()))
	defer sub.Shutdown()
	select {
	case <-stream.handled:
	case <-time.After(time.Second):
		t.Fatal("notification timeout")
	}
	d, err := mgr.Check(t.Context(), testRequest(""))
	require.NoError(t, err)
	require.True(t, d.Allowed)
	sub.Shutdown()
}

func TestLateFallbackCannotRestoreStaleVersion(t *testing.T) {
	s := &measuredStore{MemoryStore: repo.NewMemoryStore()}
	now := time.Now()
	change(t, s, "allow")
	mgr, err := cache.NewTenantManager(s, cache.WithConsistencyMode(cache.ConsistencyEventDriven), cache.WithClock(func() time.Time { return now }))
	require.NoError(t, err)
	req := testRequest("")
	d, err := mgr.Check(t.Context(), req)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	now = now.Add(time.Minute)
	paused, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.afterCheck = func(string) {
		if s.checks.Load() == 2 {
			close(paused)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}
	result := make(chan error, 1)
	go func() { _, checkErr := mgr.Check(ctx, req); result <- checkErr }()
	select {
	case <-paused:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, err = s.AddABACPolicy("default", domain.ABACPolicy{ID: "bad", Effect: domain.EffectDeny, Enabled: true, Expression: "1"})
	require.NoError(t, err)
	_, err = mgr.Check(ctx, req)
	require.ErrorContains(t, err, "must return bool")
	close(release)
	require.ErrorContains(t, <-result, "must return bool")
	d, err = mgr.Check(ctx, req)
	require.ErrorContains(t, err, "must return bool")
	require.False(t, d.Allowed)
}

func TestSystemRevocationIgnoresLease(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := &measuredStore{MemoryStore: repo.NewMemoryStore()}
	_, _, err := repo.NewMemoryPolicyAdminStore(s.MemoryStore).CreateTenant(ctx, domain.Tenant{ID: domain.SystemTenantID})
	require.NoError(t, err)
	mgr, err := cache.NewTenantManager(s, cache.WithConsistencyMode(cache.ConsistencyEventDriven), cache.WithFallbackInterval(time.Hour))
	require.NoError(t, err)
	for _, effect := range []domain.Effect{domain.EffectAllow, domain.EffectDeny} {
		rev, writeErr := s.AddABACPolicy(domain.SystemTenantID, domain.ABACPolicy{ID: string(effect), Enabled: true, Effect: effect, Expression: "true"})
		require.NoError(t, writeErr)
		d, checkErr := mgr.Check(ctx, testRequest(domain.SystemTenantID))
		require.NoError(t, checkErr)
		require.Equal(t, rev, d.Revision)
		require.Equal(t, effect == domain.EffectAllow, d.Allowed)
	}
}
