package cache

import (
	"context"
	"strconv"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
)

func TestSlotLifetime(t *testing.T) {
	t.Parallel()
	mgr, err := NewTenantManager(repo.NewMemoryStore())
	require.NoError(t, err)
	for i := range 100 {
		d, checkErr := mgr.Check(t.Context(), core.Request{TenantID: strconv.Itoa(i), Subject: "a", Resource: "doc", Action: "read"})
		require.NoError(t, checkErr)
		require.False(t, d.Allowed)
	}
	require.Empty(t, mgr.slots)
	// Exercise the eviction boundary without compiling a thousand engines.
	touch := func(id string) {
		s := mgr.acquire(id)
		mgr.Invalidate(domain.PolicyChangeEvent{TenantID: id, Revision: 2})
		mgr.release(id, s)
	}
	for i := range maxCachedTenants {
		touch(strconv.Itoa(i))
	}
	pinned := mgr.acquire("0")
	touch("1")
	touch("extra")
	require.Len(t, mgr.slots, maxCachedTenants)
	require.Same(t, pinned, mgr.slots["0"])
	require.Contains(t, mgr.slots, "1")
	require.NotContains(t, mgr.slots, "2")
	mgr.release("0", pinned)
}

func TestEntryBudgetAndInvalidation(t *testing.T) {
	t.Parallel()
	store := repo.NewMemoryStore()
	for id, n := range map[string]int{"a": 1, "b": 1, "c": 3, "large": 5} {
		store.UpsertTenant(domain.Tenant{ID: id})
		for i := range n {
			_, err := store.AddRolePolicy(id, domain.RolePolicyRule{RoleCode: "reader", Resource: strconv.Itoa(i), Action: "read", Effect: domain.EffectAllow})
			require.NoError(t, err)
		}
	}
	_, err := store.AddSubjectRole("large", domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "reader"})
	require.NoError(t, err)
	m, err := NewTenantManager(store, WithCapacity(10, 3, 1))
	require.NoError(t, err)
	check := func(id string) core.Decision {
		t.Helper()
		d, checkErr := m.Check(t.Context(), core.Request{TenantID: id, Subject: "alice", Resource: "4", Action: "read"})
		require.NoError(t, checkErr)
		return d
	}
	check("a")
	check("b")
	require.Equal(t, 2, m.entries)
	require.True(t, check("large").Allowed)
	require.NotContains(t, m.slots, "large")
	require.Len(t, m.slots, 2)
	check("c")
	require.Len(t, m.slots, 1)
	require.Equal(t, 3, m.entries)
	m.Invalidate(domain.PolicyChangeEvent{TenantID: "c"})
	require.Zero(t, m.entries)
	check("c")
	require.Equal(t, 3, m.entries)
}

func TestConfiguredTenantLimitPinsBatch(t *testing.T) {
	t.Parallel()
	store := repo.NewMemoryStore()
	store.UpsertTenant(domain.Tenant{ID: "b"})
	m, err := NewTenantManager(store, WithCapacity(1, 0, 0))
	require.NoError(t, err)
	a := core.Request{TenantID: "default", Subject: "alice", Resource: "doc", Action: "read"}
	b := a
	b.TenantID = "b"
	results, err := m.BatchCheck(t.Context(), []core.Request{a, b, a})
	require.NoError(t, err)
	require.Len(t, results, 3)
	require.Equal(t, results[0], results[2])
	require.Len(t, m.slots, 1)
	require.Contains(t, m.slots, "b")
}

type slowSnapshot struct {
	*repo.MemoryStore
	resume chan struct{}
}

func (s *slowSnapshot) LoadTenantSnapshot(ctx context.Context, id string) (*domain.TenantSnapshot, error) {
	if id == "slow" {
		select {
		case <-s.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.MemoryStore.LoadTenantSnapshot(ctx, id)
}

func TestReloadBudget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store := &slowSnapshot{MemoryStore: repo.NewMemoryStore(), resume: make(chan struct{})}
		store.UpsertTenant(domain.Tenant{ID: "slow"})
		store.UpsertTenant(domain.Tenant{ID: "cold"})
		m, err := NewTenantManager(store, WithCapacity(3, 0, 1))
		require.NoError(t, err)
		check := func(ctx context.Context, id string) error {
			_, checkErr := m.Check(ctx, core.Request{TenantID: id, Subject: "u", Resource: "doc", Action: "read"})
			return checkErr
		}
		require.NoError(t, check(t.Context(), "default"))
		slow := make(chan error, 1)
		go func() { slow <- check(t.Context(), "slow") }()
		synctest.Wait()
		// A known tenant still validates its revision while the only build slot is busy.
		require.NoError(t, check(t.Context(), "default"))
		ctx, cancel := context.WithCancel(t.Context())
		cold := make(chan error, 1)
		go func() { cold <- check(ctx, "cold") }()
		synctest.Wait()
		cancel()
		require.ErrorIs(t, <-cold, context.Canceled)
		close(store.resume)
		require.NoError(t, <-slow)
		require.NoError(t, check(t.Context(), "cold"))
		require.Empty(t, m.reloads)
	})
}
