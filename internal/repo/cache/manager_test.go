package cache_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
)

func TestTenantManager_TransitiveInheritanceAndCycleGuard(t *testing.T) {
	store := repo.NewMemoryStore()
	if _, err := store.AddRoleInclusion("default", "admin", "editor"); err != nil {
		t.Fatalf("add admin->editor: %v", err)
	}
	if _, err := store.AddRoleInclusion("default", "editor", "viewer"); err != nil {
		t.Fatalf("add editor->viewer: %v", err)
	}
	// Cycle viewer -> admin must be rejected.
	if _, err := store.AddRoleInclusion("default", "viewer", "admin"); !errors.Is(err, domain.ErrRoleCycle) {
		t.Fatalf("expected ErrRoleCycle, got %v", err)
	}

	if _, err := store.AddRolePolicy("default", domain.RolePolicyRule{
		RoleCode: "viewer", Resource: "doc:1", Action: "read", Effect: domain.EffectAllow,
	}); err != nil {
		t.Fatalf("add role policy: %v", err)
	}
	if _, err := store.AddSubjectRole("default", domain.SubjectRoleBinding{
		SubjectID: "alice", RoleCode: "admin",
	}); err != nil {
		t.Fatalf("add subject role: %v", err)
	}

	mgr, err := cache.NewTenantManager(store)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	dec, err := mgr.Check(context.Background(), core.Request{
		TenantID: "default", Subject: "alice", Resource: "doc:1", Action: "read",
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected transitive allow for alice, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}

	// Tenant isolation: unknown tenant must fail closed without error.
	other, err := mgr.Check(context.Background(), core.Request{
		TenantID: "other-tenant", Subject: "alice", Resource: "doc:1", Action: "read",
	})
	if err != nil || other.Allowed {
		t.Fatalf("expected deny for unknown tenant, got allowed=%v err=%v", other.Allowed, err)
	}
}

func TestTenantManager_SubjectOverridePrecedence(t *testing.T) {
	store := repo.NewMemoryStore()
	// Role has explicit deny on doc:secret:read
	_, _ = store.AddRolePolicy("default", domain.RolePolicyRule{
		RoleCode: "staff", Resource: "doc:secret", Action: "read", Effect: domain.EffectDeny,
	})
	_, _ = store.AddSubjectRole("default", domain.SubjectRoleBinding{
		SubjectID: "alice", RoleCode: "staff",
	})
	// Subject explicit allow overrides role deny
	_, _ = store.AddSubjectOverride("default", domain.SubjectOverrideRule{
		SubjectID: "alice", Resource: "doc:secret", Action: "read", Effect: domain.EffectAllow,
	})

	mgr, err := cache.NewTenantManager(store)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	dec, err := mgr.Check(context.Background(), core.Request{
		Subject: "alice", Resource: "doc:secret", Action: "read",
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected subject allow override to beat role deny, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}

	// Adding ABAC allow + Subject explicit deny: Subject explicit deny must win.
	_, _ = store.AddABACPolicy("default", domain.ABACPolicy{
		ID: "abac-allow-all", Name: "allow-all", Resource: "doc:secret", Action: "read",
		Effect: domain.EffectAllow, Expression: "true", Priority: 1, Enabled: true,
	})
	_, _ = store.AddSubjectOverride("default", domain.SubjectOverrideRule{
		SubjectID: "alice", Resource: "doc:secret", Action: "read", Effect: domain.EffectDeny,
	})

	dec, err = mgr.Check(context.Background(), core.Request{
		Subject: "alice", Resource: "doc:secret", Action: "read",
	})
	if err != nil || dec.Allowed {
		t.Fatalf("expected subject explicit deny to win over allow+ABAC, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}
}

func TestTenantManager_TimeWindowBoundaries(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	store := repo.NewMemoryStore(repo.WithClock(clock))
	_, _ = store.AddRolePolicy("default", domain.RolePolicyRule{
		RoleCode: "temp-admin", Resource: "billing", Action: "write", Effect: domain.EffectAllow,
	})

	validFrom := now.Add(5 * time.Minute)
	expiresAt := now.Add(15 * time.Minute)
	_, _ = store.AddSubjectRole("default", domain.SubjectRoleBinding{
		SubjectID: "bob", RoleCode: "temp-admin", ValidFrom: &validFrom, ExpiresAt: &expiresAt,
	})

	mgr, err := cache.NewTenantManager(store, cache.WithClock(clock))
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	ctx := context.Background()
	req := core.Request{Subject: "bob", Resource: "billing", Action: "write"}

	// Before validFrom: denied
	if dec, err := mgr.Check(ctx, req); err != nil || dec.Allowed {
		t.Fatalf("before validFrom: expected deny, got allowed=%v err=%v", dec.Allowed, err)
	}

	// At validFrom: automatically reloads via nextBoundary -> allowed
	advance(5 * time.Minute)
	if dec, err := mgr.Check(ctx, req); err != nil || !dec.Allowed {
		t.Fatalf("at validFrom: expected allow, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}

	// At expiresAt: automatically reloads via nextBoundary -> denied
	advance(10 * time.Minute)
	if dec, err := mgr.Check(ctx, req); err != nil || dec.Allowed {
		t.Fatalf("at expiresAt: expected deny, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}
}

func TestTenantManager_EventDrivenInvalidation(t *testing.T) {
	store := repo.NewMemoryStore()
	_, _ = store.AddRolePolicy("default", domain.RolePolicyRule{
		RoleCode: "ops", Resource: "deploy", Action: "run", Effect: domain.EffectAllow,
	})

	mgr, err := cache.NewTenantManager(
		store,
		cache.WithConsistencyMode(cache.ConsistencyEventDriven),
		cache.WithFallbackInterval(10*time.Minute),
	)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	ctx := context.Background()
	req := core.Request{Subject: "carol", Resource: "deploy", Action: "run"}

	if dec, checkErr := mgr.Check(ctx, req); checkErr != nil || dec.Allowed {
		t.Fatalf("initial check: expected deny, got allowed=%v err=%v", dec.Allowed, checkErr)
	}

	rev, err := store.AddSubjectRole("default", domain.SubjectRoleBinding{
		SubjectID: "carol", RoleCode: "ops",
	})
	if err != nil {
		t.Fatalf("add subject role: %v", err)
	}

	// Before Pub/Sub invalidation, event-driven mode serves cached snapshot.
	if dec, err := mgr.Check(ctx, req); err != nil || dec.Allowed {
		t.Fatalf("before invalidation: expected cached deny, got allowed=%v err=%v", dec.Allowed, err)
	}

	// After Pub/Sub invalidation, next check immediately reloads.
	mgr.Invalidate(domain.PolicyChangeEvent{TenantID: "default", Revision: rev})
	if dec, err := mgr.Check(ctx, req); err != nil || !dec.Allowed {
		t.Fatalf("after invalidation: expected allow, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}
}

type alwaysStaleStore struct {
	rev atomic.Int64
}

func (s *alwaysStaleStore) CheckRevision(_ context.Context, _ string, _ int64, _ *time.Time) (upToDate bool, currentRev int64, err error) {
	return false, s.rev.Add(1), nil
}

func (s *alwaysStaleStore) LoadTenantSnapshot(_ context.Context, tenantID string) (*domain.TenantSnapshot, error) {
	return &domain.TenantSnapshot{
		TenantID: tenantID,
		Revision: s.rev.Add(1),
	}, nil
}

func TestTenantManager_FailClosedOnStaleReload(t *testing.T) {
	mgr, err := cache.NewTenantManager(&alwaysStaleStore{})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	dec, err := mgr.Check(context.Background(), core.Request{
		Subject: "alice", Resource: "doc:1", Action: "read",
	})
	if !errors.Is(err, domain.ErrPolicyStale) || dec.Allowed {
		t.Fatalf("expected ErrPolicyStale + deny, got allowed=%v err=%v", dec.Allowed, err)
	}
}

func TestTenantManager_ConcurrentReadsAndWrites(t *testing.T) {
	store := repo.NewMemoryStore()
	writer := repo.NewMemoryPolicyAdminStore(store)
	_, _ = store.AddRolePolicy("default", domain.RolePolicyRule{
		RoleCode: "reader", Resource: "doc", Action: "read", Effect: domain.EffectAllow,
	})
	_, _ = store.AddSubjectRole("default", domain.SubjectRoleBinding{
		SubjectID: "alice", RoleCode: "reader",
	})

	mgr, err := cache.NewTenantManager(store)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	var wg sync.WaitGroup
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				dec, err := mgr.Check(ctx, core.Request{
					Subject: "alice", Resource: "doc", Action: "read",
				})
				if err != nil && !errors.Is(err, domain.ErrPolicyStale) {
					t.Errorf("unexpected check error: %v", err)
				}
				if err == nil && !dec.Allowed {
					t.Errorf("expected allow, got deny (%s)", dec.Reason)
				}
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				rev, err := writer.BumpRevision(ctx, "default")
				if err == nil {
					mgr.Invalidate(domain.PolicyChangeEvent{TenantID: "default", Revision: rev})
				}
			}
		}()
	}
	wg.Wait()
}
