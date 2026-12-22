package cache

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/repo"
)

const (
	maxReloadAttempts    = 3
	defaultFallbackCheck = time.Second
	maxCachedTenants     = 1024
)

var _ core.Authorizer = (*TenantManager)(nil)

// ConsistencyMode selects how aggressively TenantManager verifies revision freshness.
type ConsistencyMode string

const (
	// ConsistencyStrict verifies the tenant's revision against the policy reader on every decision.
	ConsistencyStrict ConsistencyMode = "strict"
	// ConsistencyEventDriven relies on Pub/Sub invalidations plus a short fallback check interval.
	ConsistencyEventDriven ConsistencyMode = "event_driven"
)

// ManagerOption configures a TenantManager.
type ManagerOption func(*TenantManager)

// WithConsistencyMode sets the consistency mode (defaults to ConsistencyStrict).
func WithConsistencyMode(mode ConsistencyMode) ManagerOption {
	return func(m *TenantManager) {
		if mode != "" {
			m.mode = mode
		}
	}
}

// WithFallbackInterval sets the periodic revision verification interval in ConsistencyEventDriven mode.
func WithFallbackInterval(d time.Duration) ManagerOption {
	return func(m *TenantManager) {
		if d > 0 {
			m.fallbackInterval = d
		}
	}
}

// WithSubscription restricts event-driven reuse to a live subscription.
func WithSubscription(canReuse func(time.Time) bool) ManagerOption {
	return func(m *TenantManager) { m.canReuse = canReuse }
}

// WithClock overrides the local clock used in ConsistencyEventDriven mode.
func WithClock(fn func() time.Time) ManagerOption {
	return func(m *TenantManager) {
		if fn != nil {
			m.nowFn = fn
		}
	}
}

type tenantSnapshot struct {
	engine       *core.Engine
	entries      int
	revision     int64
	nextBoundary *time.Time
	checkedAt    time.Time
}

type tenantSlot struct {
	// Protected by slotsMu. A slot remains reachable during verification and reload.
	users   int
	entries int
	recent  *list.Element
	current atomic.Pointer[tenantSnapshot]
	reload  chan struct{}
}

// TenantManager maintains per-tenant, revision-consistent *core.Engine snapshots.
// It implements core.Authorizer and fails closed on any synchronization error.
type TenantManager struct {
	reader                             repo.TenantPolicyReader
	legacyRoleDepth                    bool
	maxTenants, maxEntries, maxReloads int
	reloads                            chan struct{}
	entries                            int // Total accounted across LRU slots under slotsMu.
	mode                               ConsistencyMode
	fallbackInterval                   time.Duration
	nowFn                              func() time.Time

	canReuse func(time.Time) bool
	slotsMu  sync.Mutex
	recent   list.List
	slots    map[string]*tenantSlot
}

// NewTenantManager creates a per-tenant snapshot manager backed by reader.
func NewTenantManager(reader repo.TenantPolicyReader, opts ...ManagerOption) (*TenantManager, error) {
	if reader == nil {
		return nil, errors.New("cache: tenant policy reader is required")
	}
	m := &TenantManager{
		reader:           reader,
		maxTenants:       maxCachedTenants,
		mode:             ConsistencyStrict,
		fallbackInterval: defaultFallbackCheck,
		nowFn:            time.Now,
		slots:            make(map[string]*tenantSlot),
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.maxTenants < 0 || m.maxEntries < 0 || m.maxReloads < 0 {
		return nil, errors.New("cache: capacity limits cannot be negative")
	}
	if m.maxReloads > 0 {
		m.reloads = make(chan struct{}, m.maxReloads)
	}
	return m, nil
}

// Invalidate marks a tenant's cached snapshot stale after receiving a PolicyChangeEvent.
func (m *TenantManager) Invalidate(ev domain.PolicyChangeEvent) {
	tenantID := core.NormalizeTenant(ev.TenantID)
	m.slotsMu.Lock()
	defer m.slotsMu.Unlock()
	slot := m.slots[tenantID]
	if slot == nil {
		return
	}
	// A new pointer also invalidates a build in flight, even on a cold miss.
	for {
		prior := slot.current.Load()
		if prior != nil && ev.Revision > 0 && ev.Revision <= prior.revision {
			return
		}
		next := &tenantSnapshot{revision: ev.Revision}
		if prior != nil {
			next.revision = max(next.revision, prior.revision)
		}
		if slot.current.CompareAndSwap(prior, next) {
			m.account(slot, 0)
			return
		}
	}
}

type pinnedTenant struct {
	snapshot *tenantSnapshot
	err      error
}

func (p pinnedTenant) check(ctx context.Context, req core.Request) (core.Decision, error) {
	switch {
	case p.err == nil:
		d, err := p.snapshot.engine.Check(ctx, req)
		d.Revision = p.snapshot.revision
		return d, err
	case errors.Is(p.err, domain.ErrTenantNotFound):
		return core.Decision{Effect: core.EffectDeny, Reason: "tenant not found"}, nil
	case errors.Is(p.err, domain.ErrTenantDisabled):
		return core.Decision{Effect: core.EffectDeny, Reason: "tenant disabled"}, nil
	default:
		return core.Decision{Effect: core.EffectDeny, Reason: "policy sync error"}, p.err
	}
}

// Check evaluates req against the tenant's synchronized policy snapshot.
func (m *TenantManager) Check(ctx context.Context, req core.Request) (core.Decision, error) {
	req.TenantID = core.NormalizeTenant(req.TenantID)
	snap, err := m.getSnapshot(ctx, req.TenantID)
	return (pinnedTenant{snap, err}).check(ctx, req)
}

// BatchCheck pins each tenant at its first use. Preserve order and error indices.
func (m *TenantManager) BatchCheck(ctx context.Context, items []core.Request) ([]core.Decision, error) {
	pinned := make(map[string]pinnedTenant)
	results := make([]core.Decision, len(items))
	for i := range items {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
		req := items[i]
		req.TenantID = core.NormalizeTenant(req.TenantID)
		p, ok := pinned[req.TenantID]
		if !ok {
			p.snapshot, p.err = m.getSnapshot(ctx, req.TenantID)
			pinned[req.TenantID] = p
		}
		d, err := p.check(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
		results[i] = d
	}
	return results, nil
}

// Simulate compiles and evaluates an ad-hoc CEL expression using the tenant’s roles and schemas without applying stored rules.
func (m *TenantManager) Simulate(ctx context.Context, expr string, req core.Request) (bool, error) {
	snap, err := m.getSnapshot(ctx, core.NormalizeTenant(req.TenantID))
	if err != nil {
		return false, err
	}
	return snap.engine.Simulate(ctx, expr, req)
}

func (m *TenantManager) acquire(tenant string) *tenantSlot {
	m.slotsMu.Lock()
	defer m.slotsMu.Unlock()
	slot := m.slots[tenant]
	if slot == nil {
		slot = &tenantSlot{reload: make(chan struct{}, 1)}
		m.slots[tenant] = slot
	}
	slot.users++
	return slot
}

// release never removes a slot while another request might publish into it.
// Pinned batches retain their own immutable snapshots after this point.
func (m *TenantManager) release(tenant string, slot *tenantSlot) {
	m.slotsMu.Lock()
	defer m.slotsMu.Unlock()
	slot.users--
	if slot.users != 0 {
		return
	}
	snap := slot.current.Load()
	if snap == nil {
		delete(m.slots, tenant)
		return
	}
	if slot.recent == nil {
		slot.recent = m.recent.PushFront(tenant)
		m.account(slot, snap.entries)
	} else {
		m.recent.MoveToFront(slot.recent)
		if slot.entries != snap.entries {
			m.account(slot, snap.entries)
		}
	}
	if m.maxEntries > 0 && snap.entries > m.maxEntries {
		// A snapshot larger than the entire budget must not evict all other tenants.
		m.evict(tenant)
	}
	m.trim()
}

func (m *TenantManager) getSnapshot(ctx context.Context, tenantID string) (*tenantSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slot := m.acquire(tenantID)
	defer m.release(tenantID, slot)
	prior := slot.current.Load()
	if fresh, err := m.tryReadFresh(ctx, tenantID, slot, prior); err != nil {
		return nil, err
	} else if fresh {
		return prior, nil
	}
	select {
	case slot.reload <- struct{}{}:
		defer func() { <-slot.reload }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// Another caller may already have built the version we need.
	if now := slot.current.Load(); now != prior {
		if fresh, err := m.tryReadFresh(ctx, tenantID, slot, now); err != nil {
			return nil, err
		} else if fresh {
			return now, nil
		}
	}
	return m.reloadTenant(ctx, tenantID, slot)
}

func (m *TenantManager) tryReadFresh(ctx context.Context, tenantID string, slot *tenantSlot, s *tenantSnapshot) (bool, error) {
	if s == nil || s.engine == nil {
		return false, nil
	}
	now := m.nowFn()
	// A stale system role could authorize a control-plane write. Never lease it.
	eventMode := m.mode == ConsistencyEventDriven && tenantID != domain.SystemTenantID
	if eventMode && (m.canReuse == nil || m.canReuse(s.checkedAt)) &&
		!now.Before(s.checkedAt) && now.Sub(s.checkedAt) < m.fallbackInterval &&
		(s.nextBoundary == nil || now.Before(*s.nextBoundary)) {
		return true, nil
	}
	fresh, revision, err := m.reader.CheckRevision(ctx, tenantID, s.revision, s.nextBoundary)
	if err != nil || !fresh {
		// A slower fallback check must not extend the lease of a known stale engine.
		// Retire all timestamp-only copies, but never a newer publication.
		if err == nil || errors.Is(err, domain.ErrTenantNotFound) || errors.Is(err, domain.ErrTenantDisabled) {
			slot.retire(s.engine, max(s.revision, revision))
		}
		return false, err
	}
	if eventMode {
		next := *s
		next.checkedAt = now
		if !slot.current.CompareAndSwap(s, &next) {
			// Concurrent fallback checks can refresh the same engine.
			if current := slot.current.Load(); current.engine != s.engine {
				return false, nil
			}
		}
	} else if slot.current.Load() != s {
		return false, nil
	}
	return true, nil
}

func (slot *tenantSlot) retire(engine *core.Engine, revision int64) {
	for {
		current := slot.current.Load()
		if current.engine != engine || slot.current.CompareAndSwap(current, &tenantSnapshot{revision: revision}) {
			return
		}
	}
}

func (m *TenantManager) reloadTenant(ctx context.Context, tenantID string, slot *tenantSlot) (*tenantSnapshot, error) {
	if m.reloads != nil {
		select {
		case m.reloads <- struct{}{}:
		default:
			metrics.Default.IncReloadWait()
			select {
			case m.reloads <- struct{}{}:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		defer func() { <-m.reloads }()
	}
	metrics.Default.AddReloads(1)
	defer metrics.Default.AddReloads(-1)
	for range maxReloadAttempts {
		prior := slot.current.Load()
		next, err := m.buildSnapshot(ctx, tenantID, prior)
		if errors.Is(err, domain.ErrPolicyStale) {
			continue
		}
		if err != nil {
			metrics.Default.RecordPolicyReload(tenantID, "error")
			return nil, err
		}
		if slot.current.CompareAndSwap(prior, next) {
			metrics.Default.RecordPolicyReload(tenantID, "ok")
			return next, nil
		}
	}
	metrics.Default.RecordPolicyReload(tenantID, "stale")
	return nil, fmt.Errorf("%w: tenant %q changed concurrently during reload", domain.ErrPolicyStale, tenantID)
}

func (m *TenantManager) buildSnapshot(ctx context.Context, tenantID string, prior *tenantSnapshot) (*tenantSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snap, err := m.reader.LoadTenantSnapshot(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if validationErr := snap.ValidateFor(tenantID); validationErr != nil {
		return nil, fmt.Errorf("cache: %w", validationErr)
	}
	if prior != nil && snap.Revision < prior.revision {
		return nil, domain.ErrPolicyStale
	}
	engine, err := m.buildEngineFromSnapshot(snap)
	if err != nil {
		return nil, fmt.Errorf("cache: build engine for tenant %q: %w", tenantID, err)
	}
	next := &tenantSnapshot{engine: engine, entries: snapshotEntries(snap), revision: snap.Revision, checkedAt: m.nowFn()}
	if snap.NextBoundary != nil {
		boundary := *snap.NextBoundary
		next.nextBoundary = &boundary
	}
	fresh, _, err := m.reader.CheckRevision(ctx, tenantID, next.revision, next.nextBoundary)
	if err != nil {
		return nil, err
	}
	if !fresh {
		return nil, domain.ErrPolicyStale
	}
	return next, ctx.Err()
}

// ListSubjectPermissions returns the subject's expanded roles and effective permissions in tenantID.
func (m *TenantManager) ListSubjectPermissions(ctx context.Context, tenantID, subject string) (core.SubjectPermissions, error) {
	tenant := core.NormalizeTenant(tenantID)
	snap, err := m.getSnapshot(ctx, tenant)
	if err != nil {
		if errors.Is(err, domain.ErrTenantNotFound) || errors.Is(err, domain.ErrTenantDisabled) {
			return core.SubjectPermissions{TenantID: tenant, Subject: subject}, nil
		}
		return core.SubjectPermissions{}, err
	}
	return snap.engine.ListSubjectPermissions(ctx, tenant, subject)
}

func (m *TenantManager) buildEngineFromSnapshot(snap *domain.TenantSnapshot) (*core.Engine, error) {
	engine, err := core.NewEngine()
	if err != nil {
		return nil, err
	}
	engine.RBAC().SetLegacyRoleDepth(m.legacyRoleDepth)
	engine.SetDecisionMode(core.DecisionMode(snap.DecisionMode))
	tenant := snap.TenantID
	if err = engine.ReplacePolicySet(tenant, snap.PolicySet); err != nil {
		return nil, fmt.Errorf("policy set: %w", err)
	}

	for _, link := range snap.RoleInclusions {
		if addErr := engine.RBAC().AddRoleInheritance(tenant, policy.RoleKey(link.ParentRoleCode), policy.RoleKey(link.ChildRoleCode)); addErr != nil {
			return nil, fmt.Errorf("add role inclusion %s->%s: %w", link.ParentRoleCode, link.ChildRoleCode, addErr)
		}
	}

	for _, rp := range snap.RolePolicies {
		rk := policy.RoleKey(rp.RoleCode)
		if rp.Effect == domain.EffectDeny {
			err = engine.RBAC().AddDenyPolicy(tenant, rk, rp.Resource, rp.Action)
		} else {
			err = engine.RBAC().AddPolicy(tenant, rk, rp.Resource, rp.Action)
		}
		if err != nil {
			return nil, fmt.Errorf("add role policy %s: %w", rp.RoleCode, err)
		}
	}

	for _, sr := range snap.SubjectRoles {
		if err := engine.RBAC().AddRoleForUser(tenant, sr.SubjectID, policy.RoleKey(sr.RoleCode)); err != nil {
			return nil, fmt.Errorf("add subject role %s->%s: %w", sr.SubjectID, sr.RoleCode, err)
		}
	}

	for _, ov := range snap.SubjectOverrides {
		engine.RBAC().AddSubjectOverride(tenant, ov.SubjectID, ov.Resource, ov.Action, ov.Effect == domain.EffectAllow)
	}

	abacPolicies := make([]abac.Policy, 0, len(snap.ABACPolicies))
	for i := range snap.ABACPolicies {
		p := &snap.ABACPolicies[i]
		if !p.Enabled {
			continue
		}
		abacPolicies = append(abacPolicies, abac.Policy{
			ID:         p.ID,
			Tenant:     tenant,
			Resource:   p.Resource,
			Action:     p.Action,
			Effect:     abac.Effect(p.Effect),
			Expression: p.Expression,
			Priority:   p.Priority,
		})
	}
	if err := engine.ABAC().ReplacePolicies(abacPolicies); err != nil {
		return nil, fmt.Errorf("replace abac policies: %w", err)
	}

	return engine, nil
}
