package repo

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
)

// TenantStore manages tenants and their authorization settings.
type TenantStore interface {
	CreateTenant(ctx context.Context, t domain.Tenant) (domain.Tenant, int64, error)
	ListTenants(ctx context.Context) ([]domain.Tenant, error)
	UpdateTenant(ctx context.Context, t domain.Tenant) (domain.Tenant, int64, error)
}

func newTenantData(t domain.Tenant, now time.Time) *memoryTenantData {
	empty := policy.Set{Resources: []policy.ResourceType{}, Policies: []policy.Policy{}}
	base := domain.PolicyVersion{TenantID: t.ID, Revision: 1, Operation: "baseline", CreatedAt: now}
	return &memoryTenantData{tenant: t, revision: 1, policySet: empty, versions: []domain.PolicyRelease{{PolicyVersion: base, Set: empty}}}
}

func (m *MemoryPolicyAdminStore) CreateTenant(_ context.Context, t domain.Tenant) (domain.Tenant, int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	if _, exists := m.store.tenants[t.ID]; exists {
		return domain.Tenant{}, 0, domain.ErrConflict
	}
	t = t.WithDefaults()
	now := m.store.nowFn()
	t.CreatedAt, t.UpdatedAt = now, now
	m.store.tenants[t.ID] = newTenantData(t, now)
	return t, 1, nil
}

func (m *MemoryPolicyAdminStore) ListTenants(_ context.Context) ([]domain.Tenant, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	out := make([]domain.Tenant, 0, len(m.store.tenants))
	for _, td := range m.store.tenants {
		out = append(out, td.tenant)
	}
	slices.SortFunc(out, func(a, b domain.Tenant) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (m *MemoryPolicyAdminStore) UpdateTenant(_ context.Context, t domain.Tenant) (domain.Tenant, int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[t.ID]
	if !ok {
		return domain.Tenant{}, 0, domain.ErrTenantNotFound
	}
	if t.Name != "" {
		td.tenant.Name = t.Name
	}
	if t.DecisionMode != "" {
		td.tenant.DecisionMode = t.DecisionMode
	}
	if t.Status != "" {
		td.tenant.Status = t.Status
	}
	td.tenant.UpdatedAt = m.store.nowFn()
	td.revision++
	return td.tenant, td.revision, nil
}

// UpsertTenant creates or updates a tenant and increments its revision.
func (s *MemoryStore) UpsertTenant(t domain.Tenant) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	t = t.WithDefaults()
	td, ok := s.tenants[t.ID]
	if !ok {
		td = newTenantData(t, s.nowFn())
		s.tenants[t.ID] = td
		return td.revision
	}
	td.tenant = t
	td.revision++
	return td.revision
}
