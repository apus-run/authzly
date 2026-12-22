package repo

import (
	"context"
	"slices"

	"github.com/apus-run/authzly/internal/domain"
)

// ABACPolicyStore manages attribute-based authorization policies.
type ABACPolicyStore interface {
	CreateABACPolicy(ctx context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error)
	ListABACPolicies(ctx context.Context, tenantID string) ([]domain.ABACPolicy, error)
	UpdateABACPolicy(ctx context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error)
	DeleteABACPolicy(ctx context.Context, tenantID, id string) (int64, error)
}

func (m *MemoryPolicyAdminStore) CreateABACPolicy(_ context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[p.TenantID]
	if !ok {
		return domain.ABACPolicy{}, 0, domain.ErrTenantNotFound
	}
	for i := range td.abacPolicies {
		existing := &td.abacPolicies[i]
		if existing.ID == p.ID || existing.Name == p.Name {
			return domain.ABACPolicy{}, 0, domain.ErrConflict
		}
	}
	if p.Version <= 0 {
		p.Version = 1
	}
	td.abacPolicies = append(td.abacPolicies, p)
	td.revision++
	return p, td.revision, nil
}

func (m *MemoryPolicyAdminStore) ListABACPolicies(_ context.Context, tenantID string) ([]domain.ABACPolicy, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return nil, domain.ErrTenantNotFound
	}
	return slices.Clone(td.abacPolicies), nil
}

func (m *MemoryPolicyAdminStore) UpdateABACPolicy(_ context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[p.TenantID]
	if !ok {
		return domain.ABACPolicy{}, 0, domain.ErrTenantNotFound
	}
	for i := range td.abacPolicies {
		existing := &td.abacPolicies[i]
		if existing.ID == p.ID {
			p.Version = existing.Version + 1
			td.abacPolicies[i] = p
			td.revision++
			return p, td.revision, nil
		}
	}
	return domain.ABACPolicy{}, 0, domain.ErrNotFound
}

func (m *MemoryPolicyAdminStore) DeleteABACPolicy(_ context.Context, tenantID, id string) (int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	before := len(td.abacPolicies)
	td.abacPolicies = slices.DeleteFunc(td.abacPolicies, func(p domain.ABACPolicy) bool { return p.ID == id })
	if len(td.abacPolicies) == before {
		return 0, domain.ErrNotFound
	}
	td.revision++
	return td.revision, nil
}

// AddABACPolicy adds an ABAC policy and increments revision.
func (s *MemoryStore) AddABACPolicy(tenantID string, p domain.ABACPolicy) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	td, ok := s.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	p.TenantID = tenantID
	td.abacPolicies = append(td.abacPolicies, p)
	td.revision++
	return td.revision, nil
}
