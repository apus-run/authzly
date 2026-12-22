package repo

import (
	"context"
	"slices"

	"github.com/apus-run/authzly/internal/domain"
)

// RolePolicyStore manages authorization rules assigned to roles.
type RolePolicyStore interface {
	AddRolePolicy(ctx context.Context, tenantID string, rule domain.RolePolicyRule) (int64, error)
	ListRolePolicies(ctx context.Context, tenantID, roleCode string) ([]domain.RolePolicyRule, error)
	RemoveRolePolicy(ctx context.Context, tenantID string, rule domain.RolePolicyRule) (int64, error)
}

func (m *MemoryPolicyAdminStore) AddRolePolicy(_ context.Context, tenantID string, rule domain.RolePolicyRule) (int64, error) {
	return m.store.addRolePolicy(tenantID, rule, true)
}

func (m *MemoryPolicyAdminStore) ListRolePolicies(_ context.Context, tenantID, roleCode string) ([]domain.RolePolicyRule, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return nil, domain.ErrTenantNotFound
	}
	out := make([]domain.RolePolicyRule, 0)
	for _, rp := range td.rolePolicies {
		if roleCode == "" || rp.RoleCode == roleCode {
			out = append(out, rp)
		}
	}
	return out, nil
}

func (m *MemoryPolicyAdminStore) RemoveRolePolicy(_ context.Context, tenantID string, rule domain.RolePolicyRule) (int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	before := len(td.rolePolicies)
	td.rolePolicies = slices.DeleteFunc(td.rolePolicies, func(rp domain.RolePolicyRule) bool {
		return rp.RoleCode == rule.RoleCode && rp.Resource == rule.Resource && rp.Action == rule.Action && rp.Effect == rule.Effect
	})
	if len(td.rolePolicies) == before {
		return 0, domain.ErrNotFound
	}
	td.revision++
	return td.revision, nil
}

// AddRolePolicy adds a role policy rule and increments the tenant revision.
func (s *MemoryStore) AddRolePolicy(tenantID string, rule domain.RolePolicyRule) (int64, error) {
	return s.addRolePolicy(tenantID, rule, false)
}

func (s *MemoryStore) addRolePolicy(tenantID string, rule domain.RolePolicyRule, requireRole bool) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	td, ok := s.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	if requireRole && (!td.hasRole(rule.RoleCode)) {
		return 0, domain.ErrNotFound
	}
	if !slices.Contains(td.rolePolicies, rule) {
		td.rolePolicies = append(td.rolePolicies, rule)
	}
	td.revision++
	return td.revision, nil
}
