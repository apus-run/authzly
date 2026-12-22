package repo

import (
	"context"
	"slices"

	"github.com/apus-run/authzly/internal/domain"
)

// RoleStore manages roles within a tenant.
type RoleStore interface {
	CreateRole(ctx context.Context, r domain.Role) (domain.Role, int64, error)
	ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error)
	DeleteRole(ctx context.Context, tenantID, code string) (int64, error)
}

// The admin API requires registered roles just like the SQL foreign keys.
// Standalone callers can still load raw rules without a role directory.
func (td *memoryTenantData) hasRole(code string) bool {
	return slices.ContainsFunc(td.roles, func(r domain.Role) bool { return r.Code == code })
}

func (m *MemoryPolicyAdminStore) CreateRole(_ context.Context, r domain.Role) (domain.Role, int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[r.TenantID]
	if !ok {
		return domain.Role{}, 0, domain.ErrTenantNotFound
	}
	if td.hasRole(r.Code) {
		return domain.Role{}, 0, domain.ErrConflict
	}
	now := m.store.nowFn()
	r.ID = int64(len(td.roles) + 1)
	r.CreatedAt, r.UpdatedAt = now, now
	td.roles = append(td.roles, r)
	td.revision++
	return r, td.revision, nil
}

func (m *MemoryPolicyAdminStore) ListRoles(_ context.Context, tenantID string) ([]domain.Role, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return nil, domain.ErrTenantNotFound
	}
	return slices.Clone(td.roles), nil
}

func (m *MemoryPolicyAdminStore) DeleteRole(_ context.Context, tenantID, code string) (int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	idx := slices.IndexFunc(td.roles, func(r domain.Role) bool { return r.Code == code })
	if idx < 0 {
		return 0, domain.ErrNotFound
	}
	td.roles = slices.Delete(td.roles, idx, idx+1)
	td.roleInclusions = slices.DeleteFunc(td.roleInclusions, func(l domain.RoleInclusionLink) bool {
		return l.ParentRoleCode == code || l.ChildRoleCode == code
	})
	td.rolePolicies = slices.DeleteFunc(td.rolePolicies, func(p domain.RolePolicyRule) bool {
		return p.RoleCode == code
	})
	td.subjectRoles = slices.DeleteFunc(td.subjectRoles, func(sr domain.SubjectRoleBinding) bool {
		return sr.RoleCode == code
	})
	td.revision++
	return td.revision, nil
}
