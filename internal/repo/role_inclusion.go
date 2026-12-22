package repo

import (
	"context"
	"slices"

	"github.com/apus-run/authzly/internal/domain"
)

// RoleInclusionStore manages role inheritance within a tenant.
type RoleInclusionStore interface {
	AddRoleInclusion(ctx context.Context, tenantID, parentRoleCode, childRoleCode string) (int64, error)
	ListRoleInclusions(ctx context.Context, tenantID string) ([]domain.RoleInclusionLink, error)
	RemoveRoleInclusion(ctx context.Context, tenantID, parentRoleCode, childRoleCode string) (int64, error)
}

func (m *MemoryPolicyAdminStore) AddRoleInclusion(_ context.Context, tenantID, parentRoleCode, childRoleCode string) (int64, error) {
	return m.store.addRoleInclusion(tenantID, parentRoleCode, childRoleCode, true)
}

func (m *MemoryPolicyAdminStore) ListRoleInclusions(_ context.Context, tenantID string) ([]domain.RoleInclusionLink, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return nil, domain.ErrTenantNotFound
	}
	return slices.Clone(td.roleInclusions), nil
}

func (m *MemoryPolicyAdminStore) RemoveRoleInclusion(_ context.Context, tenantID, parentRoleCode, childRoleCode string) (int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	before := len(td.roleInclusions)
	td.roleInclusions = slices.DeleteFunc(td.roleInclusions, func(l domain.RoleInclusionLink) bool {
		return l.ParentRoleCode == parentRoleCode && l.ChildRoleCode == childRoleCode
	})
	if len(td.roleInclusions) == before {
		return 0, domain.ErrNotFound
	}
	td.revision++
	return td.revision, nil
}

// AddRoleInclusion records parentRoleCode -> childRoleCode inheritance after checking for cycles.
func (s *MemoryStore) AddRoleInclusion(tenantID, parentRoleCode, childRoleCode string) (int64, error) {
	return s.addRoleInclusion(tenantID, parentRoleCode, childRoleCode, false)
}

func (s *MemoryStore) addRoleInclusion(tenantID, parentRoleCode, childRoleCode string, requireRole bool) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	td, ok := s.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	if requireRole && (!td.hasRole(parentRoleCode) || !td.hasRole(childRoleCode)) {
		return 0, domain.ErrNotFound
	}
	link := domain.RoleInclusionLink{ParentRoleCode: parentRoleCode, ChildRoleCode: childRoleCode}
	if slices.Contains(td.roleInclusions, link) {
		return 0, domain.ErrConflict
	}
	if link.CreatesCycle(td.roleInclusions) {
		return 0, domain.ErrRoleCycle
	}
	td.roleInclusions = append(td.roleInclusions, link)
	td.revision++
	return td.revision, nil
}
