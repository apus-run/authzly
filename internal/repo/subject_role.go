package repo

import (
	"context"
	"slices"

	"github.com/apus-run/authzly/internal/domain"
)

// SubjectRoleStore manages role assignments with optional validity periods.
type SubjectRoleStore interface {
	AssignSubjectRole(ctx context.Context, tenantID string, binding domain.SubjectRoleBinding) (int64, error)
	ListSubjectRoles(ctx context.Context, tenantID, subjectID string) ([]domain.SubjectRoleBinding, error)
	RevokeSubjectRole(ctx context.Context, tenantID, subjectID, roleCode string) (int64, error)
}

func (m *MemoryPolicyAdminStore) AssignSubjectRole(_ context.Context, tenantID string, binding domain.SubjectRoleBinding) (int64, error) {
	return m.store.addSubjectRole(tenantID, binding, true)
}

func (m *MemoryPolicyAdminStore) ListSubjectRoles(_ context.Context, tenantID, subjectID string) ([]domain.SubjectRoleBinding, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return nil, domain.ErrTenantNotFound
	}
	out := make([]domain.SubjectRoleBinding, 0)
	for _, sr := range td.subjectRoles {
		if subjectID == "" || sr.SubjectID == subjectID {
			out = append(out, sr)
		}
	}
	return out, nil
}

func (m *MemoryPolicyAdminStore) RevokeSubjectRole(_ context.Context, tenantID, subjectID, roleCode string) (int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	before := len(td.subjectRoles)
	td.subjectRoles = slices.DeleteFunc(td.subjectRoles, func(sr domain.SubjectRoleBinding) bool {
		return sr.SubjectID == subjectID && sr.RoleCode == roleCode
	})
	if len(td.subjectRoles) == before {
		return 0, domain.ErrNotFound
	}
	td.revision++
	return td.revision, nil
}

// AddSubjectRole binds a subject to a role (with optional validity window) and increments revision.
func (s *MemoryStore) AddSubjectRole(tenantID string, binding domain.SubjectRoleBinding) (int64, error) {
	return s.addSubjectRole(tenantID, binding, false)
}

func (s *MemoryStore) addSubjectRole(tenantID string, binding domain.SubjectRoleBinding, requireRole bool) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	td, ok := s.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	if requireRole && (!td.hasRole(binding.RoleCode)) {
		return 0, domain.ErrNotFound
	}
	for i, v := range td.subjectRoles {
		if v.SubjectID == binding.SubjectID && v.RoleCode == binding.RoleCode {
			td.subjectRoles[i] = binding
			td.revision++
			return td.revision, nil
		}
	}
	td.subjectRoles = append(td.subjectRoles, binding)
	td.revision++
	return td.revision, nil
}
