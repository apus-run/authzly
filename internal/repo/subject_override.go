package repo

import (
	"context"
	"slices"

	"github.com/apus-run/authzly/internal/domain"
)

// SubjectOverrideStore manages direct allow and deny rules for subjects.
type SubjectOverrideStore interface {
	SetSubjectOverride(ctx context.Context, tenantID string, override domain.SubjectOverrideRule) (int64, error)
	ListSubjectOverrides(ctx context.Context, tenantID, subjectID string) ([]domain.SubjectOverrideRule, error)
	RemoveSubjectOverride(ctx context.Context, tenantID, subjectID, resource, action string, effect domain.Effect) (int64, error)
}

func (m *MemoryPolicyAdminStore) SetSubjectOverride(_ context.Context, tenantID string, override domain.SubjectOverrideRule) (int64, error) {
	return m.store.AddSubjectOverride(tenantID, override)
}

func (m *MemoryPolicyAdminStore) ListSubjectOverrides(_ context.Context, tenantID, subjectID string) ([]domain.SubjectOverrideRule, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return nil, domain.ErrTenantNotFound
	}
	out := make([]domain.SubjectOverrideRule, 0)
	for _, ov := range td.subjectOverrides {
		if subjectID == "" || ov.SubjectID == subjectID {
			out = append(out, ov)
		}
	}
	return out, nil
}

func (m *MemoryPolicyAdminStore) RemoveSubjectOverride(_ context.Context, tenantID, subjectID, resource, action string, effect domain.Effect) (int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	before := len(td.subjectOverrides)
	td.subjectOverrides = slices.DeleteFunc(td.subjectOverrides, func(ov domain.SubjectOverrideRule) bool {
		return ov.SubjectID == subjectID && ov.Resource == resource && ov.Action == action && ov.Effect == effect
	})
	if len(td.subjectOverrides) == before {
		return 0, domain.ErrNotFound
	}
	td.revision++
	return td.revision, nil
}

// AddSubjectOverride adds a direct subject allow/deny override and increments revision.
func (s *MemoryStore) AddSubjectOverride(tenantID string, override domain.SubjectOverrideRule) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	td, ok := s.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	for i, v := range td.subjectOverrides {
		if v.SubjectID == override.SubjectID && v.Resource == override.Resource && v.Action == override.Action && v.Effect == override.Effect {
			td.subjectOverrides[i] = override
			td.revision++
			return td.revision, nil
		}
	}
	td.subjectOverrides = append(td.subjectOverrides, override)
	td.revision++
	return td.revision, nil
}
