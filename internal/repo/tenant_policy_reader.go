package repo

import (
	"context"
	"slices"
	"time"

	"github.com/apus-run/authzly/internal/domain"
)

// TenantPolicyReader loads consistent per-tenant policy snapshots and verifies monotonic revisions.
type TenantPolicyReader interface {
	// CheckRevision verifies both the tenant revision and the next grant boundary
	// against the store's clock.
	CheckRevision(ctx context.Context, tenantID string, loadedRev int64, nextBoundary *time.Time) (upToDate bool, currentRev int64, err error)

	// LoadTenantSnapshot projects all currently active RBAC and ABAC policies for tenantID
	// along with its monotonic revision and the next time-window boundary (if any).
	LoadTenantSnapshot(ctx context.Context, tenantID string) (*domain.TenantSnapshot, error)
}

var _ TenantPolicyReader = (*MemoryStore)(nil)

// CheckRevision implements TenantPolicyReader.
func (s *MemoryStore) CheckRevision(_ context.Context, tenantID string, loadedRev int64, nextBoundary *time.Time) (upToDate bool, currentRev int64, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	td, ok := s.tenants[tenantID]
	if !ok {
		return false, 0, domain.ErrTenantNotFound
	}
	if td.tenant.Status == domain.TenantStatusDisabled {
		return false, td.revision, domain.ErrTenantDisabled
	}
	now := s.nowFn()
	withinBoundary := nextBoundary == nil || now.Before(*nextBoundary)
	return td.revision == loadedRev && withinBoundary, td.revision, nil
}

// LoadTenantSnapshot implements TenantPolicyReader.
func (s *MemoryStore) LoadTenantSnapshot(_ context.Context, tenantID string) (*domain.TenantSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	td, ok := s.tenants[tenantID]
	if !ok {
		return nil, domain.ErrTenantNotFound
	}
	if td.tenant.Status == domain.TenantStatusDisabled {
		return nil, domain.ErrTenantDisabled
	}

	now := s.nowFn()
	var nextBoundary *time.Time
	activeAtSnapshot := func(window domain.ValidityWindow) bool {
		if next, ok := window.NextBoundary(now); ok && (nextBoundary == nil || next.Before(*nextBoundary)) {
			boundary := next
			nextBoundary = &boundary
		}
		return window.ActiveAt(now)
	}

	activeRoles := make([]domain.SubjectRoleBinding, 0, len(td.subjectRoles))
	for _, sr := range td.subjectRoles {
		if activeAtSnapshot(sr.Validity()) {
			activeRoles = append(activeRoles, sr)
		}
	}

	activeOverrides := make([]domain.SubjectOverrideRule, 0, len(td.subjectOverrides))
	for _, ov := range td.subjectOverrides {
		if activeAtSnapshot(ov.Validity()) {
			activeOverrides = append(activeOverrides, ov)
		}
	}

	enabledABAC := make([]domain.ABACPolicy, 0, len(td.abacPolicies))
	for i := range td.abacPolicies {
		if td.abacPolicies[i].Enabled {
			enabledABAC = append(enabledABAC, td.abacPolicies[i])
		}
	}

	set, err := td.policySet.Clone()
	if err != nil {
		return nil, err
	}
	return &domain.TenantSnapshot{
		PolicySet:        set,
		TenantID:         tenantID,
		DecisionMode:     td.tenant.DecisionMode,
		Revision:         td.revision,
		NextBoundary:     nextBoundary,
		RoleInclusions:   slices.Clone(td.roleInclusions),
		RolePolicies:     slices.Clone(td.rolePolicies),
		SubjectRoles:     activeRoles,
		SubjectOverrides: activeOverrides,
		ABACPolicies:     enabledABAC,
	}, nil
}
