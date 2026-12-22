package dao

import (
	"github.com/apus-run/gala/components/db"

	"github.com/apus-run/authzly/internal/repo"
)

// policyAdminStore exposes only the operations used by the control service.
// Each table DAO owns its queries and transaction boundaries.
type policyAdminStore struct {
	repo.TenantStore
	repo.RoleStore
	repo.RoleInclusionStore
	repo.RolePolicyStore
	repo.SubjectRoleStore
	repo.SubjectOverrideStore
	repo.ABACPolicyStore
	repo.PolicyStateStore
	repo.PolicyPublisher
	repo.PolicyVersionReader
}

var _ repo.PolicyVersionStore = (*policyAdminStore)(nil)

// NewPolicyAdminStore assembles PostgreSQL repositories backed by the request's provider.
func NewPolicyAdminStore(provider db.Provider) repo.PolicyAdminStore {
	state := NewPolicyStateDAO(provider)
	return &policyAdminStore{
		TenantStore:          NewTenantDAO(provider),
		RoleStore:            NewRoleDAO(provider),
		RoleInclusionStore:   NewRoleInclusionDAO(provider),
		RolePolicyStore:      NewRolePolicyDAO(provider),
		SubjectRoleStore:     NewSubjectRoleDAO(provider),
		SubjectOverrideStore: NewSubjectOverrideDAO(provider),
		ABACPolicyStore:      NewABACPolicyDAO(provider),
		PolicyStateStore:     state,
		PolicyPublisher:      state,
		PolicyVersionReader:  NewPolicyVersionDAO(provider),
	}
}
