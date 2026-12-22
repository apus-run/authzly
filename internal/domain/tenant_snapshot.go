package domain

import (
	"fmt"
	"time"

	"github.com/apus-run/authzly/core/policy"
)

// TenantSnapshot is an immutable, revision-tagged projection of all active policies
// for a single tenant at a consistent point in time.
type TenantSnapshot struct {
	PolicySet        policy.Set
	TenantID         string
	DecisionMode     DecisionMode
	Revision         int64
	NextBoundary     *time.Time
	RoleInclusions   []RoleInclusionLink
	RolePolicies     []RolePolicyRule
	SubjectRoles     []SubjectRoleBinding
	SubjectOverrides []SubjectOverrideRule
	ABACPolicies     []ABACPolicy
}

// PolicyChangeEvent is broadcast across cluster nodes after a tenant's revision increments.
type PolicyChangeEvent struct {
	TenantID string `json:"tenant_id"`
	Revision int64  `json:"revision"`
}

// ValidateFor checks the tenant and rule values before a snapshot can be
// installed. Unknown effects must never fall through to an allow rule.
func (s *TenantSnapshot) ValidateFor(tenantID string) error {
	if s == nil || tenantID == "" || s.TenantID != tenantID {
		return fmt.Errorf("invalid snapshot for tenant %q", tenantID)
	}
	if s.DecisionMode != "" && !s.DecisionMode.Valid() {
		return fmt.Errorf("invalid decision mode %q", s.DecisionMode)
	}
	for _, rule := range s.RolePolicies {
		if !rule.Effect.Valid() {
			return fmt.Errorf("invalid policy effect for role %q", rule.RoleCode)
		}
	}
	for _, rule := range s.SubjectOverrides {
		if !rule.Effect.Valid() {
			return fmt.Errorf("invalid subject override effect %q", rule.Effect)
		}
	}
	for i := range s.ABACPolicies {
		p := &s.ABACPolicies[i]
		if p.Enabled && (p.TenantID != tenantID || !p.Effect.Valid()) {
			return fmt.Errorf("invalid tenant or effect for ABAC policy %q", p.ID)
		}
	}
	return nil
}
