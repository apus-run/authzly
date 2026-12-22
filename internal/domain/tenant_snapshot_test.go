package domain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/domain"
)

func TestSnapshotRejectsInvalidRules(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		snap *domain.TenantSnapshot
	}{
		{"missing", nil},
		{"different tenant", &domain.TenantSnapshot{TenantID: "other"}},
		{"invalid mode", &domain.TenantSnapshot{TenantID: "acme", DecisionMode: "unknown"}},
		{"missing role effect", &domain.TenantSnapshot{TenantID: "acme", RolePolicies: []domain.RolePolicyRule{{}}}},
		{"invalid override", &domain.TenantSnapshot{TenantID: "acme", SubjectOverrides: []domain.SubjectOverrideRule{{Effect: "unknown"}}}},
		{"foreign ABAC rule", &domain.TenantSnapshot{TenantID: "acme", ABACPolicies: []domain.ABACPolicy{
			{TenantID: "other", Enabled: true, Effect: domain.EffectAllow},
		}}},
		{"invalid ABAC effect", &domain.TenantSnapshot{TenantID: "acme", ABACPolicies: []domain.ABACPolicy{
			{TenantID: "acme", Enabled: true, Effect: "unknown"},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Error(t, tc.snap.ValidateFor("acme"))
		})
	}
}
