//go:build integration

package dao_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo/dao"
)

func TestPolicyAdminStore_TenantsAndPolicies(t *testing.T) {
	ctx := t.Context()
	db := postgresTestDB(t)
	admin := dao.NewPolicyAdminStore(testDBProvider{conn: db})
	reader := dao.NewTenantPolicyReaderFromGorm(db)
	tenant, rev, err := admin.CreateTenant(ctx, domain.Tenant{ID: "acme", Name: "Acme"})
	require.NoError(t, err)
	require.Equal(t, int64(1), rev)
	require.Equal(t, domain.TenantStatusActive, tenant.Status)
	require.False(t, tenant.CreatedAt.IsZero())

	updated, rev, err := admin.UpdateTenant(ctx, domain.Tenant{ID: tenant.ID, Name: "Renamed"})
	require.NoError(t, err)
	require.Equal(t, int64(2), rev)
	require.Equal(t, "Renamed", updated.Name)
	require.Equal(t, tenant.DecisionMode, updated.DecisionMode)
	require.Equal(t, tenant.Status, updated.Status)
	tenants, err := admin.ListTenants(ctx)
	require.NoError(t, err)
	require.Len(t, tenants, 2)
	require.Equal(t, updated, tenants[0])
	_, _, err = admin.UpdateTenant(ctx, domain.Tenant{ID: "unknown"})
	require.ErrorIs(t, err, domain.ErrTenantNotFound)

	rule, rev, err := admin.CreateABACPolicy(ctx, domain.ABACPolicy{
		ID: "owner", TenantID: tenant.ID, Name: "Owner", Resource: "doc", Action: "read",
		Expression: "true", Effect: domain.EffectAllow, Enabled: true, Priority: 10,
	})
	require.NoError(t, err)
	require.Equal(t, int64(3), rev)
	require.Equal(t, 1, rule.Version)
	rule.Enabled = false
	rule.Priority = 0
	updatedPolicy, rev, err := admin.UpdateABACPolicy(ctx, rule)
	require.NoError(t, err)
	require.Equal(t, int64(4), rev)
	rule.Version++
	require.Equal(t, rule, updatedPolicy)
	policies, err := admin.ListABACPolicies(ctx, tenant.ID)
	require.NoError(t, err)
	require.Equal(t, []domain.ABACPolicy{rule}, policies)
	snapshot, err := reader.LoadTenantSnapshot(ctx, tenant.ID)
	require.NoError(t, err)
	require.Empty(t, snapshot.ABACPolicies)
	_, err = admin.DeleteABACPolicy(ctx, "default", rule.ID)
	require.ErrorIs(t, err, domain.ErrNotFound)
	rev, err = admin.DeleteABACPolicy(ctx, tenant.ID, rule.ID)
	require.NoError(t, err)
	require.Equal(t, int64(5), rev)
}

func TestPolicyAdminStore_RoleAndSubjectChanges(t *testing.T) {
	ctx := t.Context()
	db := postgresTestDB(t)
	admin := dao.NewPolicyAdminStore(testDBProvider{conn: db})
	const tenant = "default"
	revision := int64(1)
	changed := func(rev int64, err error) {
		t.Helper()
		require.NoError(t, err)
		revision++
		require.Equal(t, revision, rev)
	}
	for _, code := range []string{"viewer", "admin"} {
		role, rev, err := admin.CreateRole(ctx, domain.Role{TenantID: tenant, Code: code, Name: code})
		changed(rev, err)
		require.Positive(t, role.ID)
		require.False(t, role.CreatedAt.IsZero())
	}
	_, _, err := admin.CreateRole(ctx, domain.Role{TenantID: tenant, Code: "admin"})
	require.ErrorIs(t, err, domain.ErrConflict)
	roles, err := admin.ListRoles(ctx, tenant)
	require.NoError(t, err)
	require.Len(t, roles, 2)
	require.Equal(t, "admin", roles[0].Code)
	changed(admin.AddRoleInclusion(ctx, tenant, "admin", "viewer"))
	_, err = admin.AddRoleInclusion(ctx, tenant, "viewer", "admin")
	require.ErrorIs(t, err, domain.ErrRoleCycle)
	links, err := admin.ListRoleInclusions(ctx, tenant)
	require.NoError(t, err)
	require.Equal(t, []domain.RoleInclusionLink{{ParentRoleCode: "admin", ChildRoleCode: "viewer"}}, links)
	rule := domain.RolePolicyRule{RoleCode: "viewer", Resource: "doc", Action: "read", Effect: domain.EffectAllow}
	changed(admin.AddRolePolicy(ctx, tenant, rule))
	changed(admin.AddRolePolicy(ctx, tenant, rule))
	rules, err := admin.ListRolePolicies(ctx, tenant, "viewer")
	require.NoError(t, err)
	require.Equal(t, []domain.RolePolicyRule{rule}, rules)

	expired := time.Unix(1, 0)
	binding := domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "admin", ExpiresAt: &expired}
	changed(admin.AssignSubjectRole(ctx, tenant, binding))
	binding.ExpiresAt = nil
	changed(admin.AssignSubjectRole(ctx, tenant, binding))
	bindings, err := admin.ListSubjectRoles(ctx, tenant, "alice")
	require.NoError(t, err)
	require.Equal(t, []domain.SubjectRoleBinding{binding}, bindings)
	override := domain.SubjectOverrideRule{SubjectID: "alice", Resource: "doc", Action: "read", Effect: domain.EffectDeny}
	changed(admin.SetSubjectOverride(ctx, tenant, override))
	override.Reason = "suspended"
	changed(admin.SetSubjectOverride(ctx, tenant, override))
	overrides, err := admin.ListSubjectOverrides(ctx, tenant, "alice")
	require.NoError(t, err)
	require.Equal(t, []domain.SubjectOverrideRule{override}, overrides)
	changed(admin.RemoveSubjectOverride(ctx, tenant, "alice", "doc", "read", domain.EffectDeny))
	changed(admin.RevokeSubjectRole(ctx, tenant, "alice", "admin"))
	changed(admin.RemoveRolePolicy(ctx, tenant, rule))
	changed(admin.RemoveRoleInclusion(ctx, tenant, "admin", "viewer"))
	changed(admin.DeleteRole(ctx, tenant, "viewer"))
}

func TestPolicyDAOsShareCallerTransaction(t *testing.T) {
	ctx := t.Context()
	conn := postgresTestDB(t)
	tx := conn.Begin()
	require.NoError(t, tx.Error)
	defer func() { _ = tx.Rollback() }()
	provider := testDBProvider{conn: tx}
	const tenant = "default"

	_, rev, err := dao.NewRoleDAO(provider).CreateRole(ctx, domain.Role{TenantID: tenant, Code: "viewer", Name: "Viewer"})
	require.NoError(t, err)
	require.Equal(t, int64(2), rev)
	rev, err = dao.NewSubjectRoleDAO(provider).AssignSubjectRole(ctx, tenant, domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "viewer"})
	require.NoError(t, err)
	require.Equal(t, int64(3), rev)
	set := policy.Set{Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}}, Policies: []policy.Policy{}}
	rev, err = dao.NewPolicyStateDAO(provider).PublishPolicySet(ctx, tenant, rev, set, domain.PolicyChange{Actor: "operator"})
	require.NoError(t, err)
	require.Equal(t, int64(4), rev)
	release, err := dao.NewPolicyVersionDAO(provider).GetPolicyVersion(ctx, tenant, rev)
	require.NoError(t, err)
	require.Equal(t, "operator", release.Actor)
	require.Equal(t, set, release.Set)
	require.NoError(t, tx.Rollback().Error)

	outside := testDBProvider{conn: conn}
	snap, err := dao.NewTenantPolicyReader(outside).LoadTenantSnapshot(ctx, tenant)
	require.NoError(t, err)
	require.Equal(t, int64(1), snap.Revision)
	require.Empty(t, snap.SubjectRoles)
	require.Empty(t, snap.PolicySet.Resources)
	roles, err := dao.NewRoleDAO(outside).ListRoles(ctx, tenant)
	require.NoError(t, err)
	require.Empty(t, roles)
	_, err = dao.NewPolicyVersionDAO(outside).GetPolicyVersion(ctx, tenant, rev)
	require.ErrorIs(t, err, domain.ErrNotFound)
}

func TestRoleDAO_RevisionRollback(t *testing.T) {
	ctx := t.Context()
	db := postgresTestDB(t)
	role := domain.Role{TenantID: "default", Code: "admin", Name: "Admin"}
	tx := db.Begin()
	require.NoError(t, tx.Error)
	_, rev, err := dao.NewRoleDAO(testDBProvider{conn: tx}).CreateRole(ctx, role)
	require.NoError(t, tx.Rollback().Error)
	require.NoError(t, err)
	require.Equal(t, int64(2), rev)
	fresh, _, err := dao.NewTenantPolicyReaderFromGorm(db).CheckRevision(ctx, "default", 1, nil)
	require.NoError(t, err)
	require.True(t, fresh)

	// An increment failure must roll back the preceding insert too.
	require.NoError(t, db.Exec("DELETE FROM authz_policy_state WHERE tenant_id = 'default'").Error)
	roleDAO := dao.NewRoleDAO(testDBProvider{conn: db})
	_, rev, err = roleDAO.CreateRole(ctx, role)
	require.ErrorIs(t, err, domain.ErrTenantNotFound)
	require.Zero(t, rev)
	roles, err := roleDAO.ListRoles(ctx, "default")
	require.NoError(t, err)
	require.Empty(t, roles)
}
