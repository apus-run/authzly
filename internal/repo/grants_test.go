package repo_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
)

func TestRenewGrantReplacesWindow(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"role", "override"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			clock := func() time.Time { return now }
			mem := repo.NewMemoryStore(repo.WithClock(clock))
			mgr, err := cache.NewTenantManager(mem, cache.WithClock(clock))
			require.NoError(t, err)
			store := repo.NewMemoryPolicyAdminStore(mem)
			const tenant = "default"
			rule := domain.RolePolicyRule{RoleCode: "reader", Resource: "doc:42", Action: "read", Effect: domain.EffectAllow}
			_, _, err = store.CreateRole(ctx, domain.Role{TenantID: tenant, Code: rule.RoleCode, Name: "Reader"})
			require.NoError(t, err)
			for range 2 {
				_, err = store.AddRolePolicy(ctx, tenant, rule)
				require.NoError(t, err)
			}
			rules, err := store.ListRolePolicies(ctx, tenant, "")
			require.NoError(t, err)
			require.Equal(t, []domain.RolePolicyRule{rule}, rules)
			assign := func(exp *time.Time, reason string) int64 {
				t.Helper()
				var rev int64
				var grantErr error
				if kind == "role" {
					rev, grantErr = store.AssignSubjectRole(ctx, tenant, domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: rule.RoleCode, ExpiresAt: exp})
				} else {
					rev, grantErr = store.SetSubjectOverride(ctx, tenant, domain.SubjectOverrideRule{SubjectID: "alice", Resource: rule.Resource, Action: rule.Action, Effect: rule.Effect, ExpiresAt: exp, Reason: reason})
				}
				require.NoError(t, grantErr)
				return rev
			}
			check := func(allowed bool) {
				t.Helper()
				d, checkErr := mgr.Check(ctx, core.Request{TenantID: tenant, Subject: "alice", Resource: rule.Resource, Action: rule.Action})
				require.NoError(t, checkErr)
				require.Equal(t, allowed, d.Allowed)
			}
			check(false)
			first := assign(nil, "permanent")
			check(true)
			expires := now.Add(time.Minute)
			require.Equal(t, first+1, assign(&expires, "temporary"))
			check(true)
			now = expires
			check(false)
			if kind == "role" {
				rows, listErr := store.ListSubjectRoles(ctx, tenant, "alice")
				require.NoError(t, listErr)
				require.Len(t, rows, 1)
				require.Equal(t, &expires, rows[0].ExpiresAt)
			} else {
				rows, listErr := store.ListSubjectOverrides(ctx, tenant, "alice")
				require.NoError(t, listErr)
				require.Len(t, rows, 1)
				require.Equal(t, "temporary", rows[0].Reason)
			}
			assign(nil, "restored")
			check(true)
		})
	}
}

func TestGrantKeysAndCascade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	mem := repo.NewMemoryStore()
	store := repo.NewMemoryPolicyAdminStore(mem)
	mem.UpsertTenant(domain.Tenant{ID: "other", Status: domain.TenantStatusActive})
	for _, tenant := range []string{"default", "other"} {
		for _, role := range []string{"reader", "editor"} {
			_, _, err := store.CreateRole(ctx, domain.Role{TenantID: tenant, Code: role, Name: role})
			require.NoError(t, err)
		}
		_, err := store.AddRoleInclusion(ctx, tenant, "editor", "reader")
		require.NoError(t, err)
		_, err = store.AddRoleInclusion(ctx, tenant, "editor", "reader")
		require.ErrorIs(t, err, domain.ErrConflict)
		_, err = store.AddRoleInclusion(ctx, tenant, "reader", "editor")
		require.ErrorIs(t, err, domain.ErrRoleCycle)
		for _, effect := range []domain.Effect{domain.EffectAllow, domain.EffectDeny} {
			_, err = store.SetSubjectOverride(ctx, tenant, domain.SubjectOverrideRule{SubjectID: "alice", Resource: "doc", Action: "read", Effect: effect})
			require.NoError(t, err)
		}
		_, err = store.AssignSubjectRole(ctx, tenant, domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "reader"})
		require.NoError(t, err)
	}
	_, err := store.RemoveSubjectOverride(ctx, "default", "alice", "doc", "read", domain.EffectAllow)
	require.NoError(t, err)
	_, err = store.DeleteRole(ctx, "default", "reader")
	require.NoError(t, err)
	for tenant, n := range map[string]int{"default": 0, "other": 1} {
		links, listErr := store.ListRoleInclusions(ctx, tenant)
		require.NoError(t, listErr)
		require.Len(t, links, n)
		bindings, listErr := store.ListSubjectRoles(ctx, tenant, "")
		require.NoError(t, listErr)
		require.Len(t, bindings, n)
		overrides, listErr := store.ListSubjectOverrides(ctx, tenant, "")
		require.NoError(t, listErr)
		require.Len(t, overrides, n+1)
		require.Equal(t, domain.EffectDeny, overrides[n].Effect)
	}
}

func TestAdminRejectsDeletedRolesWithoutBreakingStandalone(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const tenant = "default"
	mem := repo.NewMemoryStore()
	admin := repo.NewMemoryPolicyAdminStore(mem)
	for _, role := range []string{"editor", "reader"} {
		_, _, err := admin.CreateRole(ctx, domain.Role{TenantID: tenant, Code: role, Name: role})
		require.NoError(t, err)
	}
	rev, err := admin.DeleteRole(ctx, tenant, "reader")
	require.NoError(t, err)
	binding := domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "reader"}
	rule := domain.RolePolicyRule{RoleCode: "reader", Resource: "doc", Action: "read", Effect: domain.EffectAllow}
	_, err = admin.AssignSubjectRole(ctx, tenant, binding)
	require.ErrorIs(t, err, domain.ErrNotFound)
	_, err = admin.AddRolePolicy(ctx, tenant, rule)
	require.ErrorIs(t, err, domain.ErrNotFound)
	for _, link := range [][2]string{{"editor", "reader"}, {"reader", "editor"}} {
		_, err = admin.AddRoleInclusion(ctx, tenant, link[0], link[1])
		require.ErrorIs(t, err, domain.ErrNotFound)
	}
	snap, err := mem.LoadTenantSnapshot(ctx, tenant)
	require.NoError(t, err)
	require.Equal(t, rev, snap.Revision)
	require.Empty(t, snap.SubjectRoles)
	require.Empty(t, snap.RoleInclusions)
	require.Empty(t, snap.RolePolicies)
	_, err = mem.AddSubjectRole(tenant, binding)
	require.NoError(t, err)
	_, err = mem.AddRolePolicy(tenant, rule)
	require.NoError(t, err)
	_, err = mem.AddRoleInclusion(tenant, "editor", "reader")
	require.NoError(t, err)
}
