//go:build integration

package dao_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao"
)

func TestVersionMigrationAndLegacyWriters(t *testing.T) {
	conn := postgresTestDB(t)
	ctx := t.Context()
	applyVersionsMigration(t, conn, "down")
	// Simulate an existing installation and a writer still running the old API.
	const legacySQL = `UPDATE authz_policy_state SET policy_set='{"resources":[{"kind":"doc","actions":["read"]}],"policies":[]}', revision=revision+1 WHERE tenant_id='default'`
	require.NoError(t, conn.Exec(legacySQL).Error)
	applyVersionsMigration(t, conn, "up")
	store := dao.NewPolicyAdminStore(testDBProvider{conn: conn})
	versions, ok := store.(repo.PolicyVersionStore)
	require.True(t, ok)
	initial, err := versions.GetPolicyVersion(ctx, "default", 2)
	require.NoError(t, err)
	require.Equal(t, "baseline", initial.Operation)
	require.Len(t, initial.Set.Resources, 1)
	require.NoError(t, conn.Exec(legacySQL).Error)
	_, _, err = store.CreateTenant(ctx, domain.Tenant{ID: "other", Name: "Other"})
	require.NoError(t, err)
	_, err = versions.GetPolicyVersion(ctx, "other", 3)
	require.ErrorIs(t, err, domain.ErrNotFound)
	empty := policy.Set{Resources: []policy.ResourceType{}, Policies: []policy.Policy{}}
	rev, err := store.ReplacePolicySet(ctx, "default", 3, empty)
	require.NoError(t, err)
	change := domain.PolicyChange{Actor: "app:ops", RequestID: "req", SourceRevision: 2}
	rev, err = versions.PublishPolicySet(ctx, "default", rev, initial.Set, change)
	require.NoError(t, err)
	require.Equal(t, int64(5), rev)
	page, err := versions.ListPolicyVersions(ctx, "default", 0, 2)
	require.NoError(t, err)
	require.Len(t, page, 2)
	require.Equal(t, change, page[0].PolicyChange)
	require.Equal(t, "rollback", page[0].Operation)
	tail, err := versions.ListPolicyVersions(ctx, "default", 4, 20)
	require.NoError(t, err)
	require.Len(t, tail, 2)
	require.Equal(t, "publish", tail[0].Operation)
	require.Empty(t, tail[0].Actor)
	// A failed audit annotation must roll back the CAS, trigger and document.
	require.NoError(t, conn.Exec("ALTER TABLE authz_policy_versions ADD CONSTRAINT reject_test_actor CHECK (actor <> 'rejected')").Error)
	_, err = versions.PublishPolicySet(ctx, "default", rev, empty, domain.PolicyChange{Actor: "rejected"})
	require.Error(t, err)
	current, currentRev, err := store.GetPolicySet(ctx, "default")
	require.NoError(t, err)
	require.Equal(t, rev, currentRev)
	require.Equal(t, initial.Set, current)
	_, err = versions.GetPolicyVersion(ctx, "default", rev+1)
	require.ErrorIs(t, err, domain.ErrNotFound)
	audit := dao.NewAuditDAO(testDBProvider{conn: conn})
	require.NoError(t, audit.BatchInsertAuditLogs(ctx, []domain.AuditLog{{TenantID: "default", Revision: rev, Effect: "deny", Action: "read", SubjectID: "s", Resource: "doc"}}))
	records, err := audit.ListAuditLogs(ctx, domain.AuditLogFilter{TenantID: "default"})
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.Equal(t, rev, records[0].Revision)
}
