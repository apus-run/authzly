//go:build integration

package dao_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo/dao"
)

func TestReviewMigrationMixedWriters(t *testing.T) {
	conn := postgresTestDB(t)
	ctx := t.Context()
	applyReviewMigration(t, conn, "down")
	const legacy = `INSERT INTO authz_audit_logs(tenant_id,subject_id,resource,action,allowed,effect,reason)
		VALUES ('default','user:alice','doc:42','read',false,'deny','default deny')`
	require.NoError(t, conn.Exec(legacy).Error)
	applyReviewMigration(t, conn, "up")
	require.NoError(t, conn.Exec(legacy).Error)

	store := dao.NewAuditDAO(testDBProvider{conn: conn})
	row := domain.AuditLog{
		TenantID: "default", RequestID: "r1", Revision: 5, SubjectID: "user:alice", Resource: "doc:42", Action: "read",
		SubjectKind: "user", SubjectRawID: "alice", ResourceKind: "doc", ResourceRawID: "42", RequestMode: "typed",
		Effect: "deny", Reason: "default deny", Sources: []core.Source{{Layer: "policy", Kind: "role", Principal: "role:reader", RolePath: []string{"role:editor", "role:reader"}, Outcome: "condition_false"}},
	}
	other := row
	other.TenantID = "other"
	require.NoError(t, store.BatchInsertAuditLogs(ctx, []domain.AuditLog{row, other}))
	filter := domain.AuditLogFilter{TenantID: "default", SubjectID: "user:alice"}
	logs, err := store.ListAuditLogs(ctx, filter)
	require.NoError(t, err)
	require.Len(t, logs, 3)
	require.Equal(t, row.Sources, logs[0].Sources)
	require.Equal(t, "alice", logs[0].SubjectRawID)
	require.Equal(t, "42", logs[0].ResourceRawID)
	for _, old := range logs[1:] {
		require.Empty(t, old.RequestMode)
		require.Empty(t, old.SubjectRawID)
		require.Empty(t, old.Sources)
	}
	filter.RequestID, filter.RequestMode = "r1", "typed"
	logs, err = store.ListAuditLogs(ctx, filter)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	filter.RequestMode = "legacy"
	logs, err = store.ListAuditLogs(ctx, filter)
	require.NoError(t, err)
	require.Empty(t, logs)

	op := domain.OperationLog{TenantID: "default", RequestID: "r1", Actor: "app:admin", Operation: "RevokeSubjectRole", Target: "user:alice", RoleCode: "reader", Result: "success", Revision: 6}
	require.NoError(t, store.BatchInsertOperationLogs(ctx, []domain.OperationLog{op}))
	f := domain.AuditLogFilter{TenantID: "default", Target: op.Target, Actor: op.Actor, RequestID: "r1", Operation: op.Operation}
	ops, err := store.ListOperationLogs(ctx, f)
	require.NoError(t, err)
	require.Len(t, ops, 1)
	require.Equal(t, op.Revision, ops[0].Revision)
	require.Equal(t, "reader", ops[0].RoleCode)
	f.TenantID = "other"
	ops, err = store.ListOperationLogs(ctx, f)
	require.NoError(t, err)
	require.Empty(t, ops)
	applyReviewMigration(t, conn, "down")
	require.NoError(t, conn.Exec(legacy).Error)
}
