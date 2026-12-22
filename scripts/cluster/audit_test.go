//go:build integration

package cluster_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/apus-run/authzly/internal/domain"
)

// Hold an insert open while the isolated database shuts down. This creates an
// actual lost batch without relying on a race against the periodic flush.
func TestReviewCluster(t *testing.T) {
	c, stopPG, _ := setup(t)
	t.Cleanup(client.CloseIdleConnections)
	c.strict.publish(t, 1, "allow")
	c.strict.awaitAudit(t, "/operations", "default", 1)
	db, err := gorm.Open(postgres.Open(c.dsn), &gorm.Config{})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	tx, err := pool.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(t.Context(), "LOCK TABLE authz_audit_logs IN ACCESS EXCLUSIVE MODE")
	require.NoError(t, err)
	c.a.expect(t, 2, true)
	require.Eventually(t, func() bool {
		var waiting bool
		query := `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation='authz_audit_logs'::regclass AND NOT granted)`
		return tx.QueryRowContext(t.Context(), query).Scan(&waiting) == nil && waiting
	}, 3*time.Second, 20*time.Millisecond)
	stopPG()
	c.a.metric(t, "authz_audit_dropped_total 1")
	c.startPG()
	c.a.ready(t, true)
	c.b.ready(t, true)
	const audit = "/api/v1/admin/audit-logs"
	const filter = "?tenant_id=default&subject_id=user%3Aalice"
	typed := strings.TrimSuffix(item, "}") + `,"explain":true}`
	legacy := `{"tenant_id":"default","subject":"user:alice","resource":"doc:42","action":"read","explain":true}`
	c.a.must(t, "POST", checkPath, typed, 200)
	c.a.must(t, "POST", checkPath, legacy, 200)
	c.a.must(t, "PUT", publishPath, document(1, "deny"), 409)
	c.stopA()
	var records struct {
		Data struct{ Logs []domain.AuditLog }
	}
	require.NoError(t, json.Unmarshal(c.b.must(t, "GET", audit+filter, "", 200), &records))
	require.Len(t, records.Data.Logs, 2)
	for i := range records.Data.Logs {
		row := &records.Data.Logs[i]
		require.Equal(t, "user:alice", row.SubjectID)
		require.Equal(t, "doc:42", row.Resource)
		require.Equal(t, int64(2), row.Revision)
		switch row.RequestMode {
		case "typed":
			require.True(t, row.Allowed)
			require.Equal(t, "alice", row.SubjectRawID)
			require.Equal(t, "doc", row.ResourceKind)
			require.Len(t, row.Sources, 2)
			require.Equal(t, "read-doc", row.Sources[1].PolicyID)
		case "legacy":
			require.False(t, row.Allowed)
			require.Equal(t, "user:alice", row.SubjectRawID)
			require.Equal(t, "doc:42", row.ResourceRawID)
		default:
			t.Fatal("lost original request mode")
		}
	}
	require.NoError(t, json.Unmarshal(c.b.must(t, "GET", audit+filter+"&request_mode=typed", "", 200), &records))
	require.Len(t, records.Data.Logs, 1)
	var ops struct {
		Data struct{ Logs []domain.OperationLog }
	}
	require.NoError(t, json.Unmarshal(c.b.must(t, "GET", audit+"/operations?tenant_id=default&target=policy-set", "", 200), &ops))
	require.Len(t, ops.Data.Logs, 2)
	outcomes := make([]string, 0, len(ops.Data.Logs))
	for i := range ops.Data.Logs {
		event := &ops.Data.Logs[i]
		require.True(t, strings.HasPrefix(event.Actor, "app:"))
		require.Equal(t, "ReplacePolicySet", event.Operation)
		outcomes = append(outcomes, event.Result)
	}
	require.ElementsMatch(t, []string{"success", "conflict"}, outcomes)
	t.Log("confirmed one interrupted insert, resumed writes and cross-node reads after graceful shutdown")
}

// Reject only the audit inserts, leaving authorization and policy tables healthy.
func TestRequiredEvidence(t *testing.T) {
	c, _, _ := setupWithRequirements(t, true)
	t.Cleanup(client.CloseIdleConnections)
	db, err := gorm.Open(postgres.Open(c.dsn), &gorm.Config{})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	exec := func(sql string) {
		t.Helper()
		_, e := pool.ExecContext(t.Context(), sql)
		require.NoError(t, e)
	}
	c.a.must(t, "PUT", publishPath, document(1, "deny"), 400)
	exec("ALTER TABLE authz_operation_logs ADD CONSTRAINT fail_success CHECK(result <> 'success') NOT VALID")
	c.a.must(t, "PUT", publishPath, document(1, "allow"), 503)
	c.a.must(t, "POST", "/api/v1/admin/roles", `{"tenant_id":"default","code":"reader","name":"reader"}`, 503)
	var baseline struct{ Data struct{ Revision int64 } }
	require.NoError(t, json.Unmarshal(c.b.must(t, "GET", publishPath+"?tenant_id=default", "", 200), &baseline))
	require.Equal(t, int64(1), baseline.Data.Revision)
	require.NotContains(t, string(c.b.must(t, "GET", "/api/v1/admin/roles?tenant_id=default", "", 200)), "reader")
	exec("ALTER TABLE authz_operation_logs DROP CONSTRAINT fail_success")
	c.b.publish(t, 1, "allow")
	c.b.must(t, "POST", publishPath+"/rollback", `{"tenant_id":"default","revision":2,"target_revision":1}`, 400)
	c.b.expect(t, 2, true)
	exec("ALTER TABLE authz_audit_logs ADD CONSTRAINT fail_audit CHECK(false) NOT VALID")
	c.b.must(t, "POST", checkPath, item, 503)
	batch := "{\"items\":[" + item + "," + item + "]}"
	c.b.must(t, "POST", "/api/v1/authz/batch-check", batch, 503)
	c.b.metric(t, "authz_audit_dropped_total 3")
	c.b.metric(t, "authz_audit_blocked_total 2")
	c.a.metric(t, "authz_audit_blocked_total 2")
	exec("ALTER TABLE authz_audit_logs DROP CONSTRAINT fail_audit")
	c.b.must(t, "POST", "/api/v1/authz/batch-check", batch, 200)
	var decisions, successes int
	require.NoError(t, pool.QueryRowContext(t.Context(), "SELECT count(*) FROM authz_audit_logs").Scan(&decisions))
	require.Equal(t, 3, decisions)
	require.NoError(t, pool.QueryRowContext(t.Context(), "SELECT count(*) FROM authz_operation_logs WHERE result='success'").Scan(&successes))
	require.Equal(t, 1, successes)
}
