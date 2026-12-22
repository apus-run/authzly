//go:build integration

package dao_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/repo/dao"
)

func TestTenantPolicyReader_PostgresIntegration(t *testing.T) {
	db := postgresTestDB(t)
	// Seed roles & transitive inheritance: admin -> editor -> viewer
	var adminID, editorID, viewerID int64
	if err := db.Raw(`INSERT INTO authz_roles (tenant_id, code, name) VALUES ('default', 'admin', 'Admin') RETURNING id`).Scan(&adminID).Error; err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	if err := db.Raw(`INSERT INTO authz_roles (tenant_id, code, name) VALUES ('default', 'editor', 'Editor') RETURNING id`).Scan(&editorID).Error; err != nil {
		t.Fatalf("insert editor: %v", err)
	}
	if err := db.Raw(`INSERT INTO authz_roles (tenant_id, code, name) VALUES ('default', 'viewer', 'Viewer') RETURNING id`).Scan(&viewerID).Error; err != nil {
		t.Fatalf("insert viewer: %v", err)
	}

	if err := db.Exec(`INSERT INTO authz_role_inclusions (tenant_id, parent_role_id, child_role_id) VALUES ('default', ?, ?), ('default', ?, ?)`, adminID, editorID, editorID, viewerID).Error; err != nil {
		t.Fatalf("insert inclusions: %v", err)
	}

	// DB cycle guard trigger must reject viewer -> admin
	if err := db.Exec(`INSERT INTO authz_role_inclusions (tenant_id, parent_role_id, child_role_id) VALUES ('default', ?, ?)`, viewerID, adminID).Error; err == nil {
		t.Fatalf("expected DB trigger to reject role inclusion cycle")
	}

	if err := db.Exec(`INSERT INTO authz_role_policies (tenant_id, role_id, resource, action, effect) VALUES ('default', ?, 'doc:1', 'read', 'allow')`, viewerID).Error; err != nil {
		t.Fatalf("insert role policy: %v", err)
	}
	if err := db.Exec(`INSERT INTO authz_subject_roles (tenant_id, subject_id, role_id) VALUES ('default', 'alice', ?)`, adminID).Error; err != nil {
		t.Fatalf("insert subject role: %v", err)
	}

	reader := dao.NewTenantPolicyReaderFromGorm(db)
	writer := dao.NewPolicyStateDAO(testDBProvider{conn: db})
	if _, err := writer.BumpRevision(context.Background(), "default"); err != nil {
		t.Fatalf("bump revision: %v", err)
	}

	mgr, err := cache.NewTenantManager(reader)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	dec, err := mgr.Check(context.Background(), core.Request{
		TenantID: "default", Subject: "alice", Resource: "doc:1", Action: "read",
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected transitive allow from PG snapshot, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}

	// Add a short-lived subject deny override with future valid_from and verify nextBoundary reload.
	validFrom := time.Now().UTC().Add(300 * time.Millisecond)
	if err := db.Exec(`INSERT INTO authz_subject_overrides (tenant_id, subject_id, resource, action, effect, valid_from) VALUES ('default', 'alice', 'doc:1', 'read', 'deny', ?)`, validFrom).Error; err != nil {
		t.Fatalf("insert subject override: %v", err)
	}
	if _, err := writer.BumpRevision(context.Background(), "default"); err != nil {
		t.Fatalf("bump revision: %v", err)
	}

	// Before valid_from: still allowed
	if dec, err := mgr.Check(context.Background(), core.Request{TenantID: "default", Subject: "alice", Resource: "doc:1", Action: "read"}); err != nil || !dec.Allowed {
		t.Fatalf("before valid_from: expected allow, got allowed=%v err=%v", dec.Allowed, err)
	}

	time.Sleep(400 * time.Millisecond)

	// After valid_from: nextBoundary triggers automatic reload -> denied
	if dec, err := mgr.Check(context.Background(), core.Request{TenantID: "default", Subject: "alice", Resource: "doc:1", Action: "read"}); err != nil || dec.Allowed {
		t.Fatalf("after valid_from: expected deny, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}
}

func TestTenantPolicyReader_TenantProjection(t *testing.T) {
	db := postgresTestDB(t)
	ctx := t.Context()
	reader := dao.NewTenantPolicyReaderFromGorm(db)
	writer := dao.NewPolicyStateDAO(testDBProvider{conn: db})
	require.NoError(t, db.Exec(`
		INSERT INTO authz_tenants(id, name, status) VALUES ('other','Other','active'),('off','Off','disabled');
		INSERT INTO authz_policy_state(tenant_id) VALUES ('other'), ('off');
		INSERT INTO authz_abac_policies(id, tenant_id, name, resource, action, effect, expression, priority, enabled)
		VALUES ('b','default','B','doc','read','deny','true',10,true),
		       ('a','default','A','doc','read','allow','true',10,true),
		       ('z','default','Z','doc','read','allow','true',1,true),
		       ('off','default','Off','doc','read','allow','true',1,false),
		       ('x','other','X','doc','read','allow','true',1,true);
		INSERT INTO authz_subject_overrides(tenant_id,subject_id,resource,action,effect,valid_from,expires_at)
		VALUES ('default','active','doc','read','deny',NULL,now()+interval '72 hours'),
		       ('default','future','doc','read','allow',now()+interval '24 hours',NULL),
		       ('default','expired','doc','read','allow',NULL,now()-interval '1 day'),
		       ('other','other','doc','read','allow',now()+interval '1 hour',NULL);
	`).Error)

	snap, err := reader.LoadTenantSnapshot(ctx, "default")
	require.NoError(t, err)
	require.Equal(t, domain.DecisionModeHybridDenyOverrides, snap.DecisionMode)
	require.Len(t, snap.ABACPolicies, 3)
	require.Equal(t, []string{"z", "a", "b"}, []string{snap.ABACPolicies[0].ID, snap.ABACPolicies[1].ID, snap.ABACPolicies[2].ID})
	require.Len(t, snap.SubjectOverrides, 1)
	require.Equal(t, "active", snap.SubjectOverrides[0].SubjectID)
	require.Equal(t, domain.EffectDeny, snap.SubjectOverrides[0].Effect)
	require.NotNil(t, snap.NextBoundary)
	require.NotNil(t, snap.SubjectOverrides[0].ExpiresAt)
	require.True(t, snap.NextBoundary.Add(48*time.Hour).Equal(*snap.SubjectOverrides[0].ExpiresAt))

	past := time.Unix(1, 0)
	for _, tt := range []struct {
		name     string
		revision int64
		next     *time.Time
		fresh    bool
	}{
		{"current", 1, snap.NextBoundary, true},
		{"unbounded", 1, nil, true},
		{"old revision", 0, nil, false},
		{"past boundary", 1, &past, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fresh, rev, checkErr := reader.CheckRevision(ctx, "default", tt.revision, tt.next)
			require.NoError(t, checkErr)
			require.Equal(t, int64(1), rev)
			require.Equal(t, tt.fresh, fresh)
		})
	}

	for _, tt := range []struct {
		tenant string
		want   error
	}{
		{"missing", domain.ErrTenantNotFound},
		{"off", domain.ErrTenantDisabled},
	} {
		t.Run(tt.tenant, func(t *testing.T) {
			_, loadErr := reader.LoadTenantSnapshot(ctx, tt.tenant)
			require.ErrorIs(t, loadErr, tt.want)
			_, _, checkErr := reader.CheckRevision(ctx, tt.tenant, 1, nil)
			require.ErrorIs(t, checkErr, tt.want)
		})
	}
	_, err = writer.BumpRevision(ctx, "missing")
	require.ErrorIs(t, err, domain.ErrTenantNotFound)
	rev, err := writer.BumpRevision(ctx, "default")
	require.NoError(t, err)
	require.Equal(t, int64(2), rev)
	fresh, rev, err := reader.CheckRevision(ctx, "other", 1, nil)
	require.NoError(t, err)
	require.True(t, fresh)
	require.Equal(t, int64(1), rev)
}

func TestPolicySetMigrationAndRevision(t *testing.T) {
	ctx := t.Context()
	db := postgresTestDB(t)
	ctl := dao.NewPolicyAdminStore(testDBProvider{conn: db})
	other, _, err := ctl.CreateTenant(ctx, domain.Tenant{ID: "other", Name: "Other"})
	require.NoError(t, err)
	empty, revision, err := ctl.GetPolicySet(ctx, "default")
	require.NoError(t, err)
	require.Empty(t, empty.Policies)
	require.Equal(t, int64(1), revision)
	set := policy.Set{
		Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}},
		Policies:  []policy.Policy{{ID: "one", Effect: policy.Allow, Enabled: true, Subjects: []policy.Selector{{Kind: "user", ID: "a"}}, Resources: []policy.Selector{{Kind: "doc", ID: "1"}}, Actions: []string{"read"}}},
	}
	next, err := ctl.ReplacePolicySet(ctx, "default", revision, set)
	require.NoError(t, err)
	require.Equal(t, revision+1, next)
	_, err = ctl.ReplacePolicySet(ctx, "default", revision, empty)
	require.ErrorIs(t, err, domain.ErrConflict)
	read, rev, err := ctl.GetPolicySet(ctx, "default")
	require.NoError(t, err)
	require.Equal(t, set, read)
	require.Equal(t, next, rev)
	isolated, _, err := ctl.GetPolicySet(ctx, other.ID)
	require.NoError(t, err)
	require.Empty(t, isolated.Policies)
	mgr, err := cache.NewTenantManager(dao.NewTenantPolicyReaderFromGorm(db))
	require.NoError(t, err)
	d, err := mgr.Check(ctx, core.NewRequest("", core.Subject{Kind: "user", ID: "a"}, core.Resource{Kind: "doc", ID: "1"}, "read"))
	require.NoError(t, err)
	require.True(t, d.Allowed)
	applyVersionsMigration(t, db, "down")
	down, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "20261220000003_policy_set.down.sql"))
	require.NoError(t, err)
	require.NoError(t, db.Exec(string(down)).Error)
	var after int64
	require.NoError(t, db.Raw("SELECT revision FROM authz_policy_state WHERE tenant_id='default'").Scan(&after).Error)
	require.Equal(t, next, after)
}
