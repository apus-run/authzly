package ioc_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/bootstrap/ioc"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
)

func TestInitStorage_MemoryModeZeroDependency(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
storage:
  driver: "memory"
logger:
  mode: "dev"
  log_level: "error"
  encoding: "console"
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	v, err := conf.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	sc, err := conf.ReadStorageConfig(v)
	if err != nil {
		t.Fatalf("ReadStorageConfig: %v", err)
	}
	if sc.Driver != conf.StorageDriverMemory {
		t.Fatalf("Driver = %q, want memory", sc.Driver)
	}

	bundle, cleanup, err := ioc.InitStorage(v, sc)
	if err != nil {
		t.Fatalf("InitStorage(memory): %v", err)
	}
	defer cleanup()

	if err = ioc.InitReadiness(bundle).Check(context.Background()); err != nil {
		t.Fatalf("memory readiness check should pass without DB/Redis: %v", err)
	}

	mgr, err := ioc.InitTenantManager(bundle, nil)
	if err != nil {
		t.Fatalf("InitTenantManager: %v", err)
	}
	ctrl, err := ioc.InitControlService(bundle, mgr, bundle.AppStore, nil, bundle.AuditStore, nil, nil)
	if err != nil {
		t.Fatalf("InitControlService: %v", err)
	}

	ctx := context.Background()
	if _, _, err = ctrl.CreateTenant(ctx, domain.Tenant{
		ID:           "acme",
		Name:         "Acme",
		DecisionMode: domain.DecisionModeHybridDenyOverrides,
	}); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if _, _, err = ctrl.CreateRole(ctx, domain.Role{
		TenantID: "acme", Code: "reader", Name: "Reader",
	}); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if _, err = ctrl.AddRolePolicy(ctx, "acme", domain.RolePolicyRule{
		RoleCode: "reader", Resource: "doc", Action: "read", Effect: domain.EffectAllow,
	}); err != nil {
		t.Fatalf("AddRolePolicy: %v", err)
	}
	if _, err = ctrl.AssignSubjectRole(ctx, "acme", domain.SubjectRoleBinding{
		SubjectID: "user:1", RoleCode: "reader",
	}); err != nil {
		t.Fatalf("AssignSubjectRole: %v", err)
	}

	dataSvc := ioc.InitService(ioc.InitAuthorizer(mgr), nil, bundle)
	dec, err := dataSvc.Check(ctx, core.Request{
		TenantID: "acme",
		Subject:  "user:1",
		Resource: "doc",
		Action:   "read",
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !dec.Allowed {
		t.Fatalf("expected allowed in memory mode, got %+v", dec)
	}

	if err = bundle.AuditStore.BatchInsertAuditLogs(ctx, []domain.AuditLog{{
		TenantID: "acme", SubjectID: "user:1", Resource: "doc", Action: "read", Allowed: true,
	}}); err != nil {
		t.Fatalf("BatchInsertAuditLogs: %v", err)
	}
	logs, err := ctrl.ListAuditLogs(ctx, domain.AuditLogFilter{TenantID: "acme"})
	if err != nil || len(logs) != 1 {
		t.Fatalf("ListAuditLogs = %d, err=%v; want 1", len(logs), err)
	}
}

func TestEventDrivenWithoutRedisUsesStrictChecks(t *testing.T) {
	t.Parallel()
	mem := repo.NewMemoryStore()
	mgr, err := ioc.InitTenantManager(&ioc.StorageBundle{TenantPolicyReader: mem, Notifier: cache.NoopNotifier{}}, &conf.ConsistencyConfig{Mode: conf.ConsistencyModeEventDriven, FallbackIntervalMS: 60000})
	require.NoError(t, err)
	_, err = mem.AddABACPolicy("default", domain.ABACPolicy{ID: "allow", Enabled: true, Expression: "true", Effect: domain.EffectAllow})
	require.NoError(t, err)
	req := core.Request{Subject: "alice", Resource: "doc", Action: "read"}
	before, err := mgr.Check(t.Context(), req)
	require.NoError(t, err)
	require.True(t, before.Allowed)
	rev, err := mem.AddABACPolicy("default", domain.ABACPolicy{ID: "deny", Enabled: true, Expression: "true", Effect: domain.EffectDeny})
	require.NoError(t, err)
	after, err := mgr.Check(t.Context(), req)
	require.NoError(t, err)
	require.False(t, after.Allowed)
	require.Equal(t, rev, after.Revision)
}

func TestGateConfig(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, config     string
		enabled, invalid bool
	}{
		{"legacy", "server: {}", false, false},
		{"opt in", "publication: {required: true, suites: [{tenant: default, file: ../../../examples/policies/tests.json}]}", true, false},
		{"no suites", "publication: {required: true}", false, true},
		{"missing", "publication: {required: true, suites: [{tenant: default, file: missing}]}", false, true},
		{"not enabled", "publication: {suites: [{tenant: t, file: ignored}]}", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "gate.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.config), 0o600))
			v, err := conf.LoadConfig(path)
			require.NoError(t, err)
			gate, err := ioc.InitRegressionGate(v)
			require.Equal(t, tc.invalid, err != nil)
			require.Equal(t, tc.enabled, gate != nil)
		})
	}
}

func TestLegacyRoleDepthConfig(t *testing.T) {
	t.Parallel()
	s := repo.NewMemoryStore()
	_, err := s.AddSubjectRole("default", domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "0"})
	require.NoError(t, err)
	for i := range 12 {
		_, err = s.AddRoleInclusion("default", strconv.Itoa(i), strconv.Itoa(i+1))
		require.NoError(t, err)
	}
	_, err = s.AddRolePolicy("default", domain.RolePolicyRule{RoleCode: "12", Resource: "*", Action: "read", Effect: domain.EffectAllow})
	require.NoError(t, err)
	for _, legacy := range []bool{false, true} {
		mgr, initErr := ioc.InitTenantManager(&ioc.StorageBundle{TenantPolicyReader: s}, &conf.ConsistencyConfig{LegacyRoleDepth: legacy})
		require.NoError(t, initErr)
		got, checkErr := mgr.Check(t.Context(), core.Request{Subject: "alice", Resource: "doc", Action: "read"})
		require.NoError(t, checkErr)
		require.Equal(t, !legacy, got.Allowed)
	}
}
