package ioc_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/bootstrap/ioc"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/controlperm"
	"github.com/apus-run/authzly/internal/transport/rest"
	"github.com/apus-run/authzly/pkg/reqctx"
)

const accessURL = "/api/v1/authz/control-access?tenant_id=default"

type accessFixture struct {
	ctrl   *svc.ControlService
	auth   *svc.Authenticator
	router http.Handler
	app    domain.App
	key    string
}

func newAccessFixture(tb testing.TB, unified bool) accessFixture {
	tb.Helper()
	store := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(store)
	require.NoError(tb, err)
	apps := repo.NewMemoryAppStore()
	k, err := keyring.GenerateKey()
	require.NoError(tb, err)
	ring, err := keyring.New(keyring.Config{ActiveKeyID: "test", Keys: map[string]string{"test": k}})
	require.NoError(tb, err)
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(store), nil, mgr.Invalidate,
		svc.WithKeyring(ring), svc.WithAppStore(apps), svc.WithAttributeStore(repo.NewMemoryAttributeStore()))
	require.NoError(tb, err)
	require.NoError(tb, svc.BootstrapSystemTenant(tb.Context(), ctrl))
	app, key, err := ctrl.CreateApp(tb.Context(), "default", "operator", 0, nil)
	require.NoError(tb, err)
	auth, err := svc.NewAuthenticator(true, apps, ring, mgr)
	require.NoError(tb, err)
	auth.UnifiedControl = unified
	server := ioc.InitHTTP(&conf.ServerConfig{}, nil, rest.NewHandler(svc.NewService(mgr)), rest.NewControlHandler(ctrl), auth)
	return accessFixture{ctrl, auth, server.Router(), app, key}
}

func (f accessFixture) request(t *testing.T, method, path, body string, status int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("X-Tenant-ID", "default")
	if f.key != "" {
		req.Header.Set("Authorization", "Bearer "+f.key)
	}
	res := httptest.NewRecorder()
	f.router.ServeHTTP(res, req)
	require.Equal(t, status, res.Code, res.Body.String())
	return res
}

func (f accessFixture) access(t *testing.T) svc.ControlAccess {
	t.Helper()
	res := f.request(t, "GET", accessURL, "", http.StatusOK)
	require.Equal(t, "no-store", res.Header().Get("Cache-Control"))
	if f.key != "" {
		require.NotContains(t, res.Body.String(), f.key)
	}
	var result struct {
		Data svc.ControlAccess `json:"data"`
	}
	require.NoError(t, json.Unmarshal(res.Body.Bytes(), &result))
	require.Equal(t, "default", result.Data.TenantID)
	return result.Data
}

func TestControlAccessCurrentCaller(t *testing.T) {
	for _, tc := range []struct {
		name, resource, action string
		unified                bool
	}{
		{"legacy HTTP", "control.subject_roles", "post", false},
		{"unified", "control.assignment", "write", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newAccessFixture(t, tc.unified)
			a := f.access(t)
			require.True(t, a.AuthEnabled)
			require.Equal(t, f.app.KeyID, a.KeyID)
			for _, names := range controlperm.HTTPOperations(tc.unified) {
				for _, name := range names {
					require.Contains(t, a.Operations, name)
				}
			}
			for op, allowed := range a.Operations {
				require.False(t, allowed, op)
			}
			f.request(t, "GET", "/api/v1/authz/control-access?tenant_id=system", "", http.StatusForbidden)
			f.request(t, "GET", "/api/v1/admin/attributes/subject/alice", "", http.StatusForbidden)
			f.request(t, "POST", "/api/v1/authz/check", `{"subject":"alice","resource":"doc","action":"read"}`, http.StatusOK)
			subject := "app:" + f.app.KeyID
			grant := func(resource, action string) {
				_, err := f.ctrl.SetSubjectOverride(ctx, "system", domain.SubjectOverrideRule{
					SubjectID: subject, Resource: resource, Action: action, Effect: domain.EffectAllow,
				})
				require.NoError(t, err)
			}
			grant(tc.resource, tc.action)
			a = f.access(t)
			require.True(t, a.Operations["AssignSubjectRole"])
			require.Equal(t, tc.unified, a.Operations["RevokeSubjectRole"])
			require.False(t, a.Operations["ListSubjectRoles"])
			_, err := f.ctrl.RemoveSubjectOverride(ctx, "system", subject, tc.resource, tc.action, domain.EffectAllow)
			require.NoError(t, err)
			f.request(t, "POST", "/api/v1/admin/subject-roles", `{"subject_id":"alice","role_code":"reader"}`, http.StatusForbidden)
			grant("*", "*")
			a = f.access(t)
			require.False(t, a.Operations["ListTenants"])
			require.False(t, a.Operations["CreateTenant"])
			require.True(t, a.Operations["UpdateTenant"])
			require.False(t, a.Operations["ListAuditLogs"])
			f.key, err = f.ctrl.ProvisionAdmin(ctx)
			require.NoError(t, err)
			a = f.access(t)
			require.True(t, a.Operations["ListTenants"])
			require.True(t, a.Operations["CreateTenant"])
			res := f.request(t, "POST", "/api/v1/admin/tenants/default/apps", `{"name":"new app"}`, http.StatusOK)
			require.Equal(t, "no-store", res.Header().Get("Cache-Control"))
			require.Contains(t, res.Body.String(), `"api_key"`)
			listed := f.request(t, "GET", "/api/v1/admin/tenants/default/apps", "", http.StatusOK)
			require.NotContains(t, listed.Body.String(), `"api_key"`)
			f.key = ""
			f.request(t, "GET", accessURL, "", http.StatusUnauthorized)
		})
	}
}

func TestControlAccessLocalFeatures(t *testing.T) {
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), nil, nil)
	require.NoError(t, err)
	server := ioc.InitHTTP(&conf.ServerConfig{}, nil, nil, rest.NewControlHandler(ctrl), nil)
	f := accessFixture{router: server.Router()}
	a := f.access(t)
	require.False(t, a.AuthEnabled)
	require.True(t, a.Operations["ListTenants"])
	require.True(t, a.Operations["CreateRole"])
	for _, op := range []string{"CreateApp", "ListApps", "GetAttributes", "ListAuditLogs", "ListABACSchemas"} {
		require.False(t, a.Operations[op], op)
	}
}

func BenchmarkControlAccess(b *testing.B) {
	f := newAccessFixture(b, true)
	ops := controlperm.HTTPOperations(true)
	key, err := f.ctrl.ProvisionAdmin(b.Context())
	require.NoError(b, err)
	caller, err := f.auth.Authenticate(b.Context(), key, "default")
	require.NoError(b, err)
	ctx := reqctx.WithCaller(b.Context(), caller)
	a, err := f.ctrl.ControlAccess(ctx, f.auth, "default", ops)
	require.NoError(b, err)
	require.True(b, a.Operations["AssignSubjectRole"])
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.ctrl.ControlAccess(ctx, f.auth, "default", ops); err != nil {
			b.Fatal(err)
		}
	}
}
