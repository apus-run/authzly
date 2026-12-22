package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/bootstrap/ioc"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/health"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/rest"
)

func TestREST_M2MAuth_Dogfooding_Apps_Audit_AndMetrics(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()

	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	appStore := repo.NewMemoryAppStore()
	auditStore := repo.NewMemoryAuditStore()

	k1, err := keyring.GenerateKey()
	require.NoError(t, err)
	ring, err := keyring.New(keyring.Config{ActiveKeyID: "k1", Keys: map[string]string{"k1": k1}})
	require.NoError(t, err)

	ctrlSvc, err := svc.NewControlService(
		repo.NewMemoryPolicyAdminStore(mem),
		cache.NoopNotifier{},
		mgr.Invalidate,
		svc.WithAppStore(appStore),
		svc.WithKeyring(ring),
		svc.WithAuditStore(auditStore),
	)
	require.NoError(t, err)
	require.NoError(t, svc.BootstrapSystemTenant(ctx, ctrlSvc))

	adminApp, adminKey, err := ctrlSvc.CreateApp(ctx, domain.SystemTenantID, "admin-app", 0, nil)
	require.NoError(t, err)
	_, err = ctrlSvc.AssignSubjectRole(ctx, domain.SystemTenantID, domain.SubjectRoleBinding{
		SubjectID: "app:" + adminApp.KeyID,
		RoleCode:  domain.PlatformAdminRole,
	})
	require.NoError(t, err)

	_, regularKey, err := ctrlSvc.CreateApp(ctx, "default", "regular-app", 0, nil)
	require.NoError(t, err)

	collector := svc.NewAuditCollector(auditStore, svc.AuditCollectorConfig{BufferSize: 32, BatchSize: 1})
	require.NoError(t, collector.StartContext(ctx))
	t.Cleanup(collector.Shutdown)

	auth, err := svc.NewAuthenticator(true, appStore, ring, mgr)
	require.NoError(t, err)

	srv := ioc.InitHTTP(
		&conf.ServerConfig{},
		health.NewHandler(health.NewCustomReadiness()),
		rest.NewHandler(svc.NewService(mgr, svc.WithAuditRecorder(collector))),
		rest.NewControlHandler(ctrlSvc),
		auth,
	)
	router := srv.Router()

	doReq := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			require.NoError(t, json.NewEncoder(&buf).Encode(body))
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// The caller's bound tenant also covers bodies without an X-Tenant-ID header.
	foreign := map[string]any{"tenant_id": "system", "subject": "a", "resource": "doc", "action": "read"}
	for path, payload := range map[string]any{
		"check": foreign, "batch-check": map[string]any{"items": []any{foreign}},
		"simulate": map[string]any{"expression": "true", "input": foreign},
	} {
		require.Equal(t, http.StatusForbidden, doReq(http.MethodPost, "/api/v1/authz/"+path, regularKey, payload).Code)
	}

	// Unauthenticated control-plane request -> 401
	require.Equal(t, http.StatusUnauthorized, doReq(http.MethodGet, "/api/v1/admin/tenants", "", nil).Code)

	// Authenticated non-admin app on control-plane -> 403
	require.Equal(t, http.StatusForbidden, doReq(http.MethodGet, "/api/v1/admin/tenants", regularKey, nil).Code)

	// Authenticated platform_admin app on control-plane -> 200
	rec := doReq(http.MethodPost, "/api/v1/admin/tenants/default/apps", adminKey, map[string]any{
		"name":       "billing-svc",
		"rate_limit": 50,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var createdResp struct {
		Data struct {
			App struct {
				KeyID string `json:"key_id"`
			} `json:"app"`
			APIKey string `json:"api_key"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &createdResp))
	require.NotEmpty(t, createdResp.Data.App.KeyID)
	require.NotEmpty(t, createdResp.Data.APIKey)

	// ListApps must never expose secret_hash
	listRec := doReq(http.MethodGet, "/api/v1/admin/tenants/default/apps", adminKey, nil)
	require.Equal(t, http.StatusOK, listRec.Code)
	require.NotContains(t, listRec.Body.String(), "secret_hash")

	// Data-plane Check with newly issued key -> 200
	chkRec := doReq(http.MethodPost, "/api/v1/authz/check", createdResp.Data.APIKey, map[string]any{
		"tenant_id": "default",
		"subject":   "bob",
		"resource":  "invoice",
		"action":    "read",
	})
	require.Equal(t, http.StatusOK, chkRec.Code)

	// Revoke newly issued key -> subsequent check returns 401
	revRec := doReq(http.MethodDelete, "/api/v1/admin/tenants/default/apps/"+createdResp.Data.App.KeyID, adminKey, nil)
	require.Equal(t, http.StatusOK, revRec.Code)
	require.Equal(t, http.StatusUnauthorized, doReq(http.MethodPost, "/api/v1/authz/check", createdResp.Data.APIKey, map[string]any{
		"tenant_id": "default",
		"subject":   "bob",
		"resource":  "invoice",
		"action":    "read",
	}).Code)

	// Drain audit logs and query GET /api/v1/admin/audit-logs
	collector.Shutdown()
	auditRec := doReq(http.MethodGet, "/api/v1/admin/audit-logs?tenant_id=default", adminKey, nil)
	require.Equal(t, http.StatusOK, auditRec.Code)
	require.Contains(t, auditRec.Body.String(), `"subject_id":"bob"`)

	// Prometheus metrics endpoint -> 200
	metricsRec := doReq(http.MethodGet, "/metrics", "", nil)
	require.Equal(t, http.StatusOK, metricsRec.Code)
	require.Contains(t, metricsRec.Body.String(), "authz_check_total")
}
