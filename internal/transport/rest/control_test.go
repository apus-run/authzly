package rest_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/rest"
	errormw "github.com/apus-run/authzly/pkg/httpx/middlewares/error"
)

func setupControlRouter(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)

	memStore := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(memStore)
	require.NoError(t, err)
	ctrlSvc, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(memStore), cache.NoopNotifier{}, mgr.Invalidate)
	require.NoError(t, err)

	r := gin.New()
	r.Use(errormw.NewBuilder().Build())
	rest.NewHandler(svc.NewService(mgr)).RegisterRoutes(r)
	rest.NewControlHandler(ctrlSvc).RegisterRoutes(r)
	return r
}

func doJSON(t *testing.T, r *gin.Engine, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestControlREST_EndToEndLifecycle(t *testing.T) {
	r := setupControlRouter(t)

	// 1. Create tenant
	w := doJSON(t, r, http.MethodPost, "/api/v1/admin/tenants", map[string]any{
		"id": "acme", "name": "Acme Corp", "decision_mode": "hybrid_deny_overrides",
	})
	require.Equal(t, http.StatusOK, w.Code)

	// 2. Create roles & transitive inheritance
	require.Equal(t, http.StatusOK, doJSON(t, r, http.MethodPost, "/api/v1/admin/roles", map[string]any{"tenant_id": "acme", "code": "admin", "name": "Admin"}).Code)
	require.Equal(t, http.StatusOK, doJSON(t, r, http.MethodPost, "/api/v1/admin/roles", map[string]any{"tenant_id": "acme", "code": "viewer", "name": "Viewer"}).Code)
	require.Equal(t, http.StatusOK, doJSON(t, r, http.MethodPost, "/api/v1/admin/role-inclusions", map[string]any{"tenant_id": "acme", "parent_role_code": "admin", "child_role_code": "viewer"}).Code)

	// Cycle must return 409 Conflict
	w = doJSON(t, r, http.MethodPost, "/api/v1/admin/role-inclusions", map[string]any{"tenant_id": "acme", "parent_role_code": "viewer", "child_role_code": "admin"})
	require.Equal(t, http.StatusConflict, w.Code)

	// 3. Grant role policy and assign role
	require.Equal(t, http.StatusOK, doJSON(t, r, http.MethodPost, "/api/v1/admin/roles/viewer/policies", map[string]any{"tenant_id": "acme", "resource": "doc:1", "action": "read", "effect": "allow"}).Code)
	require.Equal(t, http.StatusOK, doJSON(t, r, http.MethodPost, "/api/v1/admin/subject-roles", map[string]any{"tenant_id": "acme", "subject_id": "alice", "role_code": "admin"}).Code)

	all := doJSON(t, r, http.MethodGet, "/api/v1/admin/roles/policies?tenant_id=acme", nil)
	require.Equal(t, http.StatusOK, all.Code)
	require.JSONEq(t, doJSON(t, r, http.MethodGet, "/api/v1/admin/roles/viewer/policies?tenant_id=acme", nil).Body.String(), all.Body.String())
	require.NotContains(t, doJSON(t, r, http.MethodGet, "/api/v1/admin/roles/policies", nil).Body.String(), "doc:1")

	// 4. Invalid CEL expression must return 400 Bad Request
	w = doJSON(t, r, http.MethodPost, "/api/v1/admin/abac-policies", map[string]any{
		"id": "p-bad", "tenant_id": "acme", "name": "bad", "resource": "doc:2", "action": "edit", "effect": "allow", "expression": "1 + 2",
	})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Valid CEL expression using Role-as-Attribute
	w = doJSON(t, r, http.MethodPost, "/api/v1/admin/abac-policies", map[string]any{
		"id": "p-role-cel", "tenant_id": "acme", "name": "role-cel", "resource": "doc:2", "action": "edit", "effect": "allow",
		"expression": `"viewer" in subject.roles`,
	})
	require.Equal(t, http.StatusOK, w.Code)

	// 5. Check with explain=true sees live policy immediately
	w = doJSON(t, r, http.MethodPost, "/api/v1/authz/check", map[string]any{
		"tenant_id": "acme", "subject": "alice", "resource": "doc:2", "action": "edit", "explain": true,
	})
	require.Equal(t, http.StatusOK, w.Code)
	var checkResp struct {
		Data struct {
			Allowed         bool     `json:"allowed"`
			MatchedPolicyID string   `json:"matched_policy_id"`
			Trace           []string `json:"trace"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &checkResp))
	require.True(t, checkResp.Data.Allowed)
	require.Equal(t, "p-role-cel", checkResp.Data.MatchedPolicyID)
	require.NotEmpty(t, checkResp.Data.Trace)

	// 6. ListSubjectPermissions returns expanded roles & permissions
	w = doJSON(t, r, http.MethodGet, "/api/v1/authz/subjects/alice/permissions?tenant_id=acme", nil)
	require.Equal(t, http.StatusOK, w.Code)
	var permResp struct {
		Data struct {
			Roles       []string `json:"roles"`
			Permissions []struct {
				Resource string `json:"resource"`
				Action   string `json:"action"`
			} `json:"permissions"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &permResp))
	require.Equal(t, []string{"admin", "viewer"}, permResp.Data.Roles)
	require.Len(t, permResp.Data.Permissions, 1)
	require.Equal(t, "doc:1", permResp.Data.Permissions[0].Resource)
}

func TestPolicySetHTTP(t *testing.T) {
	router := setupControlRouter(t)
	const path = "/api/v1/admin/policy-set"
	body := map[string]any{"revision": 1, "policy_set": map[string]any{
		"resources": []any{map[string]any{"kind": "document", "actions": []string{"read"}, "resource_schema": map[string]any{"level": map[string]any{"type": "int", "required": true}}}},
		"policies":  []any{map[string]any{"id": "allow-a", "effect": "allow", "enabled": true, "subjects": []any{map[string]string{"kind": "user", "id": "a"}}, "resources": []any{map[string]string{"kind": "document", "id": "*"}}, "actions": []string{"read"}, "condition": "resource.level == 3"}},
	}}
	draft := doJSON(t, router, http.MethodPost, path+"/validate", body)
	require.Equal(t, http.StatusOK, draft.Code)
	require.Contains(t, draft.Body.String(), `"revision":1`)
	resp := doJSON(t, router, http.MethodPut, path, body)
	require.Equal(t, http.StatusConflict, doJSON(t, router, http.MethodPost, path+"/validate", body).Code)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.Contains(t, resp.Body.String(), `"revision":2`)
	require.Equal(t, http.StatusConflict, doJSON(t, router, http.MethodPut, path, body).Code)
	saved := doJSON(t, router, http.MethodGet, path, nil)
	require.Contains(t, saved.Body.String(), `"id":"allow-a"`)
	req := map[string]any{"subject_kind": "user", "subject": "a", "resource_kind": "document", "resource": "123", "action": "read", "resource_attrs": map[string]any{"level": 3}}
	check := doJSON(t, router, http.MethodPost, "/api/v1/authz/check", req)
	require.Contains(t, check.Body.String(), `"allowed":true`)
	sim := doJSON(t, router, http.MethodPost, "/api/v1/authz/simulate", map[string]any{"input": req, "expression": `resource.kind == "document" && resource.id == "123"`})
	require.Contains(t, sim.Body.String(), `"matched":true`)
	batch := doJSON(t, router, http.MethodPost, "/api/v1/authz/batch-check", map[string]any{"items": []any{req}})
	require.Contains(t, batch.Body.String(), `"allowed":true`)
	delete(req, "resource_kind")
	require.Equal(t, http.StatusBadRequest, doJSON(t, router, http.MethodPost, "/api/v1/authz/check", req).Code)
	require.Equal(t, http.StatusBadRequest, doJSON(t, router, http.MethodPut, path, map[string]any{"revision": 2, "policy_set": map[string]any{}}).Code)
}

func TestPolicyHistoryHTTP(t *testing.T) {
	router := setupControlRouter(t)
	const path = "/api/v1/admin/policy-set"
	body := map[string]any{"revision": 1, "policy_set": map[string]any{"resources": []any{}, "policies": []any{}}}
	require.Equal(t, 200, doJSON(t, router, http.MethodPut, path, body).Code)
	page := doJSON(t, router, http.MethodGet, path+"/versions?limit=1&before=2", nil)
	require.Equal(t, 200, page.Code)
	require.Contains(t, page.Body.String(), `"operation":"baseline"`)
	require.NotContains(t, page.Body.String(), "policy_set")
	require.Equal(t, 400, doJSON(t, router, http.MethodGet, path+"/versions?limit=abc", nil).Code)
	require.Equal(t, 404, doJSON(t, router, http.MethodGet, path+"/versions/9", nil).Code)
	undo := map[string]any{"revision": 2, "target_revision": 1}
	response := doJSON(t, router, http.MethodPost, path+"/rollback", undo)
	require.Equal(t, 200, response.Code)
	require.Contains(t, response.Body.String(), `"revision":3`)
	require.Equal(t, 409, doJSON(t, router, http.MethodPost, path+"/rollback", undo).Code)
	undo["actor"] = "admin"
	require.Equal(t, 400, doJSON(t, router, http.MethodPost, path+"/rollback", undo).Code)
	detail := doJSON(t, router, http.MethodGet, path+"/versions/3", nil)
	require.Contains(t, detail.Body.String(), `"source_revision":1`)
	require.Contains(t, detail.Body.String(), `"policy_set"`)
	check := doJSON(t, router, http.MethodPost, "/api/v1/authz/check", map[string]any{"subject": "a", "resource": "d", "action": "read", "explain": true})
	require.Contains(t, check.Body.String(), `"revision":3`)
	require.Contains(t, check.Body.String(), "default deny")
}
