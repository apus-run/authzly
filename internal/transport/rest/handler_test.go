package rest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/internal/svc"
	errmw "github.com/apus-run/authzly/pkg/httpx/middlewares/error"
)

func TestHandler_CheckBatchAndSimulate(t *testing.T) {
	gin.SetMode(gin.TestMode)

	eng, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, eng.RBAC().AddRoleForUser("acme", "alice", "admin"))
	require.NoError(t, eng.RBAC().AddPolicy("acme", "admin", "policy", "*"))
	require.NoError(t, eng.ABAC().AddPolicy(abac.Policy{
		ID:         "deny-locked",
		Tenant:     "acme",
		Resource:   "policy",
		Action:     "delete",
		Effect:     abac.EffectDeny,
		Expression: `has(resource.locked) && resource.locked == true`,
	}))

	engine := gin.New()
	engine.Use(errmw.NewBuilder().Build())
	NewHandler(svc.NewService(eng)).RegisterRoutes(engine)

	post := func(path string, payload any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(rec, req)
		return rec
	}

	// Single check allowed via RBAC.
	rec := post("/api/v1/authz/check", map[string]any{
		"tenant_id": "acme",
		"subject":   "alice",
		"resource":  "policy",
		"action":    "read",
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"allowed":true`)

	// Batch check mixes allow and ABAC deny override.
	rec = post("/api/v1/authz/batch-check", map[string]any{
		"items": []map[string]any{
			{"tenant_id": "acme", "subject": "alice", "resource": "policy", "action": "read"},
			{"tenant_id": "acme", "subject": "alice", "resource": "policy", "action": "delete", "resource_attrs": map[string]any{"locked": true}},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"deny-locked"`)

	// Simulate valid expression.
	rec = post("/api/v1/authz/simulate", map[string]any{
		"expression": `subject.role == "sre" && action == "deploy"`,
		"input": map[string]any{
			"subject":       "u1",
			"resource":      "svc",
			"action":        "deploy",
			"subject_attrs": map[string]any{"role": "sre"},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"matched":true`)

	// Missing required subject returns 400.
	rec = post("/api/v1/authz/check", map[string]any{"resource": "policy", "action": "read"})
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
