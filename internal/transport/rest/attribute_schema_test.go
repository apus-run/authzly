package rest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
)

func TestControlHandler_AttributesAndSchemas(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mem := repo.NewMemoryStore()
	ctrlSvc, err := svc.NewControlService(
		repo.NewMemoryPolicyAdminStore(mem),
		cache.NoopNotifier{},
		nil,
		svc.WithAttributeStore(repo.NewMemoryAttributeStore()),
		svc.WithSchemaStore(repo.NewMemorySchemaStore()),
	)
	if err != nil {
		t.Fatalf("NewControlService: %v", err)
	}

	r := gin.New()
	NewControlHandler(ctrlSvc).RegisterRoutes(r)

	doReq := func(method, target string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&body).Encode(payload); err != nil {
				t.Fatalf("encode payload: %v", err)
			}
		}
		req := httptest.NewRequestWithContext(t.Context(), method, target, &body)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// Upsert, Get, Delete managed attributes
	if w := doReq(http.MethodPut, "/api/v1/admin/attributes/subject/u-1", map[string]any{
		"tenant_id": "default",
		"attrs":     map[string]any{"dept": "platform"},
	}); w.Code != http.StatusOK {
		t.Fatalf("PUT attributes: status=%d body=%s", w.Code, w.Body.String())
	}

	if w := doReq(http.MethodGet, "/api/v1/admin/attributes/subject/u-1?tenant_id=default", nil); w.Code != http.StatusOK {
		t.Fatalf("GET attributes: status=%d body=%s", w.Code, w.Body.String())
	}

	if w := doReq(http.MethodDelete, "/api/v1/admin/attributes/subject/u-1?tenant_id=default", nil); w.Code != http.StatusOK {
		t.Fatalf("DELETE attributes: status=%d body=%s", w.Code, w.Body.String())
	}

	// Upsert, Get, List ABAC schemas
	if w := doReq(http.MethodPut, "/api/v1/admin/abac-schemas/invoice", map[string]any{
		"tenant_id":       "default",
		"subject_schema":  map[string]any{"dept": "string"},
		"resource_schema": map[string]any{"total": "int"},
	}); w.Code != http.StatusOK {
		t.Fatalf("PUT abac-schema: status=%d body=%s", w.Code, w.Body.String())
	}

	if w := doReq(http.MethodGet, "/api/v1/admin/abac-schemas/invoice?tenant_id=default", nil); w.Code != http.StatusOK {
		t.Fatalf("GET abac-schema: status=%d body=%s", w.Code, w.Body.String())
	}

	if w := doReq(http.MethodGet, "/api/v1/admin/abac-schemas?tenant_id=default", nil); w.Code != http.StatusOK {
		t.Fatalf("LIST abac-schemas: status=%d body=%s", w.Code, w.Body.String())
	}
}
