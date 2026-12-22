package httpplugin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func TestHTTPMiddleware(t *testing.T) {
	t.Parallel()

	eng, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, eng.RBAC().AddPolicy("acme", "role:reader", "doc", "read"))
	require.NoError(t, eng.RBAC().AddRoleForUser("acme", "alice", "role:reader"))

	protected := Middleware(eng, "doc", "read")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Missing subject -> 401
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/docs", http.NoBody))
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	// Authorized subject via reqctx -> 200
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/docs", http.NoBody)
	ctx := reqctx.WithTenantID(reqctx.WithSubjectID(req.Context(), "alice"), "acme")
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req.WithContext(ctx))
	require.Equal(t, http.StatusOK, rec.Code)

	// Unauthorized subject -> 403
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/docs", http.NoBody)
	req.Header.Set("X-Tenant-ID", "acme")
	req.Header.Set("X-Subject-ID", "bob")
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)
}
