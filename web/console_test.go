package web_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/web"
)

func TestRegisterRoutes(t *testing.T) {
	t.Parallel()

	router := gin.New()
	web.RegisterRoutes(router)
	for _, tc := range []struct {
		name, path, mime, contains string
	}{
		{"entry", "/", "text/html", "./app.js"},
		{"basecoat", "/basecoat-1.4.9.min.css", "text/css", ".btn{"},
		{"htmx", "/htmx-2.0.11.min.js", "text/javascript", "htmx=function"},
		{"app", "/app.js", "text/javascript", "./model.js"},
		{"model", "/model.js", "text/javascript", "function matrix"},
		{"ui", "/ui.js", "text/javascript", "function dataTable"},
		{"review", "/review.js", "text/javascript", "function auditPage"},
		{"audit frame", "/views/audit", "text/html", `data-page-frame="audit"`},
		{"review frame", "/views/policies", "text/html", `data-page-frame="policies"`},
		{"unknown frame", "/views/missing", "", ""},
		{"management", "/management.js", "text/javascript", "function management"},
		{"theme", "/styles.css", "text/css", ":root"},
		{"private", "/PRODUCT.md", "", ""},
		{"unknown", "/missing", "", ""},
		{"no directory", "/assets/", "", ""},
		{"no API fallback", "/api/v1/admin", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console"+tc.path+"?tenant_id=secret-tenant", nil)
			req.Header.Set("Authorization", "Bearer example-credential")
			router.ServeHTTP(resp, req)
			if tc.mime == "" {
				require.Equal(t, http.StatusNotFound, resp.Code)
				return
			}
			require.Equal(t, http.StatusOK, resp.Code)
			require.Equal(t, tc.mime+"; charset=utf-8", resp.Header().Get("Content-Type"))
			require.Equal(t, "no-cache", resp.Header().Get("Cache-Control"))
			require.Equal(t, "nosniff", resp.Header().Get("X-Content-Type-Options"))
			require.Contains(t, resp.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'")
			require.Empty(t, resp.Header().Get("Set-Cookie"))
			require.Contains(t, resp.Body.String(), tc.contains)
			require.NotContains(t, resp.Body.String(), "example-credential")
			require.NotContains(t, resp.Body.String(), "secret-tenant")
		})
	}
}

func BenchmarkConsoleAsset(b *testing.B) {
	router := gin.New()
	web.RegisterRoutes(router)
	for _, path := range []string{"/console/", "/console/views/overview", "/console/app.js", "/console/review.js", "/console/management.js", "/console/model.js", "/console/ui.js", "/console/styles.css", "/console/basecoat-1.4.9.min.css", "/console/htmx-2.0.11.min.js"} {
		b.Run(path, func(b *testing.B) {
			req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, path, nil)
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, req)
			require.Equal(b, http.StatusOK, resp.Code)
			b.SetBytes(int64(resp.Body.Len()))
			b.ReportAllocs()
			for b.Loop() {
				router.ServeHTTP(httptest.NewRecorder(), req)
			}
		})
	}
}
