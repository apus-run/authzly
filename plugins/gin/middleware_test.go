package ginplugin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
)

func TestGinMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	eng, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, eng.RBAC().AddPolicy("hurry-app", "role:editor", "cms.content", "update"))
	require.NoError(t, eng.RBAC().AddRoleForUser("hurry-app", "alice", "role:editor"))

	r := gin.New()
	r.POST("/api/cms/contents/:id", Middleware(eng, "cms.content", "update"), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/cms/contents/123", http.NoBody)
	req.Header.Set("X-Tenant-ID", "hurry-app")
	req.Header.Set("X-Subject-ID", "alice")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/cms/contents/123", http.NoBody)
	req2.Header.Set("X-Tenant-ID", "hurry-app")
	req2.Header.Set("X-Subject-ID", "bob")
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusForbidden, rec2.Code)
}
