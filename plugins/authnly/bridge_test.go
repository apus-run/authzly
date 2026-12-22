package authnly

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	ginplugin "github.com/apus-run/authzly/plugins/gin"
)

func TestAuthnlyBridgeWithGinAndABAC(t *testing.T) {
	gin.SetMode(gin.TestMode)

	eng, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, eng.ABAC().AddPolicy(abac.Policy{
		ID:         "dept-match",
		Tenant:     "acme",
		Resource:   "report",
		Action:     "view",
		Effect:     abac.EffectAllow,
		Expression: `subject.department == resource.department`,
		Priority:   10,
	}))

	// Simulated upstream Authnly token verifier
	verifier := func(_ context.Context, r *http.Request) (Identity, error) {
		switch r.Header.Get("X-Authnly-Token") {
		case "tok-alice":
			return Identity{
				SubjectID:  "user:alice",
				TenantID:   "acme",
				Email:      "alice@acme.io",
				Attributes: map[string]any{"department": "finance"},
			}, nil
		case "tok-bob":
			return Identity{
				SubjectID:  "user:bob",
				TenantID:   "acme",
				Attributes: map[string]any{"department": "sales"},
			}, nil
		default:
			return Identity{}, http.ErrNoCookie
		}
	}

	r := gin.New()
	r.Use(BridgeGinMiddleware(verifier))
	r.GET("/reports/:dept", ginplugin.Middleware(eng, "report", "view", GinRequestBuilder("report", "view", func(c *gin.Context) map[string]any {
		return map[string]any{"department": c.Param("dept")}
	})), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"report": c.Param("dept")})
	})

	// No token -> 401
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/reports/finance", http.NoBody))
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	// Alice (finance) accessing finance -> 200
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/reports/finance", http.NoBody)
	req.Header.Set("X-Authnly-Token", "tok-alice")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	// Bob (sales) accessing finance -> 403
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/reports/finance", http.NoBody)
	req2.Header.Set("X-Authnly-Token", "tok-bob")
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusForbidden, rec2.Code)
}
