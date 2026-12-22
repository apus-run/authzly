// Command with-authnly demonstrates Authnly upstream authentication bridged into authzly authorization.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/plugins/authnly"
	ginplugin "github.com/apus-run/authzly/plugins/gin"
)

func main() {
	engine, err := core.NewEngine()
	if err != nil {
		log.Fatalf("init engine: %v", err)
	}
	engine.SetDecisionMode(core.DecisionModeHybridDenyOverrides)

	if err := engine.RBAC().AddPolicy("acme", "role:member", "project", "edit"); err != nil {
		log.Fatalf("add rbac policy: %v", err)
	}
	if err := engine.RBAC().AddRoleForUser("acme", "user:carol", "role:member"); err != nil {
		log.Fatalf("assign role: %v", err)
	}
	if err := engine.ABAC().AddPolicy(abac.Policy{
		ID:         "pol-dept-match",
		Tenant:     "acme",
		Resource:   "project",
		Action:     "edit",
		Effect:     abac.EffectDeny,
		Priority:   50,
		Expression: `subject.department != resource.department`,
	}); err != nil {
		log.Fatalf("add abac policy: %v", err)
	}

	// Simulated upstream Authnly JWT/session verifier.
	verifier := func(_ context.Context, r *http.Request) (authnly.Identity, error) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			return authnly.Identity{}, errors.New("missing bearer token")
		}
		return authnly.Identity{
			SubjectID:  "user:carol",
			TenantID:   "acme",
			Email:      "carol@acme.example",
			Attributes: map[string]any{"department": "eng"},
		}, nil
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(authnly.BridgeGinMiddleware(verifier))
	r.PUT(
		"/projects/:dept",
		ginplugin.Middleware(
			engine,
			"project",
			"edit",
			authnly.GinRequestBuilder("project", "edit", func(c *gin.Context) map[string]any {
				return map[string]any{"department": c.Param("dept")}
			}),
		),
		func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"updated": c.Param("dept")})
		},
	)

	for _, tc := range []struct {
		name  string
		path  string
		token string
	}{
		{"matching department", "/projects/eng", "Bearer valid-token"},
		{"mismatched department", "/projects/finance", "Bearer valid-token"},
		{"unauthenticated", "/projects/eng", ""},
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, tc.path, http.NoBody)
		if tc.token != "" {
			req.Header.Set("Authorization", tc.token)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		fmt.Printf("With-Authnly (%s): status=%d\n", tc.name, rec.Code)
	}
}
