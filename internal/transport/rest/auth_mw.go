package rest

import (
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/controlperm"
	"github.com/apus-run/authzly/pkg/reqctx"
)

// AuthMiddleware verifies M2M Bearer API keys, enforces per-app rate limiting,
// and validates X-Tenant-ID binding when authentication is enabled.
func AuthMiddleware(auth *svc.Authenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		if id := c.GetHeader("X-Request-ID"); id != "" && len(id) <= 128 && reqctx.RequestID(c.Request.Context()) == "" {
			c.Request = c.Request.WithContext(reqctx.WithRequestID(c.Request.Context(), id))
		}
		if auth == nil || !auth.Enabled() {
			c.Next()
			return
		}
		requestedTenant := strings.TrimSpace(c.GetHeader("X-Tenant-ID"))
		if requestedTenant == "" {
			requestedTenant = strings.TrimSpace(c.Query("tenant_id"))
		}
		caller, err := auth.Authenticate(c.Request.Context(), c.GetHeader("Authorization"), requestedTenant)
		if err != nil {
			_ = c.Error(err)
			c.Abort()
			return
		}
		ctx := reqctx.WithCaller(c.Request.Context(), caller)
		if caller.TenantID != "" {
			ctx = reqctx.WithTenantID(ctx, caller.TenantID)
		}
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

// ControlPlaneAuthzMiddleware authorizes /api/v1/admin/* requests through authzly's own
// "system" tenant (Dogfooding). Must run after AuthMiddleware.
func ControlPlaneAuthzMiddleware(auth *svc.Authenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		if auth == nil || !auth.Enabled() {
			c.Next()
			return
		}
		caller, _ := reqctx.CallerFromContext(c.Request.Context())
		checks := controlperm.HTTPChecks(c.Request.Method, c.FullPath(), auth.UnifiedControl)
		if err := auth.AuthorizeControlPermissions(c.Request.Context(), caller, checks); err != nil {
			_ = c.Error(err)
			c.Abort()
			return
		}
		c.Next()
	}
}
