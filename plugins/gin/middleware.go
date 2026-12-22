// Package ginplugin provides Gin authorization middleware backed by core.Authorizer.
package ginplugin

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/pkg/reqctx"
)

const errorKey = "error"

// RequestBuilder builds a core.Request from a *gin.Context (for custom subject/resource attributes).
type RequestBuilder func(c *gin.Context) (core.Request, error)

// Middleware enforces authorization on a Gin route for (resource, action).
// Works identically with Embedded *core.Engine and Remote *authzsdk.Client.
func Middleware(authorizer core.Authorizer, resource, action string, builders ...RequestBuilder) gin.HandlerFunc {
	var builder RequestBuilder
	if len(builders) > 0 {
		builder = builders[0]
	}
	return func(c *gin.Context) {
		if authorizer == nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{errorKey: "authorizer unavailable"})
			return
		}
		var req core.Request
		if builder != nil {
			built, err := builder(c)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{errorKey: "unauthorized"})
				return
			}
			req = built
		} else {
			subject, _ := reqctx.SubjectID(c.Request.Context())
			if subject == "" {
				subject = strings.TrimSpace(c.GetHeader("X-Subject-ID"))
			}
			tenant, _ := reqctx.TenantID(c.Request.Context())
			if tenant == "" {
				tenant = strings.TrimSpace(c.GetHeader("X-Tenant-ID"))
			}
			req = core.Request{
				TenantID: tenant,
				Subject:  subject,
				Resource: resource,
				Action:   action,
			}
		}
		if strings.TrimSpace(req.Resource) == "" {
			req.Resource = resource
		}
		if strings.TrimSpace(req.Action) == "" {
			req.Action = action
		}
		if strings.TrimSpace(req.Subject) == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{errorKey: "missing subject"})
			return
		}

		decision, err := authorizer.Check(c.Request.Context(), req)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{errorKey: "authorization service unavailable"})
			return
		}
		if !decision.Allowed {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{errorKey: "forbidden", "reason": decision.Reason})
			return
		}
		c.Next()
	}
}
