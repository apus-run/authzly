// Package httpplugin provides standard net/http authorization middleware backed by core.Authorizer.
package httpplugin

import (
	"net/http"
	"strings"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/pkg/reqctx"
)

// RequestBuilder derives a core.Request from an incoming *http.Request.
type RequestBuilder func(r *http.Request) (core.Request, error)

// Middleware enforces authorization on net/http handlers using authorizer.
// Fails closed: missing subject returns 401, denied returns 403, authorizer error returns 503.
func Middleware(authorizer core.Authorizer, resource, action string, builders ...RequestBuilder) func(http.Handler) http.Handler {
	var builder RequestBuilder
	if len(builders) > 0 {
		builder = builders[0]
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authorizer == nil {
				http.Error(w, "authorizer unavailable", http.StatusServiceUnavailable)
				return
			}
			var req core.Request
			if builder != nil {
				built, err := builder(r)
				if err != nil {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				req = built
			} else {
				req = defaultRequest(r, resource, action)
			}
			if strings.TrimSpace(req.Resource) == "" {
				req.Resource = resource
			}
			if strings.TrimSpace(req.Action) == "" {
				req.Action = action
			}
			if strings.TrimSpace(req.Subject) == "" {
				http.Error(w, "missing subject", http.StatusUnauthorized)
				return
			}

			decision, err := authorizer.Check(r.Context(), req)
			if err != nil {
				http.Error(w, "authorization service unavailable", http.StatusServiceUnavailable)
				return
			}
			if !decision.Allowed {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func defaultRequest(r *http.Request, resource, action string) core.Request {
	subject, _ := reqctx.SubjectID(r.Context())
	if subject == "" {
		subject = strings.TrimSpace(r.Header.Get("X-Subject-ID"))
	}
	tenant, _ := reqctx.TenantID(r.Context())
	if tenant == "" {
		tenant = strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	}
	return core.Request{
		TenantID: tenant,
		Subject:  subject,
		Resource: resource,
		Action:   action,
	}
}
