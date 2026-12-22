// Package authnly bridges upstream Authnly authenticated identities into authzly authorization requests.
//
// Authzly remains strictly authorization-only: Authnly verifies user credentials/tokens upstream
// and supplies a verified Identity, which this package maps into reqctx and core.Request.
package authnly

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"

	"github.com/apus-run/gala/pkg/ctxkey"
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/pkg/reqctx"
)

// Identity represents a verified user or service identity produced by Authnly upstream.
type Identity struct {
	SubjectID  string
	TenantID   string
	Email      string
	Scopes     []string
	Attributes map[string]any
}

// Verifier verifies an incoming request (e.g. Authnly session/JWT) and returns a trusted Identity.
type Verifier func(ctx context.Context, r *http.Request) (Identity, error)

var identityKey = ctxkey.NewContextKey[Identity]()

// WithIdentity attaches a verified Authnly Identity to ctx and populates reqctx SubjectID/TenantID.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	ctx = identityKey.NewContext(ctx, id)
	if id.SubjectID != "" {
		ctx = reqctx.WithSubjectID(ctx, id.SubjectID)
	}
	if id.TenantID != "" {
		ctx = reqctx.WithTenantID(ctx, id.TenantID)
	}
	return ctx
}

// FromContext extracts the verified Authnly Identity from ctx.
func FromContext(ctx context.Context) (Identity, bool) {
	return identityKey.FromContext(ctx)
}

// BuildRequest translates an Authnly Identity into a core.Request with subject attributes populated.
func BuildRequest(id Identity, resource, action string, resourceAttrs, contextAttrs map[string]any) core.Request {
	subAttrs := make(map[string]any, len(id.Attributes)+3)
	maps.Copy(subAttrs, id.Attributes)
	subAttrs["id"] = id.SubjectID
	if id.Email != "" {
		subAttrs["email"] = id.Email
	}
	if len(id.Scopes) > 0 {
		subAttrs["scopes"] = id.Scopes
	}
	return core.Request{
		TenantID:      id.TenantID,
		Subject:       id.SubjectID,
		Resource:      resource,
		Action:        action,
		SubjectAttrs:  subAttrs,
		ResourceAttrs: resourceAttrs,
		ContextAttrs:  contextAttrs,
	}
}

// BridgeGinMiddleware runs the upstream Authnly Verifier and attaches the verified Identity to Gin's request context.
func BridgeGinMiddleware(verify Verifier) gin.HandlerFunc {
	return func(c *gin.Context) {
		if verify == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "identity verifier not configured"})
			return
		}
		id, err := verify(c.Request.Context(), c.Request)
		if err != nil || strings.TrimSpace(id.SubjectID) == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
			return
		}
		c.Request = c.Request.WithContext(WithIdentity(c.Request.Context(), id))
		c.Next()
	}
}

// GinRequestBuilder returns a RequestBuilder compatible with plugins/gin that constructs
// a core.Request from the Authnly Identity placed in context by BridgeGinMiddleware.
func GinRequestBuilder(resource, action string, resourceAttrsFn func(c *gin.Context) map[string]any) func(c *gin.Context) (core.Request, error) {
	return func(c *gin.Context) (core.Request, error) {
		id, ok := FromContext(c.Request.Context())
		if !ok || strings.TrimSpace(id.SubjectID) == "" {
			return core.Request{}, errors.New("missing authnly identity in context")
		}
		var resAttrs map[string]any
		if resourceAttrsFn != nil {
			resAttrs = resourceAttrsFn(c)
		}
		return BuildRequest(id, resource, action, resAttrs, nil), nil
	}
}
