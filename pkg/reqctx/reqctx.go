// Package reqctx carries typed request-scoped metadata on context.Context.
package reqctx

import (
	"context"

	"github.com/apus-run/gala/pkg/ctxkey"
)

// Caller represents an authenticated M2M application caller.
type Caller struct {
	AppID     int64
	KeyID     string
	TenantID  string
	Name      string
	RateLimit int
}

// Subject returns the canonical authorization subject identifier for this M2M caller.
func (c Caller) Subject() string {
	if c.KeyID == "" {
		return ""
	}
	return "app:" + c.KeyID
}

var (
	requestIDKey = ctxkey.NewContextKey[string]()
	tenantIDKey  = ctxkey.NewContextKey[string]()
	subjectIDKey = ctxkey.NewContextKey[string]()
	callerKey    = ctxkey.NewContextKey[Caller]()
)

// WithRequestID attaches a request correlation ID to ctx.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return requestIDKey.NewContext(ctx, requestID)
}

// RequestID returns the request correlation ID from ctx, or "" if absent.
func RequestID(ctx context.Context) string {
	id, _ := requestIDKey.FromContext(ctx)
	return id
}

// WithTenantID attaches a tenant identifier to ctx.
func WithTenantID(ctx context.Context, tenantID string) context.Context {
	return tenantIDKey.NewContext(ctx, tenantID)
}

// TenantID returns the tenant identifier and whether it was explicitly set.
func TenantID(ctx context.Context) (string, bool) {
	return tenantIDKey.FromContext(ctx)
}

// WithSubjectID attaches an authenticated subject identifier to ctx.
func WithSubjectID(ctx context.Context, subjectID string) context.Context {
	return subjectIDKey.NewContext(ctx, subjectID)
}

// SubjectID returns the authenticated subject identifier and whether it was set.
func SubjectID(ctx context.Context) (string, bool) {
	return subjectIDKey.FromContext(ctx)
}

// WithCaller attaches an authenticated M2M Caller to ctx.
func WithCaller(ctx context.Context, caller Caller) context.Context {
	return callerKey.NewContext(ctx, caller)
}

// CallerFromContext returns the authenticated M2M Caller and whether one was set.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	return callerKey.FromContext(ctx)
}
