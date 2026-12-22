package grpc

import (
	"context"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/controlperm"
	"github.com/apus-run/authzly/pkg/reqctx"
)

const controlServicePrefix = "/authz.v1.ControlService/"

// UnaryAuthInterceptor enforces M2M API key authentication, per-app rate limiting,
// tenant binding, and control-plane dogfooding authorization for unary gRPC RPCs.
func UnaryAuthInterceptor(auth *svc.Authenticator) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if ids := metadata.ValueFromIncomingContext(ctx, "x-request-id"); len(ids) > 0 && len(ids[0]) <= 128 && reqctx.RequestID(ctx) == "" {
			ctx = reqctx.WithRequestID(ctx, ids[0])
		}
		if auth == nil || !auth.Enabled() {
			return handler(ctx, req)
		}
		if strings.HasPrefix(info.FullMethod, "/grpc.health.v1.Health/") {
			return handler(ctx, req)
		}
		var authHeader, tenantHeader string
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			if vals := md.Get("authorization"); len(vals) > 0 {
				authHeader = vals[0]
			}
			if vals := md.Get("x-tenant-id"); len(vals) > 0 {
				tenantHeader = vals[0]
			}
		}
		caller, err := auth.Authenticate(ctx, authHeader, tenantHeader)
		if err != nil {
			return nil, mapError(err)
		}
		ctx = reqctx.WithCaller(ctx, caller)
		if caller.TenantID != "" {
			ctx = reqctx.WithTenantID(ctx, caller.TenantID)
		}
		if strings.HasPrefix(info.FullMethod, controlServicePrefix) {
			checks := controlperm.RPCChecks(strings.TrimPrefix(info.FullMethod, controlServicePrefix), auth.UnifiedControl)
			if err := auth.AuthorizeControlPermissions(ctx, caller, checks); err != nil {
				return nil, mapError(err)
			}
		}
		return handler(ctx, req)
	}
}
