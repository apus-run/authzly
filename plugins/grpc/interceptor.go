// Package grpcplugin provides a gRPC unary server interceptor backed by core.Authorizer.
package grpcplugin

import (
	"context"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/apus-run/authzly/core"
)

// RequestResolver maps a gRPC call to a core.Request.
// Returning check=false bypasses authorization for public methods (e.g. health checks).
type RequestResolver func(ctx context.Context, fullMethod string, req any) (authReq core.Request, check bool, err error)

// UnaryServerInterceptor enforces authorization on unary gRPC RPCs using authorizer.
func UnaryServerInterceptor(authorizer core.Authorizer, resolve RequestResolver) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if authorizer == nil || resolve == nil {
			return nil, status.Error(codes.Unavailable, "authorizer unavailable")
		}
		authReq, check, err := resolve(ctx, info.FullMethod, req)
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, err.Error())
		}
		if !check {
			return handler(ctx, req)
		}
		if strings.TrimSpace(authReq.Subject) == "" {
			return nil, status.Error(codes.Unauthenticated, "missing subject")
		}
		decision, err := authorizer.Check(ctx, authReq)
		if err != nil {
			return nil, status.Error(codes.Unavailable, "authorization service unavailable")
		}
		if !decision.Allowed {
			return nil, status.Error(codes.PermissionDenied, "permission denied")
		}
		return handler(ctx, req)
	}
}
