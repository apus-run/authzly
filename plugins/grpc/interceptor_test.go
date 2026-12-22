package grpcplugin

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func TestGRPCPluginInterceptor(t *testing.T) {
	t.Parallel()

	eng, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, eng.RBAC().AddPolicy("acme", "role:ops", "order.Service", "Cancel"))
	require.NoError(t, eng.RBAC().AddRoleForUser("acme", "alice", "role:ops"))

	interceptor := UnaryServerInterceptor(eng, func(ctx context.Context, fullMethod string, _ any) (core.Request, bool, error) {
		if fullMethod == "/grpc.health.v1.Health/Check" {
			return core.Request{}, false, nil
		}
		sub, _ := reqctx.SubjectID(ctx)
		tenant, _ := reqctx.TenantID(ctx)
		return core.Request{
			TenantID: tenant,
			Subject:  sub,
			Resource: "order.Service",
			Action:   "Cancel",
		}, true, nil
	})

	okHandler := func(_ context.Context, _ any) (any, error) { return "ok", nil }

	// Public health check bypasses authz
	res, err := interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/grpc.health.v1.Health/Check"}, okHandler)
	require.NoError(t, err)
	require.Equal(t, "ok", res)

	// Allowed subject
	ctx := reqctx.WithTenantID(reqctx.WithSubjectID(context.Background(), "alice"), "acme")
	res, err = interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/order.Service/Cancel"}, okHandler)
	require.NoError(t, err)
	require.Equal(t, "ok", res)

	// Denied subject
	ctx2 := reqctx.WithTenantID(reqctx.WithSubjectID(context.Background(), "bob"), "acme")
	_, err = interceptor(ctx2, nil, &grpc.UnaryServerInfo{FullMethod: "/order.Service/Cancel"}, okHandler)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}
