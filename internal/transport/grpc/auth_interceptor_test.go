package grpc_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
)

func TestGRPC_UnaryAuthInterceptor_AndAppAuditRPCs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	appStore := repo.NewMemoryAppStore()
	auditStore := repo.NewMemoryAuditStore()

	k1, err := keyring.GenerateKey()
	require.NoError(t, err)
	ring, err := keyring.New(keyring.Config{ActiveKeyID: "k1", Keys: map[string]string{"k1": k1}})
	require.NoError(t, err)

	ctrlSvc, err := svc.NewControlService(
		repo.NewMemoryPolicyAdminStore(mem),
		cache.NoopNotifier{},
		mgr.Invalidate,
		svc.WithAppStore(appStore),
		svc.WithKeyring(ring),
		svc.WithAuditStore(auditStore),
	)
	require.NoError(t, err)
	require.NoError(t, svc.BootstrapSystemTenant(ctx, ctrlSvc))

	adminApp, adminKey, err := ctrlSvc.CreateApp(ctx, domain.SystemTenantID, "grpc-admin", 0, nil)
	require.NoError(t, err)
	_, err = ctrlSvc.AssignSubjectRole(ctx, domain.SystemTenantID, domain.SubjectRoleBinding{
		SubjectID: "app:" + adminApp.KeyID,
		RoleCode:  domain.PlatformAdminRole,
	})
	require.NoError(t, err)

	_, regularKey, err := ctrlSvc.CreateApp(ctx, "default", "grpc-client", 0, nil)
	require.NoError(t, err)

	auth, err := svc.NewAuthenticator(true, appStore, ring, mgr)
	require.NoError(t, err)
	interceptor := authzgrpc.UnaryAuthInterceptor(auth)
	ctrlHandler := authzgrpc.NewControlHandler(ctrlSvc)

	callControl := func(callCtx context.Context, method string, fn func(context.Context) (any, error)) (any, error) {
		return interceptor(callCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/authz.v1.ControlService/" + method}, func(c context.Context, _ any) (any, error) {
			return fn(c)
		})
	}

	// Unauthenticated -> Unauthenticated
	_, err = callControl(ctx, "ListTenants", func(c context.Context) (any, error) {
		return ctrlHandler.ListTenants(c, &authzv1.ListTenantsRequest{})
	})
	require.Equal(t, codes.Unauthenticated, status.Code(err))

	// Non-admin app -> PermissionDenied
	regCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+regularKey))
	_, err = callControl(regCtx, "ListTenants", func(c context.Context) (any, error) {
		return ctrlHandler.ListTenants(c, &authzv1.ListTenantsRequest{})
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	// Matching metadata cannot authorize a foreign tenant in a batch item.
	data := authzgrpc.NewHandler(svc.NewService(mgr))
	_, err = interceptor(regCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/authz.v1.AuthzService/BatchCheck"}, func(c context.Context, _ any) (any, error) {
		return data.BatchCheck(c, &authzv1.BatchCheckRequest{Items: []*authzv1.CheckRequest{{Subject: "a", Resource: "doc", Action: "read"}, {TenantId: "system", Subject: "a", Resource: "doc", Action: "read"}}})
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	// Admin app -> CreateApp, ListApps, RevokeApp, ListAuditLogs succeed
	adminCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+adminKey))
	res, err := callControl(adminCtx, "CreateApp", func(c context.Context) (any, error) {
		return ctrlHandler.CreateApp(c, &authzv1.CreateAppRequest{TenantId: "default", Name: "svc-a", RateLimit: 10})
	})
	require.NoError(t, err)
	created, ok := res.(*authzv1.CreateAppResponse)
	require.True(t, ok)
	require.NotEmpty(t, created.GetApiKey())
	require.NotEmpty(t, created.GetApp().GetKeyId())

	listRes, err := callControl(adminCtx, "ListApps", func(c context.Context) (any, error) {
		return ctrlHandler.ListApps(c, &authzv1.ListAppsRequest{TenantId: "default"})
	})
	require.NoError(t, err)
	apps, ok := listRes.(*authzv1.ListAppsResponse)
	require.True(t, ok)
	require.GreaterOrEqual(t, len(apps.GetApps()), 2)

	_, err = callControl(adminCtx, "RevokeApp", func(c context.Context) (any, error) {
		return ctrlHandler.RevokeApp(c, &authzv1.RevokeAppRequest{TenantId: "default", KeyId: created.GetApp().GetKeyId()})
	})
	require.NoError(t, err)

	require.NoError(t, auditStore.BatchInsertAuditLogs(ctx, []domain.AuditLog{
		{TenantID: "default", SubjectID: "alice", Resource: "doc", Action: "read", Allowed: true, Effect: "allow", Reason: "rbac allowed"},
	}))
	auditRes, err := callControl(adminCtx, "ListAuditLogs", func(c context.Context) (any, error) {
		return ctrlHandler.ListAuditLogs(c, &authzv1.ListAuditLogsRequest{TenantId: "default"})
	})
	require.NoError(t, err)
	logs, ok := auditRes.(*authzv1.ListAuditLogsResponse)
	require.True(t, ok)
	require.Len(t, logs.GetLogs(), 1)
}
