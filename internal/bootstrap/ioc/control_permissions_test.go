package ioc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/apus-run/authzly/internal/bootstrap/ioc"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
	"github.com/apus-run/authzly/internal/transport/rest"
)

func TestControlPermissionMigration(t *testing.T) {
	ctx := t.Context()
	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	apps := repo.NewMemoryAppStore()
	k, err := keyring.GenerateKey()
	require.NoError(t, err)
	ring, err := keyring.New(keyring.Config{ActiveKeyID: "test", Keys: map[string]string{"test": k}})
	require.NoError(t, err)
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(mem), nil, mgr.Invalidate, svc.WithKeyring(ring), svc.WithAppStore(apps))
	require.NoError(t, err)
	require.NoError(t, svc.BootstrapSystemTenant(ctx, ctrl))
	app, key, err := ctrl.CreateApp(ctx, "default", "reviewer", 0, nil)
	require.NoError(t, err)
	grant := func(resource, action string, effect domain.Effect) {
		t.Helper()
		_, grantErr := ctrl.SetSubjectOverride(ctx, domain.SystemTenantID, domain.SubjectOverrideRule{
			SubjectID: "app:" + app.KeyID, Resource: resource, Action: action, Effect: effect,
		})
		require.NoError(t, grantErr)
	}
	grant("control.policy", "validate", domain.EffectAllow)
	grant("control.policy", "publish", domain.EffectDeny)
	grant("control.policy_set", "put", domain.EffectAllow)
	grant("control.grpc", "ReplacePolicySet", domain.EffectAllow)
	for _, tc := range []struct {
		name, mode, method, suffix, rpc string
		httpCode                        int
		grpcCode                        codes.Code
	}{
		{"validate cannot read baseline", "unified", "POST", "/review", "ReviewPolicySet", http.StatusForbidden, codes.PermissionDenied},
		{"legacy writer cannot read baseline", "", "POST", "/review", "ReviewPolicySet", http.StatusForbidden, codes.PermissionDenied},
		{"review only", "unified", "POST", "/validate", "ValidatePolicySet", http.StatusOK, codes.OK},
		{"no rollback", "unified", "POST", "/rollback", "RollbackPolicySet", http.StatusForbidden, codes.PermissionDenied},
		{"no legacy fallback", "unified", "PUT", "", "ReplacePolicySet", http.StatusForbidden, codes.PermissionDenied},
		{"original grants", "", "PUT", "", "ReplacePolicySet", http.StatusOK, codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, initErr := ioc.InitAuthenticator(&conf.AuthConfig{Enabled: true, ControlPermissions: tc.mode}, apps, ring, mgr)
			require.NoError(t, initErr)
			server := ioc.InitHTTP(&conf.ServerConfig{}, nil, nil, rest.NewControlHandler(ctrl), auth)
			req := httptest.NewRequestWithContext(t.Context(), tc.method, "/api/v1/admin/policy-set"+tc.suffix, strings.NewReader(`{"revision":1,"policy_set":{"resources":[],"policies":[]}}`))
			req.Header.Set("Authorization", "Bearer "+key)
			res := httptest.NewRecorder()
			server.Router().ServeHTTP(res, req)
			require.Equal(t, tc.httpCode, res.Code, res.Body.String())
			call := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+key))
			info := &grpc.UnaryServerInfo{FullMethod: "/authz.v1.ControlService/" + tc.rpc}
			_, callErr := authzgrpc.UnaryAuthInterceptor(auth)(call, nil, info, func(context.Context, any) (any, error) { return struct{}{}, nil })
			require.Equal(t, tc.grpcCode, status.Code(callErr))
		})
	}
}
