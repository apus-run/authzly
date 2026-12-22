package svc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/pkg/errno"
)

func TestAuthenticator_M2M_RateLimit_TenantBinding_AndDogfooding(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	appStore := repo.NewMemoryAppStore()

	k1, err := keyring.GenerateKey()
	require.NoError(t, err)
	ring, err := keyring.New(keyring.Config{ActiveKeyID: "k1", Keys: map[string]string{"k1": k1}})
	require.NoError(t, err)

	ctrl, err := NewControlService(
		repo.NewMemoryPolicyAdminStore(mem),
		cache.NoopNotifier{},
		mgr.Invalidate,
		WithAppStore(appStore),
		WithKeyring(ring),
	)
	require.NoError(t, err)
	require.NoError(t, BootstrapSystemTenant(ctx, ctrl))

	// Create a tenant-scoped app with rate_limit=2/s.
	_, _, err = ctrl.CreateTenant(ctx, domain.Tenant{ID: "acme", Name: "Acme"})
	require.NoError(t, err)
	acmeApp, acmeKey, err := ctrl.CreateApp(ctx, "acme", "acme-backend", 2, nil)
	require.NoError(t, err)

	// Create a system admin app and assign platform_admin role in "system" tenant.
	sysApp, sysKey, err := ctrl.CreateApp(ctx, domain.SystemTenantID, "ops-cli", 0, nil)
	require.NoError(t, err)
	_, err = ctrl.AssignSubjectRole(ctx, domain.SystemTenantID, domain.SubjectRoleBinding{
		SubjectID: "app:" + sysApp.KeyID,
		RoleCode:  domain.PlatformAdminRole,
	})
	require.NoError(t, err)

	auth, err := NewAuthenticator(true, appStore, ring, mgr)
	require.NoError(t, err)

	// 1. Missing or invalid key -> 401
	_, err = auth.Authenticate(ctx, "", "acme")
	require.ErrorIs(t, err, errno.ErrUnauthorized)
	_, err = auth.Authenticate(ctx, "Bearer bad.key", "acme")
	require.ErrorIs(t, err, errno.ErrUnauthorized)

	// 2. Valid key with matching tenant -> OK; rate limit kicks in on 3rd burst call
	caller, err := auth.Authenticate(ctx, "Bearer "+acmeKey, "acme")
	require.NoError(t, err)
	require.Equal(t, acmeApp.KeyID, caller.KeyID)

	_, err = auth.Authenticate(ctx, "Bearer "+acmeKey, "acme")
	require.NoError(t, err)
	_, err = auth.Authenticate(ctx, "Bearer "+acmeKey, "acme")
	require.ErrorIs(t, err, errno.ErrTooManyRequests)

	// 3. Cross-tenant access denied for tenant-scoped app
	otherApp, otherKey, err := ctrl.CreateApp(ctx, "acme", "acme-other", 0, nil)
	require.NoError(t, err)
	_ = otherApp
	_, err = auth.Authenticate(ctx, "Bearer "+otherKey, "default")
	require.ErrorIs(t, err, errno.ErrForbidden)

	// 4. Dogfooding: non-admin app denied on control plane; platform_admin app allowed
	acmeCaller, err := auth.Authenticate(ctx, "Bearer "+otherKey, "acme")
	require.NoError(t, err)
	err = auth.AuthorizeControlPlane(ctx, acmeCaller, "control.tenants", "post")
	require.ErrorIs(t, err, errno.ErrForbidden)

	sysCaller, err := auth.Authenticate(ctx, "Bearer "+sysKey, "acme")
	require.NoError(t, err)
	require.NoError(t, auth.AuthorizeControlPlane(ctx, sysCaller, "control.tenants", "post"))
	require.ErrorIs(t, auth.AuthorizeControlPlane(ctx, sysCaller, "", ""), errno.ErrForbidden)

	// 5. Revoked app fails closed immediately
	require.NoError(t, ctrl.RevokeApp(ctx, "acme", otherApp.KeyID))
	_, err = auth.Authenticate(ctx, "Bearer "+otherKey, "acme")
	require.ErrorIs(t, err, errno.ErrUnauthorized)

	// 6. Expired app fails closed
	past := time.Now().UTC().Add(-time.Minute)
	_, expKey, err := ctrl.CreateApp(ctx, "acme", "expired-app", 0, &past)
	require.NoError(t, err)
	_, err = auth.Authenticate(ctx, "Bearer "+expKey, "acme")
	require.ErrorIs(t, err, errno.ErrUnauthorized)
}
