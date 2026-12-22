//go:build integration

package dao_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/apus-run/gala/components/db"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/repo/dao"
	"github.com/apus-run/authzly/internal/svc"
)

func TestFirstAdminTransaction(t *testing.T) {
	ctx := t.Context()
	conn := postgresTestDB(t)
	seed, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "20261220000002_seed_system_tenant.up.sql"))
	require.NoError(t, err)
	require.NoError(t, conn.Exec(string(seed)).Error)
	pool, err := conn.DB()
	require.NoError(t, err)
	// Reuse the isolated schema and exercise the real Gala transaction context.
	provider, err := db.NewDB(postgres.New(postgres.Config{Conn: pool}))
	require.NoError(t, err)
	key, err := keyring.GenerateKey()
	require.NoError(t, err)
	ring, err := keyring.New(keyring.Config{ActiveKeyID: "test", Keys: map[string]string{"test": key}})
	require.NoError(t, err)
	apps := dao.NewAppDAO(provider)
	ctrl, err := svc.NewControlService(dao.NewPolicyAdminStore(provider), nil, nil, svc.WithAppStore(apps), svc.WithKeyring(ring))
	require.NoError(t, err)
	deliveryErr := errors.New("key destination unavailable")
	err = apps.BootstrapSystemApp(ctx, func(tx context.Context) error {
		if _, issueErr := ctrl.ProvisionAdmin(tx); issueErr != nil {
			return issueErr
		}
		return deliveryErr
	})
	require.ErrorIs(t, err, deliveryErr)
	_, rev, err := ctrl.GetPolicySet(ctx, domain.SystemTenantID)
	require.NoError(t, err)
	require.Equal(t, int64(1), rev)
	var raw string
	issue := func(tx context.Context) error {
		var issueErr error
		raw, issueErr = ctrl.ProvisionAdmin(tx)
		return issueErr
	}
	require.NoError(t, apps.BootstrapSystemApp(ctx, issue))
	mgr, err := cache.NewTenantManager(dao.NewTenantPolicyReader(provider))
	require.NoError(t, err)
	auth, err := svc.NewAuthenticator(true, apps, ring, mgr)
	require.NoError(t, err)
	caller, err := auth.Authenticate(ctx, "Bearer "+raw, "")
	require.NoError(t, err)
	require.NoError(t, auth.AuthorizeControlPlane(ctx, caller, "control.tenant", "read"))
	require.ErrorIs(t, apps.BootstrapSystemApp(ctx, issue), domain.ErrConflict)
	require.NoError(t, ctrl.RevokeApp(ctx, domain.SystemTenantID, caller.KeyID))
	require.ErrorIs(t, apps.BootstrapSystemApp(ctx, issue), domain.ErrConflict)
}
