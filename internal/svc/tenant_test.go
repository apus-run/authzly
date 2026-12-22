package svc_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/pkg/errno"
)

func TestTenantSettingsOnCreateAndUpdate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore())
	ctrl, err := svc.NewControlService(store, cache.NoopNotifier{}, nil)
	require.NoError(t, err)
	for _, invalid := range []domain.Tenant{
		{ID: "acme", Name: "Acme", Status: "unknown"},
		{ID: "acme", Name: "Acme", DecisionMode: "unknown"},
	} {
		_, _, err = ctrl.CreateTenant(ctx, invalid)
		require.ErrorIs(t, err, errno.ErrInvalidArgument)
		invalid.ID = "default"
		_, _, err = ctrl.UpdateTenant(ctx, invalid)
		require.ErrorIs(t, err, errno.ErrInvalidArgument)
	}
	created, _, err := ctrl.CreateTenant(ctx, domain.Tenant{ID: "acme", Name: "Acme"})
	require.NoError(t, err)
	require.Equal(t, domain.TenantStatusActive, created.Status)
	require.Equal(t, domain.DecisionModeHybridDenyOverrides, created.DecisionMode)
	_, _, err = ctrl.UpdateTenant(ctx, domain.Tenant{
		ID: "acme", Status: domain.TenantStatusDisabled, DecisionMode: domain.DecisionModeRBACThenABAC,
	})
	require.NoError(t, err)
	updated, _, err := ctrl.UpdateTenant(ctx, domain.Tenant{ID: "acme", Name: "Renamed"})
	require.NoError(t, err)
	require.Equal(t, domain.TenantStatusDisabled, updated.Status)
	require.Equal(t, domain.DecisionModeRBACThenABAC, updated.DecisionMode)
}
