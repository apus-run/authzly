package repo_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
)

func TestRevisionWriteInvalidatesOnlyTheTargetTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	mem := repo.NewMemoryStore()
	mem.UpsertTenant(domain.Tenant{ID: "other"})
	var reader repo.TenantPolicyReader = mem
	var writer repo.PolicyRevisionWriter = repo.NewMemoryPolicyAdminStore(mem)

	snap, err := reader.LoadTenantSnapshot(ctx, "default")
	require.NoError(t, err)
	_, err = writer.BumpRevision(ctx, "missing")
	require.ErrorIs(t, err, domain.ErrTenantNotFound)
	revision, err := writer.BumpRevision(ctx, snap.TenantID)
	require.NoError(t, err)
	require.Equal(t, snap.Revision+1, revision)

	fresh, current, err := reader.CheckRevision(ctx, snap.TenantID, snap.Revision, snap.NextBoundary)
	require.NoError(t, err)
	require.False(t, fresh)
	require.Equal(t, revision, current)
	fresh, _, err = reader.CheckRevision(ctx, "other", 1, nil)
	require.NoError(t, err)
	require.True(t, fresh)
}
