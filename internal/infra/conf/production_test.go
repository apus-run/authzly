package conf

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/infra/keyring"
)

func TestProductionExample(t *testing.T) {
	v, err := LoadConfig(filepath.Join("..", "..", "..", "configs", "production.example.yaml"))
	require.NoError(t, err)
	require.Equal(t, "production", v.GetString("server.environment"))
	require.Empty(t, v.GetString("db.dsn"))
	require.True(t, v.GetBool("publication.required"))
	require.Empty(t, v.GetString("server.grpc.addr"))
	storage, err := ReadStorageConfig(v)
	require.NoError(t, err)
	require.Equal(t, StorageDriverPostgres, storage.Driver)
	consistency, err := ReadConsistencyConfig(v)
	require.NoError(t, err)
	require.Equal(t, ConsistencyModeStrict, consistency.Mode)
	audit, err := ReadAuditConfig(v)
	require.NoError(t, err)
	require.True(t, audit.Enabled)
	require.Equal(t, AuditRequired, audit.Mode)
	t.Setenv("AUTHZLY_HMAC_KEYS_K1", "")
	t.Setenv("AUTHZLY_HMAC_ACTIVE_KEY_ID", "")
	auth, err := ReadAuthConfig(v)
	require.NoError(t, err)
	require.True(t, auth.Enabled)
	require.Equal(t, ControlPermissionsUnified, auth.ControlPermissions)
	require.Equal(t, "k1", auth.HMAC.ActiveKeyID)
	require.Empty(t, auth.HMAC.Keys["k1"])
	_, err = keyring.New(auth.HMAC)
	require.Error(t, err)
}
