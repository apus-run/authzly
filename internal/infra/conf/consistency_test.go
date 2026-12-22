package conf

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReadConsistencyConfig(t *testing.T) {
	// Default when nil
	cfg, err := ReadConsistencyConfig(nil)
	if err != nil {
		t.Fatalf("ReadConsistencyConfig(nil): %v", err)
	}
	if cfg.Mode != ConsistencyModeStrict || cfg.FallbackInterval() != time.Second {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err = os.WriteFile(path, []byte("consistency:\n  mode: event_driven\n  fallback_interval_ms: 250\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	v, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg, err = ReadConsistencyConfig(v)
	if err != nil {
		t.Fatalf("ReadConsistencyConfig: %v", err)
	}
	if cfg.Mode != ConsistencyModeEventDriven || cfg.FallbackInterval() != 250*time.Millisecond {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	// Invalid mode rejected
	badPath := filepath.Join(dir, "bad.yaml")
	if err = os.WriteFile(badPath, []byte("consistency:\n  mode: eventual\n"), 0o600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}
	vBad, err := LoadConfig(badPath)
	if err != nil {
		t.Fatalf("LoadConfig(bad): %v", err)
	}
	if _, err = ReadConsistencyConfig(vBad); err == nil {
		t.Fatalf("expected error for unsupported consistency mode")
	}
}

func TestCapacityConfig(t *testing.T) {
	t.Parallel()
	v, err := LoadConfig(writeTempConfig(t, `consistency:
  legacy_role_depth: true
  max_cached_tenants: 7
  max_cached_entries: 5000
  max_concurrent_reloads: 2
`))
	require.NoError(t, err)
	cfg, err := ReadConsistencyConfig(v)
	require.NoError(t, err)
	require.True(t, cfg.LegacyRoleDepth)
	require.Equal(t, 7, cfg.MaxCachedTenants)
	require.Equal(t, 5000, cfg.MaxCachedEntries)
	require.Equal(t, 2, cfg.MaxConcurrentReloads)
	for _, key := range []string{"max_cached_entries", "max_cached_tenants", "max_concurrent_reloads"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			src, loadErr := LoadConfig(writeTempConfig(t, "consistency:\n  "+key+": -1\n"))
			require.NoError(t, loadErr)
			_, cfgErr := ReadConsistencyConfig(src)
			require.ErrorContains(t, cfgErr, "capacity")
		})
	}
}
