package conf

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestReadServerConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		yaml        string
		wantAddr    string
		wantHeader  int
		wantIdle    int
		wantProxies []string
		wantErr     string
	}{
		{
			name:       "applies safe defaults when omitted",
			yaml:       "server: {}\n",
			wantAddr:   ":8080",
			wantHeader: defaultReadHeaderTimeout,
			wantIdle:   defaultIdleTimeout,
		},
		{
			name: "accepts valid IP and CIDR trusted proxies",
			yaml: `server:
  addr: "127.0.0.1:18080"
  trusted_proxies: ["127.0.0.1", "10.0.0.0/8"]
  read_header_timeout: 5
  idle_timeout: 60
`,
			wantAddr:    "127.0.0.1:18080",
			wantHeader:  5,
			wantIdle:    60,
			wantProxies: []string{"127.0.0.1", "10.0.0.0/8"},
		},
		{
			name: "rejects negative timeouts",
			yaml: `server:
  read_timeout: -1
`,
			wantErr: "non-negative",
		},
		{
			name: "rejects invalid trusted proxy",
			yaml: `server:
  trusted_proxies: ["not-an-ip"]
`,
			wantErr: "invalid trusted proxy",
		},
		{
			name: "rejects empty trusted proxy entry",
			yaml: `server:
  trusted_proxies: ["   "]
`,
			wantErr: "empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, err := LoadConfig(writeTempConfig(t, tt.yaml))
			require.NoError(t, err)

			got, err := ReadServerConfig(v)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantAddr, got.Addr)
			require.Equal(t, tt.wantHeader, got.ReadHeaderTimeout)
			require.Equal(t, tt.wantIdle, got.IdleTimeout)
			require.Equal(t, tt.wantProxies, got.TrustedProxies)
		})
	}
}

func TestReadServerConfig_Nil(t *testing.T) {
	t.Parallel()
	_, err := ReadServerConfig(nil)
	require.ErrorContains(t, err, "config is nil")
}

func TestControlConfig(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, source string
		invalid      bool
	}{
		{"existing", "auth: {enabled: false}", false},
		{"production", "server: {environment: production}\nauth: {enabled: true, control_permissions: unified}", false},
		{"disabled in production", "server: {environment: prod}", true},
		{"unknown environment", "server: {environment: productionn}", true},
		{"unknown permissions", "auth: {control_permissions: both}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v, err := LoadConfig(writeTempConfig(t, tc.source))
			require.NoError(t, err)
			cfg, err := ReadAuthConfig(v)
			if tc.invalid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.name == "production" {
				require.True(t, cfg.Enabled)
				require.Equal(t, ControlPermissionsUnified, cfg.ControlPermissions)
			} else {
				require.Empty(t, cfg.ControlPermissions)
			}
		})
	}
}

func TestDecisionAuditMode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, config string
		invalid      bool
	}{
		{"legacy", "audit: {enabled: true}", false},
		{"explicit queue", "audit: {mode: async}", false},
		{"confirmed", "audit: {mode: required}", false},
		{"typo", "audit: {mode: require}", true},
		{"disabled", "audit: {mode: required, enabled: false}", true},
		{"volatile", "audit: {mode: required}\nstorage: {driver: MEMORY}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v, err := LoadConfig(writeTempConfig(t, tc.config))
			require.NoError(t, err)
			_, err = ReadAuditConfig(v)
			require.Equal(t, tc.invalid, err != nil)
		})
	}
}
