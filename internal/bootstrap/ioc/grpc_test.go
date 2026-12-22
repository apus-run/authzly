package ioc

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/infra/conf"
)

func TestInitGRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     *conf.ServerConfig
		wantNil bool
		wantErr string
	}{
		{
			name:    "empty addr disables gRPC",
			cfg:     &conf.ServerConfig{},
			wantNil: true,
		},
		{
			name: "loopback without TLS succeeds",
			cfg:  &conf.ServerConfig{GRPC: conf.GRPCConfig{Addr: "127.0.0.1:0"}},
		},
		{
			name:    "non-loopback without TLS fails closed",
			cfg:     &conf.ServerConfig{GRPC: conf.GRPCConfig{Addr: "0.0.0.0:9090"}},
			wantErr: "requires TLS",
		},
		{
			name:    "partial TLS config fails",
			cfg:     &conf.ServerConfig{GRPC: conf.GRPCConfig{Addr: "127.0.0.1:9090", TLSCertFile: "cert.pem"}},
			wantErr: "both tls_cert_file and tls_key_file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := InitGRPC(tt.cfg, nil, nil, nil)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			if tt.wantNil {
				require.Nil(t, srv)
				return
			}
			require.NotNil(t, srv)
		})
	}
}
