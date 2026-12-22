package ioc

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/apus-run/authzly/internal/bootstrap"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/svc"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
)

// InitGRPC builds the optional gRPC listener and registers AuthzService and ControlService.
func InitGRPC(config *conf.ServerConfig, authzHandler *authzgrpc.Handler, controlHandler *authzgrpc.ControlHandler, auth *svc.Authenticator) (*bootstrap.GRPCServer, error) {
	if config == nil {
		return nil, nil //nolint:nilnil // nil server with no error signals disabled gRPC.
	}
	settings := config.GRPC
	settings.Addr = strings.TrimSpace(settings.Addr)
	if settings.Addr == "" {
		return nil, nil //nolint:nilnil // nil server with no error signals disabled gRPC.
	}

	transport, err := transportCredentials(settings)
	if err != nil {
		return nil, err
	}
	options := []grpc.ServerOption{
		grpc.MaxHeaderListSize(16 << 10),
		grpc.WaitForHandlers(true),
		grpc.UnaryInterceptor(authzgrpc.UnaryAuthInterceptor(auth)),
	}
	if transport != nil {
		options = append(options, grpc.Creds(transport))
	}
	server := grpc.NewServer(options...)
	if authzHandler != nil {
		authzHandler.RegisterServices(server)
	}
	if controlHandler != nil {
		controlHandler.RegisterServices(server)
	}
	return bootstrap.NewGRPCServer(settings.Addr, server), nil
}

func transportCredentials(config conf.GRPCConfig) (credentials.TransportCredentials, error) {
	host, _, err := net.SplitHostPort(config.Addr)
	if err != nil {
		return nil, fmt.Errorf("invalid gRPC listen address: %w", err)
	}
	if config.TLSCertFile == "" && config.TLSKeyFile == "" {
		ip, parseErr := netip.ParseAddr(host)
		if parseErr != nil || !ip.Unmap().IsLoopback() {
			return nil, errors.New("gRPC requires TLS on a non-loopback listen address")
		}
		return nil, nil //nolint:nilnil // A loopback listener may run without TLS.
	}
	if config.TLSCertFile == "" || config.TLSKeyFile == "" {
		return nil, errors.New("gRPC TLS requires both tls_cert_file and tls_key_file")
	}
	transport, err := credentials.NewServerTLSFromFile(config.TLSCertFile, config.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("configure gRPC TLS: %w", err)
	}
	return transport, nil
}
