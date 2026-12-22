package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
)

// GRPCServer owns the gRPC listener and its standard health service.
type GRPCServer struct {
	addr   string
	server *grpc.Server
	health *grpcHealth
}

func NewGRPCServer(addr string, server *grpc.Server) *GRPCServer {
	watchCtx, stopWatch := context.WithCancel(context.Background())
	h := &grpcHealth{Server: health.NewServer(), watchCtx: watchCtx, stopWatch: stopWatch}
	h.SetServingStatus("", healthv1.HealthCheckResponse_NOT_SERVING)
	healthv1.RegisterHealthServer(server, h)
	for service := range server.GetServiceInfo() {
		h.SetServingStatus(service, healthv1.HealthCheckResponse_NOT_SERVING)
	}
	return &GRPCServer{addr: addr, server: server, health: h}
}

func (s *GRPCServer) Start(ctx context.Context) error {
	var config net.ListenConfig
	listener, err := config.Listen(ctx, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listen for gRPC: %w", err)
	}
	s.health.SetServingStatus("", healthv1.HealthCheckResponse_SERVING)
	for service := range s.server.GetServiceInfo() {
		s.health.SetServingStatus(service, healthv1.HealthCheckResponse_SERVING)
	}
	err = s.server.Serve(listener)
	if errors.Is(err, grpc.ErrServerStopped) {
		return nil
	}
	return err
}

func (s *GRPCServer) Shutdown(ctx context.Context) error {
	s.health.Shutdown()
	s.health.stopWatch()
	done := make(chan struct{})
	go func() {
		s.server.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.server.Stop()
		<-done
		return ctx.Err()
	}
}

type grpcHealth struct {
	*health.Server
	watchCtx  context.Context
	stopWatch context.CancelFunc
}

// Watch exits during drain so long-lived health probes cannot block graceful shutdown.
func (h *grpcHealth) Watch(req *healthv1.HealthCheckRequest, stream healthv1.Health_WatchServer) error {
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	stop := context.AfterFunc(h.watchCtx, cancel)
	defer stop()
	return h.Server.Watch(req, healthWatchStream{Health_WatchServer: stream, ctx: ctx})
}

type healthWatchStream struct {
	healthv1.Health_WatchServer
	ctx context.Context
}

func (s healthWatchStream) Context() context.Context { return s.ctx }
