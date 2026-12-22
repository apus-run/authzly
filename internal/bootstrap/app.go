// Package bootstrap manages HTTP, gRPC, and background task lifecycles.
package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type drainTask struct{ TaskRuntime }

// AfterRequests keeps a request sink accepting records until HTTP and gRPC
// handlers have returned. Other workers can stop as soon as draining begins.
func AfterRequests(task TaskRuntime) TaskRuntime { return drainTask{task} }

// App manages the HTTP server, optional gRPC server, and background tasks.
type App struct {
	Tasks  []TaskRuntime
	GRPC   *GRPCServer
	Server *Server
}

// Run starts listeners and shuts down gracefully on SIGINT/SIGTERM.
func (a *App) Run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return a.RunContext(ctx)
}

// RunContext starts tasks in order, then serves until cancellation or any listener exits.
func (a *App) RunContext(ctx context.Context) error {
	if a == nil || a.Server == nil {
		return errors.New("app: http server is nil")
	}

	var attempted int
	var stopping sync.WaitGroup
	var sinks []TaskRuntime
	stopTasks := sync.OnceFunc(func() {
		for _, task := range a.Tasks[:attempted] {
			if _, ok := task.(drainTask); ok {
				sinks = append(sinks, task)
				continue
			}
			stopping.Go(task.Shutdown)
		}
	})
	defer func() {
		stopTasks()
		for _, sink := range sinks {
			stopping.Go(sink.Shutdown)
		}
		stopping.Wait()
	}()
	for _, task := range a.Tasks {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempted++
		if err := task.StartContext(ctx); err != nil {
			return fmt.Errorf("start background tasks: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	serveCtx, stopServing := context.WithCancel(ctx)
	defer stopServing()
	var servers sync.WaitGroup
	var httpServeErr, grpcServeErr, grpcShutdownErr error
	servers.Go(func() {
		defer stopServing()
		httpServeErr = a.Server.Start()
	})
	if a.GRPC != nil {
		servers.Go(func() {
			defer stopServing()
			// Shutdown owns the listener lifecycle, including a cancellation during startup.
			grpcServeErr = a.GRPC.Start(context.WithoutCancel(ctx))
		})
	}

	<-serveCtx.Done()
	a.Server.beginDrain()
	stopTasks()
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if a.GRPC != nil {
		servers.Go(func() { grpcShutdownErr = a.GRPC.Shutdown(shutdownCtx) })
	}
	httpShutdownErr := a.Server.Shutdown(shutdownCtx)
	servers.Wait()
	if errors.Is(httpServeErr, http.ErrServerClosed) {
		httpServeErr = nil
	}
	return errors.Join(httpShutdownErr, grpcShutdownErr, httpServeErr, grpcServeErr)
}
