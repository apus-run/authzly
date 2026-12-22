package bootstrap

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/infra/conf"
)

func TestApp_RunWithoutServer(t *testing.T) {
	var nilApp *App
	require.Error(t, nilApp.Run())
	require.Error(t, (&App{}).Run())
}

type fakeTasks struct {
	start         func(context.Context) error
	stopped       bool
	shutdownCalls int
	onStop        func()
}

func (f *fakeTasks) StartContext(ctx context.Context) error { return f.start(ctx) }
func (f *fakeTasks) Shutdown() {
	f.shutdownCalls++
	if f.stopped {
		return
	}
	f.stopped = true
	if f.onStop != nil {
		f.onStop()
	}
}

func TestAppStopsAttemptedTasksOnStartupFailure(t *testing.T) {
	var order []string
	boom := errors.New("second task failed")
	task := func(name string, err error) *fakeTasks {
		return &fakeTasks{start: func(context.Context) error {
			order = append(order, name)
			return err
		}}
	}
	first, second, third := task("first", nil), task("second", boom), task("third", nil)
	app := &App{Server: NewServer(&conf.ServerConfig{}), Tasks: []TaskRuntime{first, second, third}}

	err := app.RunContext(context.Background())
	require.ErrorIs(t, err, boom)
	require.Equal(t, []string{"first", "second"}, order)
	require.Equal(t, 1, first.shutdownCalls)
	require.Equal(t, 1, second.shutdownCalls)
	require.Zero(t, third.shutdownCalls)
}

func TestAppShutdownAfterServingRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan struct{})
	handled := make(chan struct{})
	sink := &fakeTasks{start: func(context.Context) error { return nil }, onStop: func() {
		select {
		case <-handled:
		default:
			t.Error("audit writer stopped before its last handler returned")
		}
	}}
	tasks := &fakeTasks{
		start:  func(context.Context) error { return nil },
		onStop: func() { close(stopped) },
	}
	server := NewServer(&conf.ServerConfig{Addr: addr})
	server.Router().GET("/shutdown-test", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
		cancel()
		<-stopped
		close(handled)
	})
	app := &App{Server: server, Tasks: []TaskRuntime{tasks, AfterRequests(sink)}}

	done := make(chan error, 1)
	go func() { done <- app.RunContext(ctx) }()

	client := &http.Client{Timeout: time.Second}
	require.Eventually(t, func() bool {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/shutdown-test", http.NoBody)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusNoContent
	}, 3*time.Second, 10*time.Millisecond)

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("app did not finish shutdown")
	}
	require.True(t, tasks.stopped)
	require.Equal(t, 1, tasks.shutdownCalls)
	require.Equal(t, 1, sink.shutdownCalls)
}

func TestServerShutdownJoinsHandlersAndDrainsNewRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server := NewServer(&conf.ServerConfig{})
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.server.Close() })

	handlerEntered := make(chan struct{})
	handlerCanceled := make(chan struct{})
	finalized := make(chan struct{})
	release := sync.OnceFunc(func() { close(finalized) })
	t.Cleanup(release)

	server.Router().POST("/in-flight", func(c *gin.Context) {
		close(handlerEntered)
		<-c.Request.Context().Done()
		close(handlerCanceled)
		<-finalized
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.server.Serve(listener) }()

	requestDone := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+listener.Addr().String()+"/in-flight", strings.NewReader("body"))
		if err != nil {
			requestDone <- err
			return
		}
		req.Header.Set("Content-Type", "text/plain")
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		requestDone <- err
	}()
	<-handlerEntered

	drainCtx, cancel := context.WithCancel(context.Background())
	cancel()
	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- server.Shutdown(drainCtx) }()
	<-handlerCanceled

	late := httptest.NewRecorder()
	server.server.Handler.ServeHTTP(late, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/in-flight", http.NoBody))
	require.Equal(t, http.StatusServiceUnavailable, late.Code)

	release()
	require.ErrorIs(t, <-shutdownDone, context.Canceled)
	require.ErrorIs(t, <-serveDone, http.ErrServerClosed)
	require.Error(t, <-requestDone)
}

func TestNewServer_TrustedProxies(t *testing.T) {
	tests := []struct {
		name           string
		trustedProxies []string
		remoteAddr     string
		forwardedFor   string
		wantClientIP   string
	}{
		{
			name:         "default config ignores spoofed forwarded header",
			remoteAddr:   "198.51.100.10:1234",
			forwardedFor: "203.0.113.9",
			wantClientIP: "198.51.100.10",
		},
		{
			name:           "trusted proxy allows forwarded client IP",
			trustedProxies: []string{"127.0.0.1"},
			remoteAddr:     "127.0.0.1:1234",
			forwardedFor:   "203.0.113.9",
			wantClientIP:   "203.0.113.9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			server := NewServer(&conf.ServerConfig{TrustedProxies: tt.trustedProxies})
			var gotIP string
			server.Router().GET("/ip", func(c *gin.Context) {
				gotIP = c.ClientIP()
				c.Status(http.StatusNoContent)
			})
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ip", http.NoBody)
			req.RemoteAddr = tt.remoteAddr
			req.Header.Set("X-Forwarded-For", tt.forwardedFor)
			rec := httptest.NewRecorder()
			server.Router().ServeHTTP(rec, req)
			require.Equal(t, http.StatusNoContent, rec.Code)
			require.Equal(t, tt.wantClientIP, gotIP)
		})
	}
}
