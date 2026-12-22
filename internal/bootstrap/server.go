package bootstrap

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/internal/infra/conf"
	errormw "github.com/apus-run/authzly/pkg/httpx/middlewares/error"
)

// Server wraps Gin and net/http with request draining and safe graceful shutdown.
type Server struct {
	server         *http.Server
	engine         *gin.Engine
	cancelRequests context.CancelFunc

	mu       sync.Mutex
	draining bool
	requests sync.WaitGroup
}

func NewServer(config *conf.ServerConfig) *Server {
	engine := gin.New()
	if err := engine.SetTrustedProxies(config.TrustedProxies); err != nil {
		_ = engine.SetTrustedProxies(nil)
	}
	engine.Use(gin.Recovery())
	engine.Use(errormw.NewBuilder().Build())

	requestCtx, cancelRequests := context.WithCancel(context.Background())
	s := &Server{engine: engine, cancelRequests: cancelRequests}
	s.server = &http.Server{
		Addr:              config.Addr,
		Handler:           http.HandlerFunc(s.serveHTTP),
		BaseContext:       func(net.Listener) context.Context { return requestCtx },
		ReadHeaderTimeout: time.Duration(config.ReadHeaderTimeout) * time.Second,
		ReadTimeout:       time.Duration(config.ReadTimeout) * time.Second,
		WriteTimeout:      time.Duration(config.WriteTimeout) * time.Second,
		IdleTimeout:       time.Duration(config.IdleTimeout) * time.Second,
		MaxHeaderBytes:    config.MaxHeaderBytes,
	}
	return s
}

func (s *Server) Router() *gin.Engine {
	return s.engine
}

func (s *Server) Start() error {
	if s.server == nil {
		return nil
	}
	return s.server.ListenAndServe()
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.draining {
		s.mu.Unlock()
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	s.requests.Add(1)
	s.mu.Unlock()
	defer s.requests.Done()

	s.engine.ServeHTTP(w, r)
}

func (s *Server) beginDrain() {
	s.mu.Lock()
	s.draining = true
	s.mu.Unlock()
}

// Shutdown stops admitting new requests, drains active handlers, and waits for completion.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.server == nil {
		return nil
	}
	s.beginDrain()
	err := s.server.Shutdown(ctx)
	if err != nil {
		s.cancelRequests()
		err = errors.Join(err, s.server.Close())
	}
	s.requests.Wait()
	s.cancelRequests()
	return err
}
