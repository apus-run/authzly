package ioc

import (
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/internal/bootstrap"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/health"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/rest"
	"github.com/apus-run/authzly/web"
)

// InitHTTP registers health probes, Prometheus metrics, data-plane, and control-plane routes on the HTTP server.
func InitHTTP(cfg *conf.ServerConfig, probes *health.Handler, handler *rest.Handler, control *rest.ControlHandler, auth *svc.Authenticator) *bootstrap.Server {
	server := bootstrap.NewServer(cfg)
	router := server.Router()
	web.RegisterRoutes(router)
	if probes != nil {
		probes.RegisterRoutes(router)
	}
	router.GET("/metrics", gin.WrapH(metrics.Default.Handler()))
	if handler != nil {
		handler.RegisterRoutes(router, rest.AuthMiddleware(auth))
	}
	if control != nil {
		control.RegisterAccess(router, auth)
		control.RegisterRoutes(router, rest.AuthMiddleware(auth), rest.ControlPlaneAuthzMiddleware(auth))
	}
	return server
}
