//go:build wireinject

package main

import (
	"github.com/google/wire"

	"github.com/apus-run/authzly/internal/bootstrap"
	"github.com/apus-run/authzly/internal/bootstrap/ioc"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/health"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
	"github.com/apus-run/authzly/internal/transport/rest"
)

var baseSet = wire.NewSet(
	conf.InitConfig,
	conf.ReadStorageConfig,
	ioc.InitStorage,
	conf.ReadServerConfig,
	conf.ReadAuthConfig,
	conf.ReadAuditConfig,
	conf.ReadConsistencyConfig,
	ioc.InitHTTP,
	ioc.InitGRPC,
	ioc.InitReadiness,
	health.NewHandler,
)

// initApp wires HTTP, gRPC, async audit tasks, M2M auth, and control-plane services.
func initApp() (*bootstrap.App, func(), error) {
	panic(wire.Build(
		baseSet,
		ioc.InitTenantManager,
		ioc.InitAuthorizer,
		ioc.InitKeyring,
		ioc.InitAppStore,
		ioc.InitAuditStore,
		ioc.InitAuditCollector,
		ioc.InitTasks,
		ioc.InitService,
		ioc.InitAuthenticator,
		ioc.InitRegressionGate,
		ioc.InitControlService,
		rest.NewHandler,
		rest.NewControlHandler,
		authzgrpc.NewHandler,
		authzgrpc.NewControlHandler,
		wire.Struct(new(bootstrap.App), "Tasks", "GRPC", "Server"),
	))
}
