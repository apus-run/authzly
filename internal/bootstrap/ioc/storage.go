package ioc

import (
	"fmt"

	galaconf "github.com/apus-run/gala/components/conf"
	"github.com/apus-run/gala/components/logger"

	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/data"
	"github.com/apus-run/authzly/internal/infra/health"
	infralogger "github.com/apus-run/authzly/internal/infra/logger"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/repo/dao"
)

// StorageBundle holds the selected storage implementations (PostgreSQL with optional Redis or in-memory).
type StorageBundle struct {
	Driver             string
	TenantPolicyReader repo.TenantPolicyReader
	PolicyAdminStore   repo.PolicyAdminStore
	AppStore           repo.AppStore
	AuditStore         repo.AuditStore
	AttributeStore     repo.AttributeStore
	SchemaStore        repo.SchemaStore
	Notifier           cache.ChangeNotifier
	Readiness          *health.Readiness
}

// InitStorage initializes logger and wires either zero-dependency memory storage
// or production PostgreSQL storage based on storage.driver.
func InitStorage(v *galaconf.V, cfg *conf.StorageConfig) (*StorageBundle, func(), error) {
	if err := infralogger.InitLogger(v); err != nil {
		return nil, nil, err
	}
	driver := conf.StorageDriverPostgres
	if cfg != nil && cfg.Driver != "" {
		driver = cfg.Driver
	}

	switch driver {
	case conf.StorageDriverMemory:
		mem := repo.NewMemoryStore()
		bundle := &StorageBundle{
			Driver:             conf.StorageDriverMemory,
			TenantPolicyReader: mem,
			PolicyAdminStore:   repo.NewMemoryPolicyAdminStore(mem),
			AppStore:           repo.NewMemoryAppStore(),
			AuditStore:         repo.NewMemoryAuditStore(),
			AttributeStore:     repo.NewMemoryAttributeStore(),
			SchemaStore:        repo.NewMemorySchemaStore(),
			Notifier:           cache.NoopNotifier{},
			Readiness:          health.NewCustomReadiness(),
		}
		logger.Info("storage initialized", logger.String("driver", bundle.Driver))
		return bundle, func() {}, nil

	case conf.StorageDriverPostgres:
		dbProv, dbCleanup, err := data.InitDB(v)
		if err != nil {
			return nil, nil, err
		}
		notifier, closeNotifier := initNotifier(v)
		bundle := &StorageBundle{
			Driver:             conf.StorageDriverPostgres,
			TenantPolicyReader: dao.NewTenantPolicyReader(dbProv),
			PolicyAdminStore:   dao.NewPolicyAdminStore(dbProv),
			AppStore:           dao.NewAppDAO(dbProv),
			AuditStore:         dao.NewAuditDAO(dbProv),
			AttributeStore:     dao.NewAttributeDAO(dbProv),
			SchemaStore:        dao.NewSchemaDAO(dbProv),
			Notifier:           notifier,
			Readiness:          health.NewReadiness(dbProv),
		}
		cleanup := func() {
			closeNotifier()
			if dbCleanup != nil {
				dbCleanup()
			}
		}
		logger.Info("storage initialized", logger.String("driver", bundle.Driver))
		return bundle, cleanup, nil

	default:
		return nil, nil, fmt.Errorf("storage: unsupported driver %q", driver)
	}
}

// InitReadiness exposes the readiness probe configured for the active storage driver.
func InitReadiness(bundle *StorageBundle) *health.Readiness {
	if bundle == nil {
		return health.NewCustomReadiness()
	}
	return bundle.Readiness
}

// Keep publishing for mixed strict/event-driven deployments. A Redis client
// connects lazily, so an outage never blocks startup or the readiness probe.
func initNotifier(v *galaconf.V) (stream cache.ChangeNotifier, cleanup func()) {
	if v.GetString("redis.addr") != "" {
		provider, closeProvider, err := data.InitRDB(v)
		if err == nil {
			notifier, notifyErr := cache.NewRedisNotifierOnChannel(provider, v.GetString("redis.channel"))
			if notifyErr == nil {
				return notifier, closeProvider
			}
			closeProvider()
		}
		logger.Warn("Redis notifications unavailable, enforcing strict revision checks")
	}
	return cache.NoopNotifier{}, func() {}
}
