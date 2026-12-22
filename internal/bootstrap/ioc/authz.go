package ioc

import (
	"errors"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/bootstrap"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/scenario"
	"github.com/apus-run/authzly/internal/svc"
	galaconf "github.com/apus-run/gala/components/conf"
)

// InitTenantManager connects the tenant cache to the selected policy reader.
func InitTenantManager(bundle *StorageBundle, cfg *conf.ConsistencyConfig) (*cache.TenantManager, error) {
	if cfg == nil {
		return cache.NewTenantManager(bundle.TenantPolicyReader)
	}
	opts := []cache.ManagerOption{
		cache.WithCapacity(cfg.MaxCachedTenants, cfg.MaxCachedEntries, cfg.MaxConcurrentReloads),
		cache.WithLegacyRoleDepth(cfg.LegacyRoleDepth),
	}
	if notifier, ok := bundle.Notifier.(*cache.RedisNotifier); cfg.Mode == conf.ConsistencyModeEventDriven && ok {
		opts = append(opts, cache.WithConsistencyMode(cache.ConsistencyEventDriven),
			cache.WithFallbackInterval(cfg.FallbackInterval()), cache.WithSubscription(notifier.CanReuse))
	}
	return cache.NewTenantManager(bundle.TenantPolicyReader, opts...)
}

// InitAuthorizer binds *cache.TenantManager to core.Authorizer.
func InitAuthorizer(mgr *cache.TenantManager) core.Authorizer {
	return mgr
}

// InitKeyring constructs the HMAC keyring. Fails closed when auth is enabled without valid keys.
func InitKeyring(cfg *conf.AuthConfig) (*keyring.Keyring, error) {
	if cfg == nil {
		return nil, nil //nolint:nilnil // nil keyring signals disabled M2M key issuance.
	}
	if !cfg.Enabled && len(cfg.HMAC.Keys) == 0 {
		return nil, nil //nolint:nilnil // nil keyring when auth is disabled and no keys configured.
	}
	return keyring.New(cfg.HMAC)
}

// InitAppStore returns the active AppStore from the StorageBundle.
func InitAppStore(bundle *StorageBundle) repo.AppStore {
	return bundle.AppStore
}

// InitAuditStore returns the active AuditStore from the StorageBundle.
func InitAuditStore(bundle *StorageBundle) repo.AuditStore {
	return bundle.AuditStore
}

// InitAuditCollector constructs the shared decision and operation audit writer.
func InitAuditCollector(store repo.AuditStore, cfg *conf.AuditConfig) *svc.AuditCollector {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	return svc.NewAuditCollector(store, svc.AuditCollectorConfig{
		Required:      cfg.Mode == conf.AuditRequired,
		BufferSize:    cfg.BufferSize,
		BatchSize:     cfg.BatchSize,
		FlushInterval: cfg.FlushInterval(),
	})
}

// InitTasks registers background TaskRuntime workers managed by bootstrap.App.
func InitTasks(audit *svc.AuditCollector, bundle *StorageBundle, mgr *cache.TenantManager, cfg *conf.ConsistencyConfig) []bootstrap.TaskRuntime {
	var tasks []bootstrap.TaskRuntime
	if audit != nil {
		tasks = append(tasks, bootstrap.AfterRequests(audit))
	}
	if cfg != nil && cfg.Mode == conf.ConsistencyModeEventDriven && bundle.Notifier != nil {
		if _, noop := bundle.Notifier.(cache.NoopNotifier); !noop {
			tasks = append(tasks, cache.NewSubscriber(bundle.Notifier, mgr))
		}
	}
	return tasks
}

// InitService connects decision auditing and managed attributes to the authorizer.
func InitService(authorizer core.Authorizer, audit *svc.AuditCollector, bundle *StorageBundle) *svc.Service {
	var opts []svc.ServiceOption
	if audit != nil {
		opts = append(opts, svc.WithAuditRecorder(audit))
	}
	if bundle != nil && bundle.AttributeStore != nil {
		opts = append(opts, svc.WithServiceAttributeStore(bundle.AttributeStore))
	}
	return svc.NewService(authorizer, opts...)
}

// InitAuthenticator wires the M2M API key authenticator, per-app rate limiter, and control-plane dogfooding.
func InitAuthenticator(cfg *conf.AuthConfig, apps repo.AppStore, ring *keyring.Keyring, authorizer core.Authorizer) (*svc.Authenticator, error) {
	enabled := cfg != nil && cfg.Enabled
	auth, err := svc.NewAuthenticator(enabled, apps, ring, authorizer)
	if err != nil {
		return nil, err
	}
	auth.UnifiedControl = cfg != nil && cfg.ControlPermissions == conf.ControlPermissionsUnified
	return auth, nil
}

// InitRegressionGate reads trusted fixtures once, before any listener starts.
func InitRegressionGate(v *galaconf.V) (*scenario.Gate, error) {
	var cfg struct {
		Required bool               `mapstructure:"required"`
		Suites   []scenario.Fixture `mapstructure:"suites"`
	}
	if err := v.UnmarshalKey("publication", &cfg); err != nil {
		return nil, err
	}
	if !cfg.Required {
		if len(cfg.Suites) > 0 {
			return nil, errors.New("publication.suites requires publication.required")
		}
		return nil, nil //nolint:nilnil // Compatibility mode without a publication gate.
	}
	return scenario.LoadGate(cfg.Suites)
}

// InitControlService wires PolicyAdminStore, AppStore, AuditStore, AttributeStore, SchemaStore, Keyring, ChangeNotifier, and local invalidation.
func InitControlService(
	bundle *StorageBundle,
	mgr *cache.TenantManager,
	apps repo.AppStore,
	ring *keyring.Keyring,
	audit repo.AuditStore,
	collector *svc.AuditCollector,
	gate *scenario.Gate,
) (*svc.ControlService, error) {
	notifier := bundle.Notifier
	if notifier == nil {
		notifier = cache.NoopNotifier{}
	}
	var invalidate func(domain.PolicyChangeEvent)
	if mgr != nil {
		invalidate = mgr.Invalidate
	}
	return svc.NewControlService(
		bundle.PolicyAdminStore,
		notifier,
		invalidate,
		svc.WithAppStore(apps),
		svc.WithKeyring(ring),
		svc.WithAuditStore(audit),
		svc.WithOperationRecorder(collector),
		svc.WithRegressionGate(gate),
		svc.WithAttributeStore(bundle.AttributeStore),
		svc.WithSchemaStore(bundle.SchemaStore),
	)
}
