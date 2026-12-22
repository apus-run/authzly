// Package conf loads application configuration and validates listener settings.
package conf

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apus-run/gala/components/conf"
	"github.com/apus-run/gala/components/conf/file"
	"github.com/apus-run/gala/components/logger"
	"github.com/spf13/pflag"

	"github.com/apus-run/authzly/internal/infra/keyring"
)

// InitConfig loads configuration from ENV_CONFIG or the -c/--conf CLI flag.
func InitConfig() (*conf.V, error) {
	envConfig := os.Getenv("ENV_CONFIG")
	if envConfig == "" {
		pflag.StringVarP(&envConfig, "conf", "c", "configs/config.yaml", "config path")
		pflag.Parse()
	}
	return LoadConfig(envConfig)
}

// LoadConfig loads the named YAML file, or the default config file from a directory.
func LoadConfig(path string) (*conf.V, error) {
	info, err := os.Stat(path) //nolint:gosec // G703: the configuration path is explicitly selected by the process operator.
	if err != nil {
		return nil, fmt.Errorf("load config sources: %w", err)
	}
	c := conf.New([]file.Source{file.NewSource(path)})
	if err := c.Load(); err != nil {
		return nil, fmt.Errorf("load config sources: %w", err)
	}

	name := "config"
	if !info.IsDir() {
		name = strings.TrimSuffix(info.Name(), filepath.Ext(info.Name()))
	}
	v := c.File(name)
	if v == nil {
		return nil, fmt.Errorf("load config %q: %w", path, conf.ErrConfigFileNotFound)
	}
	return v, nil
}

const (
	defaultReadHeaderTimeout = 10
	defaultIdleTimeout       = 120
	defaultAuditBufferSize   = 4096
	defaultAuditBatchSize    = 100
	defaultAuditFlushMS      = 500
)

// ReadServerConfig reads HTTP and gRPC listener settings and enforces safe defaults.
func ReadServerConfig(v *conf.V) (*ServerConfig, error) {
	if v == nil {
		return nil, fmt.Errorf("http server: config is nil")
	}
	var server ServerConfig
	if err := v.UnmarshalKey("server", &server); err != nil {
		return nil, fmt.Errorf("http server: read config: %w", err)
	}
	if server.Addr == "" {
		server.Addr = ":8080"
	}
	if server.ReadHeaderTimeout < 0 || server.ReadTimeout < 0 || server.WriteTimeout < 0 || server.IdleTimeout < 0 || server.MaxHeaderBytes < 0 {
		return nil, fmt.Errorf("http server: timeout and header limits must be non-negative")
	}
	if server.ReadHeaderTimeout == 0 {
		server.ReadHeaderTimeout = defaultReadHeaderTimeout
	}
	if server.IdleTimeout == 0 {
		server.IdleTimeout = defaultIdleTimeout
	}
	if len(server.TrustedProxies) > 0 {
		proxies := make([]string, 0, len(server.TrustedProxies))
		for _, raw := range server.TrustedProxies {
			entry := strings.TrimSpace(raw)
			if entry == "" {
				return nil, fmt.Errorf("http server: trusted proxy entry is empty")
			}
			if addr, addrErr := netip.ParseAddr(entry); addrErr != nil || addr.Zone() != "" {
				if _, prefixErr := netip.ParsePrefix(entry); prefixErr != nil {
					return nil, fmt.Errorf("http server: invalid trusted proxy %q", raw)
				}
			}
			proxies = append(proxies, entry)
		}
		server.TrustedProxies = proxies
	}
	logger.Info("http server configured", logger.String("addr", server.Addr))
	return &server, nil
}

// ReadAuthConfig reads M2M authentication and HMAC keyring settings.
func ReadAuthConfig(v *conf.V) (*AuthConfig, error) {
	if v == nil {
		return &AuthConfig{}, nil
	}
	var cfg AuthConfig
	if err := v.UnmarshalKey("auth", &cfg); err != nil {
		return nil, fmt.Errorf("auth config: %w", err)
	}
	switch env := strings.ToLower(strings.TrimSpace(v.GetString("server.environment"))); env {
	case "", "development", "dev":
	case "production", "prod":
		if !cfg.Enabled {
			return nil, fmt.Errorf("production requires auth.enabled")
		}
	default:
		return nil, fmt.Errorf("unsupported server.environment %q", env)
	}
	switch cfg.ControlPermissions {
	case "", "legacy", ControlPermissionsUnified:
	default:
		return nil, fmt.Errorf("unsupported auth.control_permissions %q", cfg.ControlPermissions)
	}
	if cfg.HMAC.Keys == nil {
		cfg.HMAC.Keys = make(map[string]string)
	}
	const envPrefix = "AUTHZLY_HMAC_KEYS_"
	for _, env := range os.Environ() {
		if !strings.HasPrefix(env, envPrefix) {
			continue
		}
		k, val, ok := strings.Cut(env, "=")
		if !ok {
			continue
		}
		id := strings.ToLower(strings.TrimPrefix(k, envPrefix))
		if id != "" && strings.TrimSpace(val) != "" {
			cfg.HMAC.Keys[id] = strings.TrimSpace(val)
		}
	}
	if active := strings.TrimSpace(os.Getenv("AUTHZLY_HMAC_ACTIVE_KEY_ID")); active != "" {
		cfg.HMAC.ActiveKeyID = strings.ToLower(active)
	}
	return &cfg, nil
}

// ReadAuditConfig checks the decision durability mode and queue settings.
func ReadAuditConfig(v *conf.V) (*AuditConfig, error) {
	cfg := AuditConfig{
		Enabled:         true,
		BufferSize:      defaultAuditBufferSize,
		BatchSize:       defaultAuditBatchSize,
		FlushIntervalMS: defaultAuditFlushMS,
	}
	if v == nil {
		return &cfg, nil
	}
	if err := v.UnmarshalKey("audit", &cfg); err != nil {
		return nil, fmt.Errorf("audit config: %w", err)
	}
	switch cfg.Mode {
	case "", "async":
	case AuditRequired:
		if !cfg.Enabled {
			return nil, fmt.Errorf("audit.mode required conflicts with disabled audit")
		}
		if strings.EqualFold(strings.TrimSpace(v.GetString("storage.driver")), StorageDriverMemory) {
			return nil, fmt.Errorf("audit.mode required needs postgres")
		}
	default:
		return nil, fmt.Errorf("unsupported audit.mode %q", cfg.Mode)
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = defaultAuditBufferSize
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultAuditBatchSize
	}
	if cfg.FlushIntervalMS <= 0 {
		cfg.FlushIntervalMS = defaultAuditFlushMS
	}
	return &cfg, nil
}

// ServerConfig defines HTTP and optional gRPC listener settings.
type ServerConfig struct {
	Addr              string     `yaml:"addr" json:"addr" mapstructure:"addr"`
	GRPC              GRPCConfig `yaml:"grpc" json:"grpc" mapstructure:"grpc"`
	TrustedProxies    []string   `yaml:"trusted_proxies" json:"trusted_proxies" mapstructure:"trusted_proxies"`
	ReadHeaderTimeout int        `yaml:"read_header_timeout" json:"read_header_timeout" mapstructure:"read_header_timeout"`
	ReadTimeout       int        `yaml:"read_timeout" json:"read_timeout" mapstructure:"read_timeout"`
	WriteTimeout      int        `yaml:"write_timeout" json:"write_timeout" mapstructure:"write_timeout"`
	IdleTimeout       int        `yaml:"idle_timeout" json:"idle_timeout" mapstructure:"idle_timeout"`
	MaxHeaderBytes    int        `yaml:"max_header_bytes" json:"max_header_bytes" mapstructure:"max_header_bytes"`
}

// GRPCConfig defines the optional gRPC listener. Leave Addr empty to disable gRPC.
type GRPCConfig struct {
	Addr        string `yaml:"addr" json:"addr" mapstructure:"addr"`
	TLSCertFile string `yaml:"tls_cert_file" json:"tls_cert_file" mapstructure:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file" json:"tls_key_file" mapstructure:"tls_key_file"`
}

const ControlPermissionsUnified = "unified"

// AuthConfig controls M2M API key authentication, rate limiting, and control-plane dogfooding.
type AuthConfig struct {
	ControlPermissions string         `yaml:"control_permissions" json:"control_permissions" mapstructure:"control_permissions"`
	Enabled            bool           `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
	HMAC               keyring.Config `yaml:"hmac" json:"hmac" mapstructure:"hmac"`
}

const AuditRequired = "required"

// AuditConfig controls decision durability and asynchronous buffering.
type AuditConfig struct {
	Mode            string `yaml:"mode" json:"mode" mapstructure:"mode"`
	Enabled         bool   `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
	BufferSize      int    `yaml:"buffer_size" json:"buffer_size" mapstructure:"buffer_size"`
	BatchSize       int    `yaml:"batch_size" json:"batch_size" mapstructure:"batch_size"`
	FlushIntervalMS int    `yaml:"flush_interval_ms" json:"flush_interval_ms" mapstructure:"flush_interval_ms"`
}

// FlushInterval returns the flush interval as time.Duration.
func (c AuditConfig) FlushInterval() time.Duration {
	if c.FlushIntervalMS <= 0 {
		return defaultAuditFlushMS * time.Millisecond
	}
	return time.Duration(c.FlushIntervalMS) * time.Millisecond
}

// StorageDriver enumerates supported storage backends for authzly server.
const (
	StorageDriverPostgres = "postgres"
	StorageDriverMemory   = "memory"
)

// StorageConfig selects between production PostgreSQL with optional Redis and zero-dependency in-memory mode.
type StorageConfig struct {
	Driver string `yaml:"driver" json:"driver" mapstructure:"driver"`
}

// ReadStorageConfig reads storage.driver (defaults to "postgres" when omitted).
func ReadStorageConfig(v *conf.V) (*StorageConfig, error) {
	cfg := StorageConfig{Driver: StorageDriverPostgres}
	if v == nil {
		return &cfg, nil
	}
	if err := v.UnmarshalKey("storage", &cfg); err != nil {
		return nil, fmt.Errorf("storage config: %w", err)
	}
	cfg.Driver = strings.ToLower(strings.TrimSpace(cfg.Driver))
	if cfg.Driver == "" {
		cfg.Driver = StorageDriverPostgres
	}
	switch cfg.Driver {
	case StorageDriverPostgres, StorageDriverMemory:
		return &cfg, nil
	default:
		return nil, fmt.Errorf("storage config: unsupported driver %q (want %q or %q)", cfg.Driver, StorageDriverPostgres, StorageDriverMemory)
	}
}

// Consistency modes for tenant policy snapshot synchronization.
const (
	ConsistencyModeStrict      = "strict"
	ConsistencyModeEventDriven = "event_driven"
	defaultFallbackIntervalMS  = 1000
)

// ConsistencyConfig controls whether TenantManager validates revision on every check
// or relies on Pub/Sub invalidation with a short fallback polling interval.
type ConsistencyConfig struct {
	LegacyRoleDepth      bool   `yaml:"legacy_role_depth" json:"legacy_role_depth" mapstructure:"legacy_role_depth"`
	MaxCachedTenants     int    `yaml:"max_cached_tenants" json:"max_cached_tenants" mapstructure:"max_cached_tenants"`
	MaxCachedEntries     int    `yaml:"max_cached_entries" json:"max_cached_entries" mapstructure:"max_cached_entries"`
	MaxConcurrentReloads int    `yaml:"max_concurrent_reloads" json:"max_concurrent_reloads" mapstructure:"max_concurrent_reloads"`
	Mode                 string `yaml:"mode" json:"mode" mapstructure:"mode"`
	FallbackIntervalMS   int    `yaml:"fallback_interval_ms" json:"fallback_interval_ms" mapstructure:"fallback_interval_ms"`
}

// FallbackInterval returns the fallback polling interval as a time.Duration.
func (c ConsistencyConfig) FallbackInterval() time.Duration {
	if c.FallbackIntervalMS <= 0 {
		return defaultFallbackIntervalMS * time.Millisecond
	}
	return time.Duration(c.FallbackIntervalMS) * time.Millisecond
}

// ReadConsistencyConfig reads snapshot consistency, capacity and migration settings.
func ReadConsistencyConfig(v *conf.V) (*ConsistencyConfig, error) {
	cfg := ConsistencyConfig{
		Mode:               ConsistencyModeStrict,
		FallbackIntervalMS: defaultFallbackIntervalMS,
	}
	if v == nil {
		return &cfg, nil
	}
	if err := v.UnmarshalKey("consistency", &cfg); err != nil {
		return nil, fmt.Errorf("consistency config: %w", err)
	}
	if cfg.MaxCachedTenants < 0 || cfg.MaxCachedEntries < 0 || cfg.MaxConcurrentReloads < 0 {
		return nil, errors.New("consistency config: capacity limits cannot be negative")
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode == "" {
		cfg.Mode = ConsistencyModeStrict
	}
	if cfg.FallbackIntervalMS <= 0 {
		cfg.FallbackIntervalMS = defaultFallbackIntervalMS
	}
	switch cfg.Mode {
	case ConsistencyModeStrict, ConsistencyModeEventDriven:
		return &cfg, nil
	default:
		return nil, fmt.Errorf("consistency config: unsupported mode %q (want %q or %q)", cfg.Mode, ConsistencyModeStrict, ConsistencyModeEventDriven)
	}
}
