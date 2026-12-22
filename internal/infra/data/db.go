// Package data initializes database and Redis providers.
package data

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/apus-run/gala/components/conf"
	"github.com/apus-run/gala/components/db"
	"github.com/apus-run/gala/components/logger"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/apus-run/authzly/internal/infra/metrics"
)

// InitDB connects to PostgreSQL with UTC microsecond timestamps, translated
// GORM errors, and parameter-redacting SQL logging.
func InitDB(v *conf.V) (db.Provider, func(), error) {
	if v == nil {
		return nil, nil, fmt.Errorf("db: config is nil")
	}
	type Config struct {
		DSN     string `mapstructure:"dsn"`
		Debug   bool   `mapstructure:"debug"`
		MaxOpen int    `mapstructure:"max_open_conns"`
	}
	var cfg Config
	if err := v.UnmarshalKey("db", &cfg); err != nil {
		return nil, nil, fmt.Errorf("db: unmarshal config: %w", err)
	}
	if cfg.DSN == "" {
		return nil, nil, fmt.Errorf("db: dsn is required")
	}

	if cfg.MaxOpen < 0 {
		return nil, nil, fmt.Errorf("db: max_open_conns must be non-negative")
	}
	if cfg.MaxOpen == 0 {
		cfg.MaxOpen = 16
	}

	gormCfg := &gorm.Config{
		NowFunc:        func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) },
		TranslateError: true,
		Logger:         newDBLogger(log.New(os.Stdout, "\r\n", log.LstdFlags), cfg.Debug),
	}

	client, err := db.NewDB(postgres.Open(cfg.DSN), gormCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("db: connect: %w", err)
	}

	cleanup := func() {
		if closeErr := client.Close(); closeErr != nil {
			logger.Error("db: close failed", "err", closeErr)
		}
	}
	orm, ok := db.Unwrap(client)
	if !ok {
		cleanup()
		return nil, nil, fmt.Errorf("db: unsupported database provider")
	}
	pool, err := orm.DB()
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("db: connection pool: %w", err)
	}
	// One budget per process, including audit and snapshot readers. Keep
	// burst connections warm without retaining them indefinitely.
	pool.SetMaxOpenConns(cfg.MaxOpen)
	pool.SetMaxIdleConns(cfg.MaxOpen)
	pool.SetConnMaxIdleTime(5 * time.Minute)
	detach := metrics.Default.TrackPool(pool)
	return client, func() { detach(); cleanup() }, nil
}
