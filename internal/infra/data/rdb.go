package data

import (
	"fmt"
	"time"

	"github.com/apus-run/gala/components/conf"
	"github.com/apus-run/gala/components/logger"
	"github.com/apus-run/gala/components/rdb"
)

// InitRDB creates a lazy Redis provider for optional invalidation notifications.
func InitRDB(v *conf.V) (rdb.Provider, func(), error) {
	if v == nil {
		return nil, nil, fmt.Errorf("redis: config is nil")
	}
	type Config struct {
		Addr     string `mapstructure:"addr"`
		DB       int    `mapstructure:"db"`
		Password string `mapstructure:"password"`
	}
	var cfg Config
	if err := v.UnmarshalKey("redis", &cfg); err != nil {
		return nil, nil, fmt.Errorf("redis: unmarshal config: %w", err)
	}
	if cfg.Addr == "" {
		return nil, nil, fmt.Errorf("redis: addr is required")
	}

	client, err := rdb.New(&rdb.Options{
		// Notifications are best-effort after commit. Keep an unavailable
		// broker from delaying the writer through repeated dial attempts.
		MaxRetries:    -1,
		DialerRetries: 1,
		DialTimeout:   250 * time.Millisecond,
		WriteTimeout:  250 * time.Millisecond,
		ReadTimeout:   250 * time.Millisecond,
		Addr:          cfg.Addr,
		Password:      cfg.Password,
		DB:            cfg.DB,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("redis: connect: %w", err)
	}

	cleanup := func() {
		if raw, ok := rdb.Unwrap(client); ok {
			if err := rdb.Close(raw); err != nil {
				logger.Error("redis: close failed", "err", err)
			}
		}
	}
	return client, cleanup, nil
}
