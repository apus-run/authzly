// Package logger configures Gala's default structured logger.
package logger

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/apus-run/gala/components/conf"
	"github.com/apus-run/gala/components/logger"
	"gopkg.in/natefinch/lumberjack.v2"
)

// InitLogger installs the application default logger (stdout, plus optional
// rotating file output when logger.log_filename is configured).
func InitLogger(v *conf.V) error {
	if v == nil {
		return fmt.Errorf("logger: config is nil")
	}
	type Config struct {
		Mode        string `mapstructure:"mode"`
		LogLevel    string `mapstructure:"log_level"`
		Encoding    string `mapstructure:"encoding"`
		LogFilename string `mapstructure:"log_filename"`
		MaxSize     int    `mapstructure:"max_size"`
		MaxBackups  int    `mapstructure:"max_backups"`
		MaxAge      int    `mapstructure:"max_age"`
		Compress    bool   `mapstructure:"compress"`
	}
	var cfg Config
	if err := v.UnmarshalKey("logger", &cfg); err != nil {
		return fmt.Errorf("logger: unmarshal config: %w", err)
	}

	var writer io.Writer = os.Stdout
	if filename := strings.TrimSpace(cfg.LogFilename); filename != "" {
		dir := filepath.Dir(filename)
		if dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("logger: create log dir: %w", err)
			}
		}
		fileWriter := &lumberjack.Logger{
			Filename:   filename,
			MaxSize:    cfg.MaxSize,
			MaxBackups: cfg.MaxBackups,
			MaxAge:     cfg.MaxAge,
			Compress:   cfg.Compress,
		}
		writer = io.MultiWriter(os.Stdout, fileWriter)
	}

	handler := logger.NewHandler(
		logger.WithWriter(writer),
		logger.WithFormat(parseFormat(cfg.Encoding)),
		logger.WithLevel(logger.ParseLevel(cfg.LogLevel)),
		logger.WithAddSource(!strings.EqualFold(cfg.Mode, "prod")),
	)
	logger.SetDefault(slog.New(handler))
	return nil
}

func parseFormat(encoding string) logger.Format {
	if strings.EqualFold(encoding, "json") {
		return logger.FormatJSON
	}
	return logger.FormatText
}
