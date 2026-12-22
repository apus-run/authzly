package logger

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/infra/conf"
)

func TestInitLogger(t *testing.T) {
	t.Run("nil config fails", func(t *testing.T) {
		require.ErrorContains(t, InitLogger(nil), "config is nil")
	})

	t.Run("stdout-only config succeeds", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte("logger:\n  mode: dev\n  log_level: info\n  encoding: console\n"), 0o600))
		v, err := conf.LoadConfig(path)
		require.NoError(t, err)
		require.NoError(t, InitLogger(v))
	})

	t.Run("file rotation config creates directory", func(t *testing.T) {
		logFile := filepath.Join(t.TempDir(), "nested", "app.log")
		path := filepath.Join(t.TempDir(), "config.yaml")
		content := "logger:\n  mode: prod\n  log_level: warn\n  encoding: json\n  log_filename: " + logFile + "\n"
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		v, err := conf.LoadConfig(path)
		require.NoError(t, err)
		require.NoError(t, InitLogger(v))
		_, err = os.Stat(filepath.Dir(logFile))
		require.NoError(t, err)
	})
}
