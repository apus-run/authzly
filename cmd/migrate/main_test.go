package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCreateMigration(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 19, 10, 20, 30, 0, time.UTC)

	t.Run("creates up and down sql files", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "migrations")
		var out bytes.Buffer
		require.NoError(t, createMigration(dir, "init_policies", now, &out))

		_, err := os.Stat(filepath.Join(dir, "20261219102030_init_policies.up.sql"))
		require.NoError(t, err)
		_, err = os.Stat(filepath.Join(dir, "20261219102030_init_policies.down.sql"))
		require.NoError(t, err)
	})

	t.Run("rejects invalid migration name", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		require.ErrorContains(t, createMigration(t.TempDir(), "Bad-Name!", now, &out), "invalid migration name")
	})

	t.Run("fails if same timestamp already exists", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		var out bytes.Buffer
		require.NoError(t, createMigration(dir, "first", now, &out))
		require.Error(t, createMigration(dir, "first", now, &out))
	})
}
