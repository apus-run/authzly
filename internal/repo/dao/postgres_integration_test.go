//go:build integration

package dao_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apus-run/gala/components/db"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type testDBProvider struct {
	db.Provider
	conn *gorm.DB
}

func (p testDBProvider) DB(ctx context.Context, _ ...db.Option) *gorm.DB {
	return p.conn.WithContext(ctx)
}

func applyVersionsMigration(tb testing.TB, conn *gorm.DB, direction string) {
	tb.Helper()
	sql, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "20261220000004_policy_versions."+direction+".sql"))
	require.NoError(tb, err)
	require.NoError(tb, conn.Exec(string(sql)).Error)
}

func applyReviewMigration(tb testing.TB, conn *gorm.DB, direction string) {
	tb.Helper()
	sql, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "20261220000005_audit_review."+direction+".sql"))
	require.NoError(tb, err)
	require.NoError(tb, conn.Exec(string(sql)).Error)
}

func postgresTestDB(tb testing.TB) *gorm.DB {
	tb.Helper()
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		dsn = "postgres://postgres:postgres@127.0.0.1:25432/authzly?sslmode=disable" //nolint:gosec // G101: matches the local Docker Compose test database.
	}
	conn, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		if os.Getenv("TEST_PG_DSN") != "" {
			tb.Fatal("configured TEST_PG_DSN is unavailable")
		}
		tb.Skipf("skip integration test: postgres unavailable (%v)", err)
	}

	// Keep the schema and search_path private to this test's single connection.
	pool, err := conn.DB()
	require.NoError(tb, err)
	pool.SetMaxOpenConns(1)
	tb.Cleanup(func() { _ = pool.Close() })
	schema := fmt.Sprintf("authzly_test_%d", time.Now().UnixNano())
	require.NoError(tb, conn.Exec("CREATE SCHEMA "+schema).Error)
	tb.Cleanup(func() { require.NoError(tb, conn.Exec("DROP SCHEMA "+schema+" CASCADE").Error) })
	require.NoError(tb, conn.Exec("SET search_path TO "+schema).Error)
	upSQL, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "20261220000001_init_authz_schema.up.sql"))
	require.NoError(tb, err)
	require.NoError(tb, conn.Exec(string(upSQL)).Error)
	upgrade, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "20261220000003_policy_set.up.sql"))
	require.NoError(tb, err)
	require.NoError(tb, conn.Exec(string(upgrade)).Error)
	applyVersionsMigration(tb, conn, "up")
	applyReviewMigration(tb, conn, "up")
	return conn
}
