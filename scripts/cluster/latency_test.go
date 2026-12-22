//go:build integration

package cluster_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Hold a real attribute read until it crosses the slow-stage threshold.
// Observe the waiter in PostgreSQL rather than sleeping before the request.
func TestSlowAttributeRead(t *testing.T) {
	c, _, _ := setup(t)
	t.Cleanup(client.CloseIdleConnections)
	c.strict.publish(t, 1, "allow")
	c.strict.expect(t, 2, true)
	const metric = `authz_slow_stage_total{stage="attributes"}`
	before := scaleMetric(t, string(c.strict.must(t, "GET", "/metrics", "", 200)), metric)
	db, err := gorm.Open(postgres.Open(c.dsn), &gorm.Config{})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	ctx := t.Context()
	tx, err := pool.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "LOCK TABLE authz_attributes IN ACCESS EXCLUSIVE MODE")
	require.NoError(t, err)
	done := make(chan bool, 1)
	go func() {
		d, checkErr := c.strict.check(ctx)
		done <- checkErr == nil && d.matches(2, true)
	}()
	require.Eventually(t, func() bool {
		var slow bool
		return tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
            WHERE relation='authz_attributes'::regclass AND NOT granted
            AND clock_timestamp()-waitstart >= interval '200 milliseconds')`).Scan(&slow) == nil && slow
	}, 3*time.Second, 20*time.Millisecond)
	require.NoError(t, tx.Commit())
	require.True(t, <-done)
	require.Equal(t, before+1, scaleMetric(t, string(c.strict.must(t, "GET", "/metrics", "", 200)), metric))
}
