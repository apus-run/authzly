//go:build integration

package cluster_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/scripts/internal/soak"
)

func resources(t *testing.T, s *soak.Sample, c cluster, db *sql.DB) {
	t.Helper()
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT
 (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'),
 pg_total_relation_size('authz_audit_logs'),pg_wal_lsn_diff(pg_current_wal_insert_lsn(),'0/0')::bigint`).Scan(&s.Clients, &s.AuditBytes, &s.WALBytes))
	ids := fmt.Sprintf("%d,%d,%d", c.a.pid, c.b.pid, c.strict.pid)
	out, err := exec.CommandContext(t.Context(), "ps", "-p", ids, "-o", "pid=,rss=,time=").Output()
	require.NoError(t, err)
	fields := strings.Fields(string(out))
	require.Len(t, fields, 9)
	for i, n := range []node{c.a, c.b, c.strict} {
		for j := 0; j < len(fields); j += 3 {
			if fields[j] == strconv.Itoa(n.pid) {
				s.RSSKiB[i], err = strconv.Atoi(fields[j+1])
				require.NoError(t, err)
			}
		}
		require.Positive(t, s.RSSKiB[i])
	}
	t.Logf("pg_clients=%d pid/rss_KiB/cpu_time\n%s", s.Clients, out)
}

type checkpoint struct {
	lastWindow   time.Time
	missed       int
	lastID, rows int64
	counts       [scaleTenants]int
}

// Read only this window's rows. Never advance the cursor on a partial flush:
// IDs from independent transactions can commit out of order.
func (cp *checkpoint) drain(t *testing.T, db *sql.DB, counts [scaleTenants]int, s *soak.Sample) {
	t.Helper()
	start := time.Now()
	want := map[string]int{"default": s.Probes}
	for i, total := range counts {
		if delta := total - cp.counts[i]; delta > 0 {
			want[fmt.Sprintf("scale%d", i)] = delta
		}
	}
	var got map[string]int
	var high int64
	for {
		got, high = readDelta(t, db, cp.lastID)
		if maps.Equal(want, got) || time.Since(start) >= 5*time.Second {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	require.Equal(t, want, got, "window %d audit delta", s.Window)
	cp.counts, cp.lastID = counts, high
	for _, n := range got {
		cp.rows += int64(n)
	}
	s.Drain, s.AuditRows = time.Since(start), cp.rows
}

func readDelta(t *testing.T, db *sql.DB, lastID int64) (got map[string]int, high int64) {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT tenant_id,count(*),max(id) FROM authz_audit_logs WHERE id > $1 GROUP BY tenant_id`, lastID)
	require.NoError(t, err)
	defer rows.Close()
	got = make(map[string]int)
	high = lastID
	for rows.Next() {
		var tenant string
		var count int
		var id int64
		require.NoError(t, rows.Scan(&tenant, &count, &id))
		got[tenant] = count
		high = max(high, id)
	}
	require.NoError(t, rows.Err())
	return got, high
}

func (cp *checkpoint) record(t *testing.T, c cluster, db *sql.DB, counts [scaleTenants]int, s soak.Sample, limits soak.Limits) {
	t.Helper()
	// UTC strips the monotonic reading so the subtraction uses wall time.
	now := time.Now().UTC()
	if !cp.lastWindow.IsZero() {
		s.WallInterval = now.Sub(cp.lastWindow)
	}
	cp.lastWindow = now
	cp.drain(t, db, counts, &s)
	resources(t, &s, c, db)
	for _, n := range []node{c.a, c.b, c.strict} {
		report := string(n.must(t, "GET", "/metrics", "", 200))
		require.Zero(t, scaleMetric(t, report, "authz_audit_dropped_total"))
		t.Logf("window=%d pid=%d db_wait_total=%d slow_totals credential=%d attributes=%d evaluation=%d audit=%d", s.Window, n.pid,
			scaleMetric(t, report, "authz_db_wait_total"),
			scaleMetric(t, report, `authz_slow_stage_total{stage="credential"}`),
			scaleMetric(t, report, `authz_slow_stage_total{stage="attributes"}`),
			scaleMetric(t, report, `authz_slow_stage_total{stage="evaluation"}`),
			scaleMetric(t, report, `authz_slow_stage_total{stage="audit"}`))
	}
	data, err := json.Marshal(s)
	require.NoError(t, err)
	t.Logf("scale_sample %s", data)
	require.NoError(t, limits.CheckRSS(s))
	// Keep measuring after a performance miss. Any miss still fails the run.
	if err := limits.CheckRate(s); err != nil {
		cp.missed++
		t.Logf("window %d missed service budget: %v", s.Window, err)
	}
	if limits.MinDiskMiB > 0 {
		_, free := diskSpace(t, os.TempDir())
		require.GreaterOrEqual(t, free/1024, limits.MinDiskMiB, "temporary disk free MiB")
	}
}

func readBudgets(t *testing.T) soak.Limits {
	t.Helper()
	var b soak.Limits
	var err error
	if raw := os.Getenv("SCALE_MAX_P99"); raw != "" {
		b.MaxP99, err = time.ParseDuration(raw)
		require.NoError(t, err)
		require.Positive(t, b.MaxP99)
	}
	for name, dst := range map[string]*int{"SCALE_MAX_RSS_MIB": &b.MaxRSSMiB, "SCALE_MIN_RPS": &b.MinRPS, "SCALE_MIN_FREE_MIB": &b.MinDiskMiB} {
		if raw := os.Getenv(name); raw != "" {
			*dst, err = strconv.Atoi(raw)
			require.NoError(t, err)
			require.Positive(t, *dst)
		}
	}
	return b
}

// Inspect the running server, not the caller's current directory.
func verifyStorage(t *testing.T, db *sql.DB) {
	t.Helper()
	var dir, version, fsync, fullPages, commit string
	err := db.QueryRowContext(t.Context(), `SELECT current_setting('data_directory'), current_setting('server_version'),
        current_setting('fsync'),current_setting('full_page_writes'),current_setting('synchronous_commit')`).Scan(&dir, &version, &fsync, &fullPages, &commit)
	require.NoError(t, err)
	device, _ := diskSpace(t, dir)
	t.Logf("PostgreSQL %s device=%s fsync=%s full_page_writes=%s synchronous_commit=%s", version, device, fsync, fullPages, commit)
	require.NoError(t, soak.CheckStorage(device, fsync, fullPages, commit))
	info, err := os.Stat(device)
	require.NoError(t, err)
	require.Equal(t, os.ModeDevice, info.Mode().Type(), "expected a block device")
}

func diskSpace(t *testing.T, dir string) (device string, freeKiB int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "df", "-Pk", ".")
	cmd.Dir = dir
	out, err := cmd.Output()
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	require.Len(t, lines, 2)
	fields := strings.Fields(lines[1])
	require.GreaterOrEqual(t, len(fields), 6)
	free, err := strconv.Atoi(fields[3])
	require.NoError(t, err)
	return fields[0], free
}
