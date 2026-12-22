//go:build integration

package cluster_test

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/apus-run/authzly/scripts/internal/soak"
)

var scaleSizes = [...]int{100000, 10000, 100, 100, 100, 100, 100, 100}

const (
	scaleTenants     = len(scaleSizes)
	scaleEntryBudget = 115000
)

type workload struct {
	tenant     string
	path, body string
	count      int
	allow      bool
	policyID   string
}

func scaleWork(i, seq int, batch bool) workload {
	tenant := fmt.Sprintf("scale%d", i)
	// A coprime stride samples the full set instead of only the first page.
	subject := strconv.Itoa((seq * 7919) % scaleSizes[i])
	policyID := subject
	if seq%5 == 0 {
		subject = "missing"
		policyID = ""
	}
	body := strings.NewReplacer("default", tenant, "alice", subject).Replace(item)
	w := workload{tenant: tenant, path: checkPath, body: body, count: 1, allow: i%2 == 0 && subject != "missing", policyID: policyID}
	if batch {
		w.path = "/api/v1/authz/batch-check"
		w.body = `{"items":[` + strings.Repeat(body+",", 7) + body + "]}"
		w.count = 8
	}
	return w
}

func (w workload) run(ctx context.Context, n node) error {
	code, data, err := n.request(ctx, "POST", w.path, w.body)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("HTTP %d: %.256s", code, data)
	}
	var env struct {
		Data struct {
			decision
			Results []decision
		}
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	results := env.Data.Results
	if w.count == 1 {
		results = []decision{env.Data.decision}
	}
	if len(results) != w.count {
		return fmt.Errorf("got %d decisions, want %d", len(results), w.count)
	}
	for _, d := range results {
		if !d.matches(2, w.allow) || d.PolicyID != w.policyID {
			return fmt.Errorf("%s want allow=%v policy=%q r2, got %+v", w.tenant, w.allow, w.policyID, d)
		}
	}
	return nil
}

func seedScale(t *testing.T, c cluster, i, size int) {
	t.Helper()
	w := scaleWork(i, 1, false)
	c.a.must(t, "POST", "/api/v1/admin/tenants", fmt.Sprintf(`{"id":%q,"name":%q}`, w.tenant, w.tenant), 200)
	var body strings.Builder
	fmt.Fprintf(&body, `{"tenant_id":%q,"revision":1,"policy_set":{"resources":[{"kind":"doc","actions":["read"]}],"policies":[`, w.tenant)
	for j := range size {
		if j > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `{"id":"%d","enabled":true,"effect":"%s","subjects":[{"kind":"user","id":"%d"}],"resources":[{"kind":"doc","id":"42"}],"actions":["read"],"condition":"resource.id == '42'"}`, j, []string{"allow", "deny"}[i%2], j)
	}
	body.WriteString("]}}")
	start := time.Now()
	c.a.must(t, "PUT", publishPath, body.String(), 200)
	published := time.Since(start)
	for _, n := range []node{c.a, c.b, c.strict} {
		start = time.Now()
		require.NoError(t, w.run(t.Context(), n))
		if i < 2 {
			t.Logf("%s rules=%d publish=%s pid=%d first_check=%s", w.tenant, size, published, n.pid, time.Since(start))
		}
	}
}

func (c cluster) reader(i, readers int) node {
	if readers == 2 {
		// Spread workers that also cover small tenants (every fourth slot)
		// across both nodes, keeping one strict and one event-driven reader.
		return [...]node{c.a, c.strict}[(i+i/4)%2]
	}
	return [...]node{c.a, c.b, c.strict}[i%3]
}

// Each worker owns its counters. Bound memory by resetting the sample every window.
func scaleWindow(t *testing.T, c cluster, duration, interval time.Duration, base int64, counts *[scaleTenants]int, window, readers int) soak.Sample {
	t.Helper()
	const workers = 16
	var wg sync.WaitGroup
	var samples [workers][]time.Duration
	var tickLag [workers]time.Duration
	var totals [workers][scaleTenants]int
	start := time.Now()
	for i := range workers {
		n := c.reader(i, readers)
		wg.Go(func() {
			var tick <-chan time.Time
			if duration > 0 {
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				tick = ticker.C
			}
			for j := 0; j < 300 || tick != nil; j++ {
				if tick != nil {
					// A delayed sender can hide stalls when HTTP latency is measured
					// only from dispatch. Include work still in flight at the tick.
					scheduled := <-tick
					tickLag[i] = max(tickLag[i], time.Since(scheduled))
					if time.Since(start) >= duration {
						return
					}
				}
				seq := (window*300+j)*workers + i
				tenant := 0
				if seq%4 == 0 {
					tenant = 1 + (seq/4)%(scaleTenants-1)
				}
				w := scaleWork(tenant, seq, seq%11 == 0)
				sent := time.Now()
				if err := w.run(t.Context(), n); err != nil {
					t.Errorf("pid=%d window=%d seq=%d: %v", n.pid, window, seq, err)
					return
				}
				samples[i] = append(samples[i], time.Since(sent))
				totals[i][tenant] += w.count
			}
		})
	}
	defer wg.Wait()
	probes := 0
	writes := make([]time.Duration, 0, 8)
	for j := range 8 {
		rev := base + int64(j)
		sent := time.Now()
		c.a.publish(t, rev, []string{"deny", "allow"}[rev%2])
		writes = append(writes, time.Since(sent))
		probes += c.b.converge(t, rev+1, rev%2 == 1, 2*time.Second)
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	elapsed := time.Since(start)
	var latencies []time.Duration
	decisions := 0
	for i := range workers {
		latencies = append(latencies, samples[i]...)
		for k, total := range totals[i] {
			counts[k] += total
			decisions += total
		}
	}
	slices.Sort(latencies)
	slices.Sort(writes)
	n := len(latencies)
	require.Positive(t, n)
	slow, _ := slices.BinarySearch(latencies, 200*time.Millisecond)
	t.Logf("window=%d max=%s at_least_200ms=%d max_tick_lag=%s", window, latencies[n-1], n-slow, slices.Max(tickLag[:]))
	t.Logf("elapsed=%s requests=%d decisions=%d rps=%.1f p95=%s p99=%s errors=0 writes=%d write_latencies=%v", elapsed, n, decisions, float64(n)/elapsed.Seconds(), latencies[(95*n-1)/100], latencies[(99*n-1)/100], len(writes), writes)
	return soak.Sample{Window: window, Readers: readers, Requests: n, Decisions: decisions, Probes: probes, Elapsed: elapsed, P95: latencies[(95*n-1)/100], P99: latencies[(99*n-1)/100]}
}

func TestScaleCluster(t *testing.T) {
	raw := os.Getenv("AUTHZLY_SCALE_DURATION")
	if raw == "" {
		t.Skip("use make scale-test")
	}
	duration, err := time.ParseDuration(raw)
	require.NoError(t, err)
	require.True(t, duration == 0 || duration >= time.Second && duration <= 24*time.Hour)
	interval, err := time.ParseDuration(os.Getenv("AUTHZLY_SCALE_INTERVAL"))
	require.NoError(t, err)
	require.True(t, interval >= time.Millisecond && interval <= 500*time.Millisecond)
	limits := readBudgets(t)
	if limits.MinRPS > 0 {
		require.Positive(t, duration, "SCALE_MIN_RPS requires a paced window")
	}
	readers := 3
	if raw := os.Getenv("SCALE_READ_NODES"); raw != "" {
		readers, err = strconv.Atoi(raw)
		require.NoError(t, err)
		require.Contains(t, []int{2, 3}, readers)
	}
	runScaleCluster(t, duration, interval, readers, limits, false)
}

func TestProductionSLO(t *testing.T) {
	raw, enabled := os.LookupEnv("AUTHZLY_SLO_DURATION")
	if !enabled {
		t.Skip("use make slo-test")
	}
	duration, err := time.ParseDuration(raw)
	require.NoError(t, err)
	require.True(t, duration >= 30*time.Second && duration <= 24*time.Hour && duration%(30*time.Second) == 0, "SLO requires whole 30s windows")
	for _, profile := range []struct {
		name          string
		interval, p99 time.Duration
		rps           int
	}{
		{"steady", 250 * time.Millisecond, 500 * time.Millisecond, 48},
		{"high", 20 * time.Millisecond, 250 * time.Millisecond, 650},
	} {
		t.Run(profile.name, func(t *testing.T) {
			limits := soak.Limits{MaxP99: profile.p99, MinRPS: profile.rps, MaxRSSMiB: 768, MinDiskMiB: 1024}
			t.Logf("duration=%s interval=%s min_rps=%d max_p99=%s", duration, profile.interval, limits.MinRPS, limits.MaxP99)
			runScaleCluster(t, duration, profile.interval, 3, limits, true)
		})
	}
}

func runScaleCluster(t *testing.T, duration, interval time.Duration, readers int, limits soak.Limits, disk bool) {
	t.Helper()
	c, _, _ := setup(t)
	t.Cleanup(client.CloseIdleConnections)
	db, err := gorm.Open(postgres.Open(c.dsn), &gorm.Config{})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 2*time.Second)
		defer cancel()
		var apps int
		err := pool.QueryRowContext(ctx, "SELECT count(*) FROM authz_apps").Scan(&apps)
		t.Logf("credential table probe: apps=%d err=%T", apps, err)
	})
	if disk {
		verifyStorage(t, pool)
	}
	var counts [scaleTenants]int
	for i, size := range scaleSizes {
		seedScale(t, c, i, size)
		counts[i] = 3
	}
	var cp checkpoint
	sample := scaleWindow(t, c, 0, interval, 1, &counts, 0, 3)
	cp.record(t, c, pool, counts, sample, limits)
	base := int64(9)
	for remaining := duration; remaining > 0; {
		window := min(remaining, 30*time.Second)
		if remaining-window < time.Second {
			window = remaining
		}
		sample = scaleWindow(t, c, window, interval, base, &counts, sample.Window+1, readers)
		cp.record(t, c, pool, counts, sample, limits)
		remaining -= window
		base += 8
	}
	var total int64
	require.NoError(t, pool.QueryRowContext(t.Context(), "SELECT count(*) FROM authz_audit_logs").Scan(&total))
	require.Equal(t, cp.rows, total)
	for i, count := range counts {
		c.strict.awaitAudit(t, "", fmt.Sprintf("scale%d", i), count)
	}
	c.strict.awaitAudit(t, "/operations", "default", int(base-1))
	c.deepWildcard(t)
	verifyDeepRoles(t, pool)
	require.Zero(t, cp.missed, "windows outside service budgets")
}

// After measurement, cross the record budget without crossing the tenant
// limit. Only r31 can match, through a 32-edge chain starting at user:alice.
func (c cluster) deepWildcard(t *testing.T) {
	t.Helper()
	const admin = "/api/v1/admin/"
	c.a.must(t, "POST", admin+"tenants", `{"id":"deep","name":"deep"}`, 200)
	for i := range 32 {
		c.a.must(t, "POST", admin+"roles", fmt.Sprintf(`{"tenant_id":"deep","code":"r%d","name":"role"}`, i), 200)
		if i > 0 {
			c.a.must(t, "POST", admin+"role-inclusions", fmt.Sprintf(`{"tenant_id":"deep","parent_role_code":"r%d","child_role_code":"r%d"}`, i-1, i), 200)
		}
	}
	c.a.must(t, "POST", admin+"subject-roles", `{"tenant_id":"deep","subject_id":"user:alice","role_code":"r0"}`, 200)
	var body strings.Builder
	body.WriteString(`{"tenant_id":"deep","revision":65,"policy_set":{"resources":[{"kind":"doc","actions":["read"]}],"policies":[`)
	for i := range 10000 {
		if i != 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `{"id":"p%d","effect":"allow","enabled":true,"subjects":[{"kind":"role","id":"r%d"}],"resources":[{"kind":"doc","id":"*"}],"actions":["*"]}`, i, i+31)
	}
	body.WriteString("]}}")
	c.a.must(t, "PUT", publishPath, body.String(), 200)
	req := strings.Replace(item, "default", "deep", 1)
	for _, n := range []node{c.a, c.b, c.strict} {
		var env struct{ Data decision }
		require.NoError(t, json.Unmarshal(n.must(t, "POST", checkPath, req, 200), &env))
		require.True(t, env.Data.matches(66, true))
		require.Equal(t, "p0", env.Data.PolicyID)
		metrics := string(n.must(t, "GET", "/metrics", "", 200))
		entries := scaleMetric(t, metrics, "authz_cached_entries")
		evictions := scaleMetric(t, metrics, "authz_cache_evictions_total")
		require.Positive(t, evictions)
		require.LessOrEqual(t, entries, scaleEntryBudget)
		require.GreaterOrEqual(t, entries, 10033)
		t.Logf("32-edge allow, 10000 wildcard rules, retained=%d evictions=%d", entries, evictions)
	}
	c.a.must(t, "POST", admin+"roles/r31/policies", `{"tenant_id":"deep","resource":"*","action":"*","effect":"deny"}`, 200)
	var result struct {
		Data struct {
			decision
			Reason string
		}
	}
	require.NoError(t, json.Unmarshal(c.strict.must(t, "POST", checkPath, req, 200), &result))
	require.True(t, result.Data.matches(67, false))
	require.Equal(t, "rbac explicit deny", result.Data.Reason)
	c.strict.awaitAudit(t, "", "deep", 4)
}

func scaleMetric(t *testing.T, metrics, name string) int {
	t.Helper()
	_, rest, ok := strings.Cut(metrics, "\n"+name+" ")
	require.True(t, ok, name)
	var value int
	_, err := fmt.Sscan(rest, &value)
	require.NoError(t, err)
	return value
}

//go:embed deep_roles.sql
var deepRoles string

func verifyDeepRoles(t *testing.T, pool *sql.DB) {
	t.Helper()
	rows, err := pool.QueryContext(t.Context(), deepRoles, "deep")
	require.NoError(t, err)
	defer rows.Close()
	var codes []string
	for rows.Next() {
		var tenant, subject, code string
		require.NoError(t, rows.Scan(&tenant, &subject, &code))
		require.Equal(t, "deep", tenant)
		require.Equal(t, "user:alice", subject)
		codes = append(codes, code)
	}
	require.NoError(t, rows.Err())
	require.Len(t, codes, 22)
	require.Equal(t, "r10", codes[0])
	require.Equal(t, "r31", codes[len(codes)-1])
	t.Log("upgrade query confirmed 22 newly reachable roles")
}
