// Command capacity projects audit storage and process budgets from a successful
// make scale-test or make soak-test log on stdin. It never contacts a server.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/apus-run/authzly/scripts/internal/soak"
)

type report struct {
	burst, last                     soak.Sample
	requests, decisions             int64
	elapsed, worstP99, slowestDrain time.Duration
	minRPS                          float64
	maxRSS, clients                 int
}

func (r *report) validateSample(s soak.Sample) error {
	if s.Window != r.last.Window+1 || s.Elapsed <= 0 || s.Requests <= 0 || s.Decisions < s.Requests || s.Probes < 8 ||
		s.P95 <= 0 || s.P99 < s.P95 || s.Drain < 0 || s.Clients < 0 || s.AuditBytes <= 0 || s.WALBytes <= r.last.WALBytes {
		return fmt.Errorf("missing or invalid window %d", s.Window)
	}
	if s.Readers != 2 && s.Readers != 3 || s.Window > 1 && s.Readers != r.last.Readers {
		return fmt.Errorf("unexpected reader count in window %d", s.Window)
	}
	delta := s.AuditRows - r.last.AuditRows
	if s.Window == 0 {
		delta -= 24 // Eight tenants preheated on three nodes.
	}
	if delta-int64(s.Probes) != int64(s.Decisions) {
		return fmt.Errorf("audit mismatch in window %d", s.Window)
	}
	return nil
}

func (r *report) add(s soak.Sample) error {
	if s.Readers == 0 {
		s.Readers = 3 // Three readers in the initial soak format.
	}
	if err := r.validateSample(s); err != nil {
		return err
	}
	for _, rss := range s.RSSKiB {
		if rss <= 0 {
			return errors.New("missing per-process RSS")
		}
		r.maxRSS = max(r.maxRSS, rss)
	}
	r.clients = max(r.clients, s.Clients)
	r.last = s
	if s.Window == 0 {
		r.burst = s
		return nil
	}
	r.elapsed += s.Elapsed
	r.requests += int64(s.Requests)
	r.decisions += int64(s.Decisions)
	r.minRPS = min(r.minRPS, s.Rate())
	r.worstP99 = max(r.worstP99, s.P99)
	r.slowestDrain = max(r.slowestDrain, s.Drain)
	return nil
}

func readReport(in io.Reader) (report, error) {
	r := report{minRPS: math.Inf(1)}
	r.last.Window = -1
	var passed, done bool
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "FAIL") || strings.Contains(line, "--- FAIL:") {
			return r, errors.New("failed test run")
		}
		if strings.HasPrefix(line, "--- PASS: TestScaleCluster ") {
			passed = true
		}
		if line == "PASS" && passed {
			done = true
		}
		_, raw, ok := strings.Cut(line, "scale_sample ")
		if !ok {
			continue
		}
		if passed {
			return r, errors.New("multiple runs in one log")
		}
		var s soak.Sample
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return r, err
		}
		if err := r.add(s); err != nil {
			return r, err
		}
	}
	if err := sc.Err(); err != nil {
		return r, err
	}
	if !done || r.last.Window < 1 || r.last.AuditBytes <= r.burst.AuditBytes {
		return r, errors.New("need a completed run with paced windows and measurable audit growth")
	}
	return r, nil
}

type options struct {
	dps, days, headroom, maxGrowth  int
	replicas, surge, pool, pgBudget int
	minimum                         time.Duration
}

func (o options) validate() error {
	if o.maxGrowth < 0 || o.minimum < 0 || o.days <= 0 || o.dps < 0 || o.headroom < 0 || o.headroom > 1000 {
		return errors.New("invalid growth, duration, retention, decision rate or headroom")
	}
	if o.replicas < 1 || o.surge < 0 || o.pool < 1 || o.pgBudget < 0 || o.replicas > 1_000_000 || o.surge > 1_000_000 || o.pool > 1_000_000 {
		return errors.New("invalid process or DB connection budget")
	}
	return nil
}

func (r report) project(o options) (string, error) {
	if err := o.validate(); err != nil {
		return "", err
	}
	if r.elapsed < o.minimum {
		return "", fmt.Errorf("paced duration %s below %s", r.elapsed, o.minimum)
	}
	conns := (int64(o.replicas) + int64(o.surge)) * int64(o.pool)
	if o.pgBudget > 0 && conns > int64(o.pgBudget) {
		return "", fmt.Errorf("rollout needs %d DB connections, only %d available", conns, o.pgBudget)
	}
	var growth [3]int
	for i, rss := range r.last.RSSKiB {
		growth[i] = rss - r.burst.RSSKiB[i]
		if o.maxGrowth > 0 && (growth[i]-1)/1024 >= o.maxGrowth {
			return "", fmt.Errorf("node %d RSS grew by %d KiB, budget %d MiB", i, growth[i], o.maxGrowth)
		}
	}
	rows := float64(r.last.AuditRows - r.burst.AuditRows)
	dps := float64(o.dps)
	if dps == 0 {
		dps = rows / r.elapsed.Seconds()
	}
	perRow := float64(r.last.AuditBytes-r.burst.AuditBytes) / rows
	wal := float64(r.last.WALBytes-r.burst.WALBytes) / rows
	factor := 1 + float64(o.headroom)/100
	const dayGiB = 86400.0 / (1 << 30)
	return fmt.Sprintf(`paced_windows=%d readers=%d elapsed=%s requests=%d decisions=%d audit_rows_total=%d
min_rps=%.2f worst_window_p99=%s max_drain=%s peak_pg_clients=%d peak_node_rss_KiB=%d node_rss_delta_KiB=%v
audit_B_per_row=%.2f wal_B_per_row=%.2f assumed_rows_per_sec=%.2f retention_days=%d headroom_pct=%d
audit_GiB=%.3f wal_generated_GiB_per_day=%.3f node_rss_MiB=%.0f rollout_pg_connections=%d
`, r.last.Window, r.last.Readers, r.elapsed, r.requests, r.decisions, r.last.AuditRows,
		r.minRPS, r.worstP99, r.slowestDrain, r.clients, r.maxRSS, growth, perRow, wal, dps, o.days, o.headroom,
		perRow*dps*dayGiB*float64(o.days)*factor, wal*dps*dayGiB*factor, math.Ceil(float64(r.maxRSS)*factor/1024), conns), nil
}

func main() {
	var o options
	flag.IntVar(&o.dps, "dps", 0, "average audit rows per second (0 uses measured rate)")
	flag.IntVar(&o.days, "days", 7, "audit retention days")
	flag.IntVar(&o.headroom, "headroom", 30, "extra percent for RSS, audit and generated WAL")
	flag.IntVar(&o.replicas, "replicas", 3, "service instance count")
	flag.IntVar(&o.surge, "surge", 1, "extra service instances during rollout")
	flag.IntVar(&o.pool, "pool", 16, "maximum DB connections per instance")
	flag.IntVar(&o.pgBudget, "pg-budget", 0, "available connections after reserves (0 disables gate)")
	flag.DurationVar(&o.minimum, "min-duration", 0, "required paced duration")
	flag.IntVar(&o.maxGrowth, "max-growth-mib", 0, "max per-process RSS increase since burst (0 disables gate)")
	flag.Parse()
	r, err := readReport(os.Stdin)
	if err == nil {
		var out string
		out, err = r.project(o)
		if err == nil {
			fmt.Print(out)
			return
		}
	}
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
