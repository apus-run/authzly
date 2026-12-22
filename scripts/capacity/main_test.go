package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const burst = `scale_sample {"Window":0,"Elapsed":100,"Requests":8,"Decisions":12,"Probes":8,"P95":1,"P99":2,"RSSKiB":[111,1024,222],"Clients":5,"AuditRows":44,"AuditBytes":1000,"WALBytes":2000}
`

const paced = `scale_sample {"Window":1,"Readers":2,"Elapsed":30000000000,"Requests":30,"Decisions":52,"Probes":8,"P95":3,"P99":4,"RSSKiB":[2048,444,222],"Clients":8,"AuditRows":104,"AuditBytes":7000,"WALBytes":14000}
`
const successLog = "--- PASS: TestScaleCluster (35.4s)\nPASS\n"

func TestReadReport(t *testing.T) {
	t.Parallel()
	r, err := readReport(strings.NewReader(burst + paced + successLog))
	require.NoError(t, err)
	require.Equal(t, int64(30), r.requests)
	require.Equal(t, int64(52), r.decisions)
	require.Equal(t, 4*time.Nanosecond, r.worstP99)
	require.Equal(t, 1.0, r.minRPS)
	require.Equal(t, 8, r.clients)
	require.Equal(t, 30*time.Second, r.elapsed)
	require.Equal(t, 2, r.last.Readers)
	for _, tc := range []struct{ name, log string }{
		{"empty", ""},
		{"no burst", paced + successLog},
		{"only burst", burst + successLog},
		{"unfinished", burst + paced},
		{"failed", burst + paced + successLog + "FAIL\n"},
		{"duplicate", burst + paced + paced + successLog},
		{"gap", burst + strings.Replace(paced, `"Window":1`, `"Window":2`, 1) + successLog},
		{"corrupt", burst + "scale_sample {\n" + successLog},
		{"missing audits", burst + strings.Replace(paced, "104", "103", 1) + successLog},
		{"counter reset", burst + strings.Replace(paced, "14000", "1000", 1) + successLog},
		{"no growth", burst + strings.Replace(paced, "7000", "1000", 1) + successLog},
		{"unknown topology", burst + strings.Replace(paced, "Readers\":2", "Readers\":4", 1) + successLog},
		{"merged", burst + paced + successLog + burst + paced + successLog},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := readReport(strings.NewReader(tc.log))
			require.Error(t, err)
		})
	}
}

func TestReportIncludesWallInterval(t *testing.T) {
	t.Parallel()
	delayed := strings.Replace(paced, `"Readers":2`, `"Readers":2,"WallInterval":60000000000`, 1)
	r, err := readReport(strings.NewReader(burst + delayed + successLog))
	require.NoError(t, err)
	require.Equal(t, 0.5, r.minRPS)
	require.Equal(t, 30*time.Second, r.elapsed)
}

func TestPlan(t *testing.T) {
	t.Parallel()
	r, err := readReport(strings.NewReader(burst + paced + successLog))
	require.NoError(t, err)
	o := options{days: 7, headroom: 30, replicas: 3, surge: 1, pool: 16, pgBudget: 64, minimum: 30 * time.Second}
	out, err := r.project(o)
	require.NoError(t, err)
	require.Contains(t, out, "audit_B_per_row=100.00 wal_B_per_row=200.00 assumed_rows_per_sec=2.00")
	require.Contains(t, out, "node_rss_delta_KiB=[1937 -580 0]")
	require.Contains(t, out, "node_rss_MiB=3 rollout_pg_connections=64")
	o.dps = 1000
	out, err = r.project(o)
	require.NoError(t, err)
	require.Contains(t, out, "audit_GiB=73.224 wal_generated_GiB_per_day=20.921")
	for _, tc := range []struct {
		name   string
		change func(*options)
	}{
		{"below duration", func(o *options) { o.minimum++ }},
		{"node growth", func(o *options) { o.maxGrowth = 1 }},
		{"insufficient connections", func(o *options) { o.pgBudget-- }},
		{"invalid retention", func(o *options) { o.days = 0 }},
		{"invalid headroom", func(o *options) { o.headroom = -1 }},
		{"negative rate", func(o *options) { o.dps = -1 }},
		{"no pool", func(o *options) { o.pool = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bad := o
			tc.change(&bad)
			_, err := r.project(bad)
			require.Error(t, err)
		})
	}
}

func BenchmarkReadReport(b *testing.B) {
	var log strings.Builder
	log.WriteString(burst)
	for i := 1; i <= 2880; i++ {
		fmt.Fprintf(&log, `scale_sample {"Window":%d,"Readers":3,"Elapsed":30000000000,"Requests":1904,"Decisions":3115,"Probes":8,"P95":3,"P99":4,"RSSKiB":[220000,250000,240000],"Clients":24,"AuditRows":%d,"AuditBytes":%d,"WALBytes":%d}
`, i, 44+3123*i, 710000*i, 1200000*i)
	}
	log.WriteString(successLog)
	data := log.String()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if r, err := readReport(strings.NewReader(data)); err != nil || r.elapsed != 24*time.Hour {
			b.Fatalf("read %s: %v", r.elapsed, err)
		}
	}
}
