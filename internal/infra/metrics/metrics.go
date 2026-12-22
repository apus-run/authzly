// Package metrics exposes Prometheus-compatible authorization metrics with zero external dependencies.
package metrics

import (
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var defaultDurationBuckets = []float64{
	0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
}

type checkKey struct {
	tenant string
	effect string
	reason string
}

type reloadKey struct {
	tenant string
	status string
}

type histogramData struct {
	counts []uint64
	sum    float64
	total  uint64
}

// Registry tracks authzly runtime metrics and renders Prometheus text exposition format (0.0.4).
type Registry struct {
	pool           atomic.Pointer[sql.DB]
	slow           [stageCount]atomic.Uint64
	tenants        map[string]struct{}
	mu             sync.RWMutex
	checkTotal     map[checkKey]uint64
	checkDuration  map[string]*histogramData
	policyReload   map[reloadKey]uint64
	auditDropped   atomic.Uint64
	auditBlocked   atomic.Uint64
	publishErrors  atomic.Uint64
	subscriptions  atomic.Int64
	cachedTenants  atomic.Int64
	cachedEntries  atomic.Int64
	cacheEvictions atomic.Uint64
	reloads        atomic.Int64
	reloadWaits    atomic.Uint64
}

// Stage bounds label cardinality independently of tenants and request data.
type Stage uint8

const (
	Credential Stage = iota
	Attributes
	Evaluation
	Audit
	stageCount
)

// ObserveStage counts slow operations once per call, including failed batches.
func (r *Registry) ObserveStage(stage Stage, elapsed time.Duration) {
	if r != nil && stage < stageCount && elapsed >= 200*time.Millisecond {
		r.slow[stage].Add(1)
	}
}

// TrackPool samples database/sql counters at scrape time without querying PostgreSQL.
func (r *Registry) TrackPool(pool *sql.DB) func() {
	r.pool.Store(pool)
	return func() { r.pool.CompareAndSwap(pool, nil) }
}

func (r *Registry) renderLatency(b *strings.Builder) {
	b.WriteString("# HELP authz_slow_stage_total Operations taking at least 200 ms.\n# TYPE authz_slow_stage_total counter\n")
	for i, name := range [stageCount]string{"credential", "attributes", "evaluation", "audit"} {
		fmt.Fprintf(b, "authz_slow_stage_total{stage=%q} %d\n", name, r.slow[i].Load())
	}
	if pool := r.pool.Load(); pool != nil {
		stats := pool.Stats()
		fmt.Fprintf(b, "# TYPE authz_db_wait_total counter\nauthz_db_wait_total %d\n", stats.WaitCount)
		fmt.Fprintf(b, "# TYPE authz_db_wait_seconds_total counter\nauthz_db_wait_seconds_total %g\n", stats.WaitDuration.Seconds())
		fmt.Fprintf(b, "# TYPE authz_db_connections_in_use gauge\nauthz_db_connections_in_use %d\n", stats.InUse)
	}
}

// Default is the process-wide metrics registry.
var Default = NewRegistry()

// NewRegistry constructs an isolated metrics Registry.
func NewRegistry() *Registry {
	return &Registry{
		tenants:       make(map[string]struct{}),
		checkTotal:    make(map[checkKey]uint64),
		checkDuration: make(map[string]*histogramData),
		policyReload:  make(map[reloadKey]uint64),
	}
}

// tenantLabel bounds label cardinality, including requests for unknown tenants.
// The caller holds r.mu. Audit records keep the original tenant ID.
func (r *Registry) tenantLabel(tenant string) string {
	if tenant == "" {
		tenant = "default"
	}
	if _, known := r.tenants[tenant]; !known {
		if len(r.tenants) >= 1024 {
			return "__overflow__"
		}
		r.tenants[tenant] = struct{}{}
	}
	return tenant
}

// RecordCheck increments authz_check_total and observes authz_check_duration_seconds.
func (r *Registry) RecordCheck(tenant, effect, reason string, d time.Duration) {
	if r == nil {
		return
	}
	secs := d.Seconds()
	r.mu.Lock()
	tenant = r.tenantLabel(tenant)
	r.checkTotal[checkKey{tenant: tenant, effect: effect, reason: reason}]++
	h, ok := r.checkDuration[tenant]
	if !ok {
		h = &histogramData{counts: make([]uint64, len(defaultDurationBuckets))}
		r.checkDuration[tenant] = h
	}
	for i, b := range defaultDurationBuckets {
		if secs <= b {
			h.counts[i]++
		}
	}
	h.sum += secs
	h.total++
	r.mu.Unlock()
}

// RecordPolicyReload increments authz_policy_reload_total{tenant, status}.
func (r *Registry) RecordPolicyReload(tenant, status string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	tenant = r.tenantLabel(tenant)
	r.policyReload[reloadKey{tenant: tenant, status: status}]++
	r.mu.Unlock()
}

// IncAuditBlocked counts requests that could not obtain mandatory audit confirmation.
func (r *Registry) IncAuditBlocked() { r.auditBlocked.Add(1) }

// IncAuditDropped increments authz_audit_dropped_total by n.
func (r *Registry) IncAuditDropped(n uint64) {
	if r == nil {
		return
	}
	r.auditDropped.Add(n)
}

// AuditDropped returns the current dropped audit event count.
func (r *Registry) AuditDropped() uint64 {
	if r == nil {
		return 0
	}
	return r.auditDropped.Load()
}

// IncPublishError records a failed post-commit notification, not a failed write.
func (r *Registry) IncPublishError() { r.publishErrors.Add(1) }

// AddSubscriptions tracks confirmed Redis streams until disconnect or shutdown.
func (r *Registry) AddSubscriptions(delta int64) { r.subscriptions.Add(delta) }

// SetCacheSize reports the process tenant manager's LRU occupancy.
func (r *Registry) SetCacheSize(tenants, entries int) {
	r.cachedTenants.Store(int64(tenants))
	r.cachedEntries.Store(int64(entries))
}

func (r *Registry) IncCacheEviction()      { r.cacheEvictions.Add(1) }
func (r *Registry) AddReloads(delta int64) { r.reloads.Add(delta) }
func (r *Registry) IncReloadWait()         { r.reloadWaits.Add(1) }

// Handler returns an http.Handler serving Prometheus text exposition format.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(r.Render()))
	})
}

// Render formats all metrics in Prometheus text exposition format (version 0.0.4).
func (r *Registry) Render() string {
	var b strings.Builder

	r.mu.RLock()
	checkKeys := make([]checkKey, 0, len(r.checkTotal))
	for k := range r.checkTotal {
		checkKeys = append(checkKeys, k)
	}
	sort.Slice(checkKeys, func(i, j int) bool {
		if checkKeys[i].tenant != checkKeys[j].tenant {
			return checkKeys[i].tenant < checkKeys[j].tenant
		}
		if checkKeys[i].effect != checkKeys[j].effect {
			return checkKeys[i].effect < checkKeys[j].effect
		}
		return checkKeys[i].reason < checkKeys[j].reason
	})

	b.WriteString("# HELP authz_check_total Total number of authorization checks evaluated.\n")
	b.WriteString("# TYPE authz_check_total counter\n")
	for _, k := range checkKeys {
		fmt.Fprintf(&b, "authz_check_total{tenant=%q,effect=%q,reason=%q} %d\n", k.tenant, k.effect, k.reason, r.checkTotal[k])
	}

	tenants := make([]string, 0, len(r.checkDuration))
	for t := range r.checkDuration {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)

	b.WriteString("# HELP authz_check_duration_seconds Authorization check latency distribution in seconds.\n")
	b.WriteString("# TYPE authz_check_duration_seconds histogram\n")
	for _, t := range tenants {
		h := r.checkDuration[t]
		for i, bound := range defaultDurationBuckets {
			fmt.Fprintf(&b, "authz_check_duration_seconds_bucket{tenant=%q,le=\"%g\"} %d\n", t, bound, h.counts[i])
		}
		fmt.Fprintf(&b, "authz_check_duration_seconds_bucket{tenant=%q,le=\"+Inf\"} %d\n", t, h.total)
		sum := h.sum
		if math.IsNaN(sum) || math.IsInf(sum, 0) {
			sum = 0
		}
		fmt.Fprintf(&b, "authz_check_duration_seconds_sum{tenant=%q} %g\n", t, sum)
		fmt.Fprintf(&b, "authz_check_duration_seconds_count{tenant=%q} %d\n", t, h.total)
	}

	reloadKeys := make([]reloadKey, 0, len(r.policyReload))
	for k := range r.policyReload {
		reloadKeys = append(reloadKeys, k)
	}
	sort.Slice(reloadKeys, func(i, j int) bool {
		if reloadKeys[i].tenant != reloadKeys[j].tenant {
			return reloadKeys[i].tenant < reloadKeys[j].tenant
		}
		return reloadKeys[i].status < reloadKeys[j].status
	})

	b.WriteString("# HELP authz_policy_reload_total Total number of per-tenant policy snapshot reloads.\n")
	b.WriteString("# TYPE authz_policy_reload_total counter\n")
	for _, k := range reloadKeys {
		fmt.Fprintf(&b, "authz_policy_reload_total{tenant=%q,status=%q} %d\n", k.tenant, k.status, r.policyReload[k])
	}
	r.mu.RUnlock()

	r.renderLatency(&b)
	r.renderCache(&b)
	b.WriteString("# TYPE authz_policy_publish_errors_total counter\n")
	fmt.Fprintf(&b, "authz_policy_publish_errors_total %d\n", r.publishErrors.Load())
	b.WriteString("# TYPE authz_policy_subscriptions gauge\n")
	fmt.Fprintf(&b, "authz_policy_subscriptions %d\n", r.subscriptions.Load())

	b.WriteString("# HELP authz_audit_blocked_total Requests blocked by an unconfirmed mandatory audit write.\n")
	b.WriteString("# TYPE authz_audit_blocked_total counter\n")
	fmt.Fprintf(&b, "authz_audit_blocked_total %d\n", r.auditBlocked.Load())
	b.WriteString("# HELP authz_audit_dropped_total Audit records dropped or not confirmed persisted.\n")
	b.WriteString("# TYPE authz_audit_dropped_total counter\n")
	fmt.Fprintf(&b, "authz_audit_dropped_total %d\n", r.auditDropped.Load())

	return b.String()
}

func (r *Registry) renderCache(b *strings.Builder) {
	fmt.Fprintf(b, "# TYPE authz_cached_tenants gauge\nauthz_cached_tenants %d\n", r.cachedTenants.Load())
	fmt.Fprintf(b, "# TYPE authz_cached_entries gauge\nauthz_cached_entries %d\n", r.cachedEntries.Load())
	fmt.Fprintf(b, "# TYPE authz_cache_evictions_total counter\nauthz_cache_evictions_total %d\n", r.cacheEvictions.Load())
	fmt.Fprintf(b, "# TYPE authz_policy_reloads_in_flight gauge\nauthz_policy_reloads_in_flight %d\n", r.reloads.Load())
	fmt.Fprintf(b, "# TYPE authz_policy_reload_waits_total counter\nauthz_policy_reload_waits_total %d\n", r.reloadWaits.Load())
}
