package metrics

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRegistry_RenderAndHTTP(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.RecordCheck("acme", "allow", "rbac allowed", 2*time.Millisecond)
	reg.RecordPolicyReload("acme", "ok")
	reg.IncAuditDropped(3)
	reg.IncAuditBlocked()
	reg.IncPublishError()
	reg.AddSubscriptions(1)
	reg.SetCacheSize(3, 123)
	reg.IncCacheEviction()
	reg.AddReloads(2)
	reg.IncReloadWait()

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody)
	reg.Handler().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, "authz_cached_tenants 3\n")
	require.Contains(t, body, "authz_cached_entries 123\n")
	require.Contains(t, body, "authz_cache_evictions_total 1\n")
	require.Contains(t, body, "authz_policy_reloads_in_flight 2\n")
	require.Contains(t, body, "authz_policy_reload_waits_total 1\n")
	require.Contains(t, body, "authz_policy_publish_errors_total 1")
	require.Contains(t, body, "authz_policy_subscriptions 1")
	require.Contains(t, body, `authz_check_total{tenant="acme",effect="allow",reason="rbac allowed"} 1`)
	require.Contains(t, body, `authz_check_duration_seconds_count{tenant="acme"} 1`)
	require.Contains(t, body, `authz_policy_reload_total{tenant="acme",status="ok"} 1`)
	require.Contains(t, body, `authz_audit_dropped_total 3`)
	require.Contains(t, body, `authz_audit_blocked_total 1`)
}

func TestTenantCardinality(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	for i := range 1100 {
		tenant := strconv.Itoa(i)
		r.RecordCheck(tenant, "deny", "default deny", 0)
		r.RecordPolicyReload(tenant, "error")
	}
	require.Len(t, r.checkDuration, 1025)
	require.Equal(t, uint64(76), r.checkDuration["__overflow__"].total)
	require.Equal(t, uint64(76), r.policyReload[reloadKey{"__overflow__", "error"}])
}

func TestSlowStageAndPool(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.ObserveStage(Attributes, 200*time.Millisecond-time.Nanosecond)
	reg.ObserveStage(Attributes, 200*time.Millisecond)
	reg.ObserveStage(Evaluation, time.Second)
	reg.ObserveStage(Stage(255), time.Second)
	old := reg.TrackPool(new(sql.DB))
	detach := reg.TrackPool(new(sql.DB))
	old()
	rendered := reg.Render()
	require.Contains(t, rendered, `authz_slow_stage_total{stage="attributes"} 1`)
	require.Contains(t, rendered, `authz_slow_stage_total{stage="evaluation"} 1`)
	require.Contains(t, rendered, `authz_slow_stage_total{stage="credential"} 0`)
	require.Contains(t, rendered, "authz_db_wait_total 0\n")
	detach()
	require.NotContains(t, reg.Render(), "authz_db_")
}
