//go:build integration

package cluster_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	checkPath   = "/api/v1/authz/check"
	publishPath = "/api/v1/admin/policy-set"
	item        = `{"tenant_id":"default","subject_kind":"user","subject":"alice","resource_kind":"doc","resource":"42","action":"read"}`
)

type node struct {
	url, key string
	pid      int
}

var client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}

func (n node) request(ctx context.Context, method, path, body string) (status int, response []byte, requestErr error) {
	req, err := http.NewRequestWithContext(ctx, method, n.url+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+n.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

func (n node) ready(t *testing.T, want bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		code, _, err := n.request(t.Context(), "GET", "/readyz", "")
		return err == nil && ((want && code == 200) || (!want && code >= 500))
	}, 10*time.Second, 50*time.Millisecond)
}

func (n node) metric(t *testing.T, line string) {
	t.Helper()
	require.Eventually(t, func() bool {
		code, b, err := n.request(t.Context(), "GET", "/metrics", "")
		return code == 200 && err == nil && strings.Contains(string(b), "\n"+line+"\n")
	}, 5*time.Second, 25*time.Millisecond, line)
}

func (n node) must(t *testing.T, method, path, body string, want int) []byte {
	t.Helper()
	code, data, err := n.request(t.Context(), method, path, body)
	require.NoError(t, err)
	require.Equal(t, want, code, "%s %s", path, data)
	return data
}

type decision struct {
	PolicyID string `json:"matched_policy_id"`
	Revision int64
	Allowed  *bool
	Typed    bool
}

func (d decision) matches(rev int64, allowed bool) bool {
	return d.Revision == rev && d.Typed && d.Allowed != nil && *d.Allowed == allowed
}

func (n node) check(ctx context.Context) (decision, error) {
	code, data, err := n.request(ctx, "POST", checkPath, item)
	if err != nil {
		return decision{}, err
	}
	if code != 200 {
		return decision{}, fmt.Errorf("check %d: %s", code, data)
	}
	var env struct{ Data decision }
	err = json.Unmarshal(data, &env)
	return env.Data, err
}

func (n node) expect(t *testing.T, rev int64, allowed bool) {
	t.Helper()
	d, err := n.check(t.Context())
	require.NoError(t, err)
	require.True(t, d.matches(rev, allowed), "wanted r%d allowed=%v, observed r%d", rev, allowed, d.Revision)
}

func (n node) converge(t *testing.T, rev int64, allowed bool, limit time.Duration) int {
	t.Helper()
	start := time.Now()
	probes := 0
	for {
		probes++
		d, err := n.check(t.Context())
		require.NoError(t, err)
		require.Less(t, time.Since(start), limit, "stale decision r%d", d.Revision)
		if d.matches(rev, allowed) {
			break
		}
		require.Less(t, d.Revision, rev)
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("r%d observed after commit response in %s", rev, time.Since(start))
	return probes
}

func document(base int64, effect string) string {
	return fmt.Sprintf(`{"tenant_id":"default","revision":%d,"policy_set":{"resources":[{"kind":"doc","actions":["read"]}],"policies":[{"id":"read-doc","enabled":true,"effect":%q,"subjects":[{"kind":"user","id":"alice"}],"resources":[{"kind":"doc","id":"*"}],"actions":["read"],"condition":"resource.id == '42'"}]}}`, base, effect)
}

func (n node) publish(t *testing.T, base int64, effect string) {
	t.Helper()
	data := n.must(t, "PUT", publishPath, document(base, effect), 200)
	var answer struct{ Data struct{ Revision int64 } }
	require.NoError(t, json.Unmarshal(data, &answer))
	require.Equal(t, base+1, answer.Data.Revision)
}

// Drain the actual PostgreSQL audit writer before fault injection. Compare
// persisted rows to decisions across all nodes, including each batch item.
func (c cluster) verifyAudit(t *testing.T, operations int) {
	t.Helper()
	total := 0
	for _, n := range []node{c.a, c.b, c.strict} {
		n.metric(t, "authz_audit_dropped_total 0")
		data := n.must(t, "GET", "/metrics", "", 200)
		_, count, ok := strings.Cut(string(data), `authz_check_duration_seconds_count{tenant="default"} `)
		require.True(t, ok)
		var rows int
		_, err := fmt.Sscan(count, &rows)
		require.NoError(t, err)
		total += rows
	}
	c.strict.awaitAudit(t, "", "default", total)
	c.strict.awaitAudit(t, "/operations", "default", operations)
}

func (n node) awaitAudit(t *testing.T, suffix, tenant string, total int) {
	t.Helper()
	path := fmt.Sprintf("/api/v1/admin/audit-logs%s?tenant_id=%s&limit=2&offset=%d", suffix, tenant, total-1)
	require.Eventually(t, func() bool {
		status, body, err := n.request(t.Context(), "GET", path, "")
		var res struct {
			Data struct{ Logs []json.RawMessage }
		}
		return err == nil && status == 200 && json.Unmarshal(body, &res) == nil && len(res.Data.Logs) == 1
	}, 5*time.Second, 30*time.Millisecond, "expected %d rows at %s", total, path)
	t.Logf("confirmed %d rows at %s", total, path)
}

func TestProductionCluster(t *testing.T) {
	c, stopPG, stopRedis := setup(t)
	t.Cleanup(client.CloseIdleConnections)
	for _, n := range []node{c.a, c.b} {
		n.metric(t, "authz_policy_subscriptions 1")
	}
	node{url: c.a.url}.must(t, "POST", checkPath, item, 401)
	c.a.publish(t, 1, "allow")
	c.b.expect(t, 2, true)
	c.strict.expect(t, 2, true)
	c.a.publish(t, 2, "deny")
	c.a.expect(t, 3, false)
	c.strict.expect(t, 3, false)
	c.b.converge(t, 3, false, time.Second)
	c.b.must(t, "POST", publishPath+"/rollback", `{"tenant_id":"default","revision":3,"target_revision":2}`, 200)
	c.a.converge(t, 4, true, time.Second)
	// A writer with no broker cannot invalidate either warm peer.
	c.strict.publish(t, 4, "deny")
	c.strict.expect(t, 5, false)
	c.a.converge(t, 5, false, 2*time.Second)

	stopRedis()
	for _, n := range []node{c.a, c.b} {
		n.metric(t, "authz_policy_subscriptions 0")
		n.ready(t, true)
	}
	c.a.publish(t, 5, "allow")
	c.a.metric(t, "authz_policy_publish_errors_total 1")
	c.b.expect(t, 6, true)
	c.a.publish(t, 6, "deny")
	c.b.expect(t, 7, false)
	c.startRedis()
	for _, n := range []node{c.a, c.b} {
		n.metric(t, "authz_policy_subscriptions 1")
	}
	c.b.expect(t, 7, false)
	c.a.publish(t, 7, "allow")
	c.b.converge(t, 8, true, time.Second)

	const initialWrites = 7 // r2 through r8, including one rollback.
	c.verifyAudit(t, initialWrites)
	stopPG()
	for _, n := range []node{c.a, c.b, c.strict} {
		n.ready(t, false)
		n.must(t, "GET", "/healthz", "", 200)
		status, _, err := n.request(t.Context(), "POST", checkPath, item)
		require.NoError(t, err)
		require.GreaterOrEqual(t, status, 500)
	}
	c.startPG()
	for _, n := range []node{c.a, c.b, c.strict} {
		n.ready(t, true)
		n.expect(t, 8, true)
	}
	measure(t, "strict", c.strict)
	measure(t, "event", c.a)
	measure(t, "event-pair", c.a, c.b)
	c.concurrentPublish(t)
	c.mixedLoad(t)
	c.controlRevocation(t)
	// Two concurrent attempts, twelve publications and two app operations.
	c.verifyAudit(t, initialWrites+2+12+2)
	c.strict.awaitAudit(t, "/operations", "system", 2) // Grant and revoke.
}

func (c cluster) controlRevocation(t *testing.T) {
	t.Helper()
	const apps = "/api/v1/admin/tenants/default/apps"
	const bindings = "/api/v1/admin/subject-roles"
	data := c.a.must(t, "POST", apps, `{"name":"tenant-operator"}`, 200)
	var issued struct {
		Data struct {
			Key string `json:"api_key"`
		}
	}
	require.NoError(t, json.Unmarshal(data, &issued))
	operator := node{url: c.b.url, key: issued.Data.Key}
	id, _, ok := strings.Cut(operator.key, ".")
	require.True(t, ok)
	binding := fmt.Sprintf(`{"tenant_id":"system","subject_id":"app:%s","role_code":"platform_admin"}`, id)
	c.a.must(t, "POST", bindings, binding, 200)
	operator.must(t, "GET", publishPath+"?tenant_id=default", "", 200)
	operator.must(t, "POST", checkPath, strings.Replace(item, "default", "system", 1), 403)
	// No notification: B must still re-check system permissions immediately.
	c.strict.must(t, "DELETE", bindings, binding, 200)
	operator.must(t, "GET", publishPath+"?tenant_id=default", "", 403)
	c.a.must(t, "DELETE", apps+"/"+id, "", 200)
	operator.must(t, "POST", checkPath, item, 401)
}
