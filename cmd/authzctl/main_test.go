package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/rest"
	errormw "github.com/apus-run/authzly/pkg/httpx/middlewares/error"
)

const exampleDir = "../../examples/policies"

func TestPolicyCommands(t *testing.T) {
	ctx := t.Context()
	store := repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore())
	ctrl, err := svc.NewControlService(store, cache.NoopNotifier{}, nil)
	require.NoError(t, err)
	router := gin.New()
	router.Use(errormw.NewBuilder().Build())
	rest.NewControlHandler(ctrl).RegisterRoutes(router)
	server := httptest.NewServer(router)
	defer server.Close()
	t.Setenv("AUTHZLY_URL", server.URL)
	t.Setenv("AUTHZLY_API_KEY", "")
	for _, tc := range []struct{ action, want string }{
		{"validate", `"valid":true`}, {"test", `"passed":3`}, {"diff", "add policy/read-own"}, {"apply", `"revision":2`}, {"diff", `"changes":[]`},
	} {
		var out bytes.Buffer
		require.NoError(t, run(ctx, []string{"policy", tc.action, exampleDir}, &out))
		require.Contains(t, out.String(), tc.want)
		if tc.want == "add policy/read-own" {
			require.Contains(t, out.String(), "reader owns the document")
			require.NotContains(t, out.String(), `"passed"`)
			require.NotContains(t, out.String(), `"changed"`)
			require.Contains(t, out.String(), `"before":{"effect":"error"}`)
			require.Contains(t, out.String(), `"after":{"effect":"allow"`)
		}
	}
	require.ErrorContains(t, run(ctx, []string{"policy", "apply", exampleDir}, io.Discard), "revision conflict")
	versions, err := store.ListPolicyVersions(ctx, "default", 0, 20)
	require.NoError(t, err)
	require.Len(t, versions, 2)
}

func TestDiffScenarioCoverage(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join(exampleDir, "policy.json"))
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"code":200,"data":%s}`, doc)
	}))
	defer server.Close()
	t.Setenv("AUTHZLY_URL", server.URL)
	t.Setenv("AUTHZLY_API_KEY", "")
	withoutCases := t.TempDir()
	root, err := os.OpenRoot(withoutCases)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	require.NoError(t, root.WriteFile("policy.json", doc, 0o600))

	for _, tc := range []struct {
		name, dir string
		count     int
	}{
		{"no fixtures", withoutCases, 0},
		{"unchanged outcomes", exampleDir, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, run(t.Context(), []string{"policy", "diff", tc.dir}, &out))
			require.JSONEq(t, fmt.Sprintf(`{
				"tenant_id":"default","expected_revision":1,"current_revision":1,
				"changes":[],"scenario_count":%d,"scenario_changes":[]
			}`, tc.count), out.String())
		})
	}

	t.Run("unchanged outcomes still fail wrong expectations", func(t *testing.T) {
		tests, err := os.ReadFile(filepath.Join(exampleDir, "tests.json"))
		require.NoError(t, err)
		tests = bytes.Replace(tests, []byte(`"allow": true`), []byte(`"allow": false`), 1)
		require.NoError(t, root.WriteFile("tests.json", tests, 0o600))
		var out bytes.Buffer
		require.NoError(t, run(t.Context(), []string{"policy", "diff", withoutCases}, &out))
		require.JSONEq(t, `{
			"tenant_id":"default","expected_revision":1,"current_revision":1,
			"changes":[],"scenario_count":3,"scenario_changes":[],
			"scenario_failures":["reader owns the document"]
		}`, out.String())
	})
}

func TestInvalidDocumentAndScenarioCannotPublish(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	t.Setenv("AUTHZLY_URL", server.URL)
	t.Setenv("AUTHZLY_API_KEY", "")
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	valid, err := os.ReadFile(filepath.Join(exampleDir, "policy.json"))
	require.NoError(t, err)
	for _, doc := range []string{string(valid) + "{}", `{"revision":1,"unknown":true}`, `{"revision":1,"tenant_id":"default","policy_set":{}}`} {
		require.NoError(t, root.WriteFile("policy.json", []byte(doc), 0o600))
		require.Error(t, run(t.Context(), []string{"policy", "apply", dir}, io.Discard))
	}
	require.NoError(t, root.WriteFile("policy.json", valid, 0o600))
	tests, err := os.ReadFile(filepath.Join(exampleDir, "tests.json"))
	require.NoError(t, err)
	for _, bad := range [][]byte{
		[]byte(`{"cases":[]}`),
		bytes.Replace(tests, []byte(`"allow": true`), []byte(`"allow": false`), 1),
		bytes.Replace(tests, []byte(`"managed_resource"`), []byte(`"resource_attrs"`), 1),
	} {
		require.NoError(t, root.WriteFile("tests.json", bad, 0o600))
		require.Error(t, run(t.Context(), []string{"policy", "apply", dir}, io.Discard))
	}
	require.Zero(t, calls.Load())
}

func BenchmarkPolicyDiff(b *testing.B) {
	base := policy.Set{Policies: make([]policy.Policy, 1000)}
	for i := range base.Policies {
		base.Policies[i] = policy.Policy{ID: fmt.Sprint(i), Condition: "true", Effect: "allow", Enabled: true}
	}
	next, err := base.Clone()
	require.NoError(b, err)
	next.Policies[500].Effect = policy.Deny
	b.ReportAllocs()
	for b.Loop() {
		changes := diff(base, next)
		if len(changes) != 1 {
			b.Fatal(changes)
		}
	}
}

func BenchmarkPolicyValidation(b *testing.B) {
	d, _, err := load(exampleDir)
	require.NoError(b, err)
	orig := d.Set.Policies[0]
	d.Set.Policies = make([]policy.Policy, 1000)
	for i := range d.Set.Policies {
		d.Set.Policies[i] = orig
		d.Set.Policies[i].ID = fmt.Sprint(i)
	}
	dir := b.TempDir()
	raw, err := json.Marshal(d)
	require.NoError(b, err)
	require.NoError(b, os.WriteFile(filepath.Join(dir, "policy.json"), raw, 0o600))
	b.ReportAllocs()
	for b.Loop() {
		if _, _, loadErr := load(dir); loadErr != nil {
			b.Fatal(loadErr)
		}
	}
}
