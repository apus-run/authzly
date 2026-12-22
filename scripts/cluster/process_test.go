//go:build integration

// Package cluster_test runs only against disposable subprocesses, never an
// externally supplied database, credential or deployment.
package cluster_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/infra/keyring"
)

func port(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	_, p, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	require.NoError(t, ln.Close())
	return p
}

// Only pass the environment needed by the test binaries. In particular,
// never let ENV_CONFIG or AUTHZLY_HMAC_* redirect a child to a real cluster.
func command(t *testing.T, dir, name string, args ...string) *exec.Cmd {
	t.Helper()
	c := exec.CommandContext(context.WithoutCancel(t.Context()), name, args...) //nolint:gosec // G702: test-only binaries built by make or local database tools, no shell.
	c.Dir = dir
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "LANG=C", "GIN_MODE=release"}
	return c
}

func run(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	out, err := command(t, dir, name, args...).CombinedOutput()
	require.NoError(t, err, "%s: %s", name, out)
}

func launch(t *testing.T, dir, name string, args ...string) (shutdown func(), pid int) {
	t.Helper()
	c := command(t, dir, name, args...)
	log, err := os.CreateTemp(dir, filepath.Base(name)+"-*.log")
	require.NoError(t, err)
	c.Stdout, c.Stderr = log, log
	// Keep the descriptor open so a removed log can still be diagnosed.
	t.Cleanup(func() { _ = log.Close() })
	require.NoError(t, c.Start())
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = c.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			_ = c.Process.Kill()
			t.Errorf("%s shutdown timed out: %v", name, <-done)
		}
		if t.Failed() {
			if _, err := os.Stat(log.Name()); err != nil {
				t.Logf("%s log path: %v", name, err)
			}
			info, err := log.Stat()
			if err != nil {
				t.Logf("%s log stat: %v", name, err)
				return
			}
			var tail [2048]byte
			n, err := log.ReadAt(tail[:], max(0, info.Size()-int64(len(tail))))
			if err != nil && !errors.Is(err, io.EOF) {
				t.Logf("%s log read: %v", name, err)
			}
			t.Logf("%s pid=%d: %s", filepath.Base(name), c.Process.Pid, tail[:n])
		}
	}
	t.Cleanup(stop)
	return stop, c.Process.Pid
}

type cluster struct {
	a, b, strict        node
	dsn                 string
	stopA               func()
	startPG, startRedis func() func()
}

func setup(t *testing.T) (nodes cluster, shutdownPG, shutdownRedis func()) {
	t.Helper()
	return setupWithRequirements(t, false)
}

func setupWithRequirements(t *testing.T, required bool) (nodes cluster, shutdownPG, shutdownRedis func()) {
	t.Helper()
	bin := os.Getenv("AUTHZLY_TEST_BIN")
	if bin == "" {
		t.Skip("use make cluster-test to build isolated binaries")
	}
	dir := t.TempDir()
	pass := rand.Text()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "password"), []byte(pass+"\n"), 0o600))
	run(t, dir, "initdb", "-D", "pgdata", "-A", "scram-sha-256", "--pwfile=password", "-U", "postgres", "--locale=C", "-E", "UTF8")
	var c cluster
	pg := port(t)
	c.dsn = fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%s/postgres?sslmode=disable", pass, pg)
	c.startPG = func() func() {
		stop, _ := launch(t, dir, "postgres", "-D", "pgdata", "-h", "127.0.0.1", "-p", pg, "-k", "")
		awaitTCP(t, pg)
		return stop
	}
	stopPG := c.startPG()
	redis := port(t)
	c.startRedis = func() func() {
		stop, _ := launch(t, dir, "redis-server", "--bind", "127.0.0.1", "--port", redis, "--save", "", "--appendonly", "no")
		awaitTCP(t, redis)
		return stop
	}
	stopRedis := c.startRedis()
	hmac, err := keyring.GenerateKey()
	require.NoError(t, err)
	migrations, err := filepath.Abs("../../migrations")
	require.NoError(t, err)
	key := ""
	start := func(name, mode, addr string) node {
		listen := "127.0.0.1:" + port(t)
		cfg := fmt.Sprintf(`server:
  environment: production
  addr: %q
auth:
  enabled: true
  control_permissions: unified
  hmac:
    active_key_id: test
    keys: {test: %q}
storage: {driver: postgres}
db:
  dsn: %q
migrate: {dir: %q}
redis: {addr: %q, channel: cluster-test}
consistency:
  mode: %s
  fallback_interval_ms: 1500
  max_cached_tenants: 16
  max_cached_entries: %d
  max_concurrent_reloads: 2
audit: {enabled: true, buffer_size: 8192, batch_size: 100, flush_interval_ms: 100}
logger: {mode: prod, log_level: error, encoding: json}
`, listen, hmac, c.dsn, migrations, addr, mode, scaleEntryBudget)
		if required {
			cfg = strings.Replace(cfg, "audit: {enabled: true", "audit: {mode: required, enabled: true", 1)
			cfg += "publication: {required: true, suites: [{tenant: default, file: tests.json}]}\n"
			require.NoError(t, os.WriteFile(filepath.Join(dir, "tests.json"), []byte(`{"cases":[{"name":"reader","subject":{"kind":"user","id":"alice"},"resource":{"kind":"doc","id":"42"},"action":"read","allow":true}]}`), 0o600))
		}
		path := filepath.Join(dir, name+".yaml")
		require.NoError(t, os.WriteFile(path, []byte(cfg), 0o600))
		if key == "" {
			run(t, dir, filepath.Join(bin, "migrate"), "-c", path, "up")
			file := filepath.Join(dir, "admin.key")
			run(t, dir, filepath.Join(bin, "bootstrap-admin"), path, file)
			secret, readErr := os.ReadFile(file)
			require.NoError(t, readErr)
			key = strings.TrimSpace(string(secret))
		}
		stop, pid := launch(t, dir, filepath.Join(bin, "server"), "-c", path)
		if name == "a" {
			c.stopA = stop
		}
		n := node{url: "http://" + listen, key: key, pid: pid}
		n.ready(t, true)
		return n
	}
	c.a = start("a", "event_driven", "127.0.0.1:"+redis)
	c.b = start("b", "event_driven", "127.0.0.1:"+redis)
	// This writer deliberately omits Redis to exercise missed broadcasts.
	c.strict = start("strict", "strict", "")
	return c, stopPG, stopRedis
}

func awaitTCP(t *testing.T, p string) {
	t.Helper()
	require.Eventually(t, func() bool {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", "127.0.0.1:"+p)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 10*time.Second, 25*time.Millisecond)
}
