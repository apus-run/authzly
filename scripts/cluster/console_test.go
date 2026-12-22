//go:build integration

package cluster_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestConsoleBrowser exercises only the disposable cluster created by this test.
// The temporary administrator credential never appears in process arguments.
func TestConsoleBrowser(t *testing.T) {
	if os.Getenv("AUTHZLY_CONSOLE_BROWSER") != "1" {
		t.Skip("use make console-test with a local Chrome and playwright-core")
	}
	c, _, _ := setup(t)
	test, err := filepath.Abs("../../web/browser.mjs")
	require.NoError(t, err)
	cmd := command(t, t.TempDir(), "node", test, c.a.url, c.b.url)
	cmd.Env = append(cmd.Env, "NODE_PATH="+os.Getenv("NODE_PATH"))
	cmd.Stdin = strings.NewReader(c.a.key)
	out, err := cmd.CombinedOutput()
	t.Log(strings.ReplaceAll(string(out), c.a.key, "[redacted]"))
	require.NoError(t, err)
}
