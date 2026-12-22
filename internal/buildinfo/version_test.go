package buildinfo

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVersionFlag(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"version"}, {"-c", "--version"}, {"--version", "up"}} {
		var out bytes.Buffer
		require.False(t, PrintVersion(args, &out))
		require.Empty(t, out.String())
	}
	var out bytes.Buffer
	require.True(t, PrintVersion([]string{"--version"}, &out))
	require.Equal(t, "authzly "+version+" ("+revision+")\n", out.String())
}
