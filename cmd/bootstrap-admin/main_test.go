package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSaveKey(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "admin.key")
	require.NoError(t, saveKey(path, "first"))
	require.ErrorIs(t, saveKey(path, "second"), fs.ErrExist)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0o077)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first\n", string(content))
}
