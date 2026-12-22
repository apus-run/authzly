package scenario_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/scenario"
)

func TestTrustedSuiteValidation(t *testing.T) {
	t.Parallel()
	valid, err := os.ReadFile("../../examples/policies/tests.json")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, data string
		duplicate  bool
	}{
		{"missing cases", "{}", false},
		{"additional field", strings.Replace(string(valid), "bindings", "misspelled", 1), false},
		{"trailing content", string(valid) + "{}", false},
		{"over size", strings.Repeat(" ", 4<<20) + string(valid), false},
		{"duplicate tenant", string(valid), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "tests.json")
			require.NoError(t, os.WriteFile(file, []byte(tc.data), 0o600))
			files := []scenario.Fixture{{Tenant: "default", File: file}}
			if tc.duplicate {
				files = append(files, files[0])
			}
			gate, err := scenario.LoadGate(files)
			require.Error(t, err)
			require.Nil(t, gate)
		})
	}
}
