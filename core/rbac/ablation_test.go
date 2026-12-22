package rbac

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// Without the role graph, the direct read allow survives an inherited deny.
// This counterexample rules out a direct-only lookup as a replacement.
func TestRoleGraphAblation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		graph      bool
		read, edit Verdict
	}{
		{"with role graph", true, Deny, Allow},
		{"direct grants only", false, Allow, NotApplicable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, err := NewEnforcer()
			require.NoError(t, err)
			require.NoError(t, e.AddPolicy("t", "alice", "doc", "read"))
			require.NoError(t, e.AddPolicy("t", "role:staff", "doc", "edit"))
			require.NoError(t, e.AddDenyPolicy("t", "role:staff", "*", "read"))
			if tc.graph {
				require.NoError(t, e.AddRoleForUser("t", "alice", "role:editor"))
				require.NoError(t, e.AddRoleInheritance("t", "role:editor", "role:staff"))
			}
			for action, want := range map[string]Verdict{"read": tc.read, "edit": tc.edit} {
				got, evalErr := e.Evaluate("t", "alice", "doc", action)
				require.NoError(t, evalErr)
				require.Equal(t, want, got, action)
			}
		})
	}
}

// Compare the same Casbin model and role graph with and without our scope index.
// Subject overrides are outside model.conf and deliberately excluded.
func BenchmarkRoleIndex(b *testing.B) {
	e, err := NewEnforcer()
	require.NoError(b, err)
	require.NoError(b, e.AddRoleForUser("t", "alice", "role:editor"))
	require.NoError(b, e.AddRoleInheritance("t", "role:editor", "role:staff"))
	for i := range 999 {
		require.NoError(b, e.AddPolicy("t", "role:staff", strconv.Itoa(i), "read"))
	}
	require.NoError(b, e.AddPolicy("t", "role:staff", "doc", "*"))
	b.Run("indexed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if v, evalErr := e.Evaluate("t", "alice", "doc", "read"); evalErr != nil || v != Allow {
				b.Fatalf("verdict %v, error %v", v, evalErr)
			}
		}
	})
	b.Run("model", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if ok, evalErr := e.enforcer.Enforce("alice", "t", "doc", "read"); evalErr != nil || !ok {
				b.Fatalf("allowed %v, error %v", ok, evalErr)
			}
		}
	})
}
