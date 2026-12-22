package rbac

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIndexedVerdictMatchesCasbin(t *testing.T) {
	e, err := NewEnforcer()
	require.NoError(t, err)
	require.NoError(t, e.AddRoleForUser("t", "alice", "r0"))
	for i := range 14 {
		require.NoError(t, e.AddRoleInheritance("t", fmt.Sprint("r", i), fmt.Sprint("r", i+1)))
	}
	require.NoError(t, e.AddPolicy("t", "r1", "doc", "*"))
	require.NoError(t, e.AddPolicy("t", "r1", "doc", "*"))
	require.NoError(t, e.AddDenyPolicy("t", "r0", "*", "delete"))
	require.NoError(t, e.AddPolicy("t", "r14", "deep", "read"))
	require.NoError(t, e.AddPolicy("other", "bob", "*", "*"))
	require.NoError(t, e.AddDenyPolicy("other", "bob", "doc", "read"))
	for _, tenant := range []string{"t", "other", "absent"} {
		for _, sub := range []string{"alice", "bob", "r1", "r14", "absent"} {
			for _, res := range []string{"doc", "deep", "*"} {
				for _, act := range []string{"read", "delete", "*"} {
					allowed, hit, err := e.enforcer.EnforceEx(sub, tenant, res, act)
					require.NoError(t, err)
					want := NotApplicable
					if allowed {
						want = Allow
					} else if len(hit) == 5 && hit[4] == "deny" {
						want = Deny
					}
					got, err := e.Evaluate(tenant, sub, res, act)
					require.NoError(t, err)
					require.Equal(t, want, got, "%s %s %s %s", tenant, sub, res, act)
					explained, _, explainErr := e.Explain(tenant, sub, res, act)
					require.NoError(t, explainErr)
					require.Equal(t, got, explained)
				}
			}
		}
	}
}
