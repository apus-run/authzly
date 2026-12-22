package core_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
)

// Explain walks the complete scope. Compare both paths including first ID,
// evaluation count and fail-closed errors, even at run boundaries.
func comparePaths(t *testing.T, e *core.Engine, req core.Request) core.Decision {
	t.Helper()
	got, err := e.Check(t.Context(), req)
	req.Explain = true
	full, fullErr := e.Check(t.Context(), req)
	if fullErr != nil {
		require.EqualError(t, err, fullErr.Error())
	} else {
		require.NoError(t, err)
	}
	full.Trace = nil
	full.Sources = nil
	require.Equal(t, full, got)
	return got
}

func TestWildcardRuns(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"allow", "deny", "error", "time", "different-kind", "disabled"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, err := core.NewEngine()
			require.NoError(t, err)
			set, req := wildcardSet(601, "all")
			for i := range set.Policies {
				set.Policies[i].Priority = int32(i)
			}
			mid := &set.Policies[300]
			want, count := true, 602
			switch name {
			case "deny":
				mid.Effect = policy.Deny
				want, count = false, 302
			case "error":
				mid.Condition = "resource.missing == 1"
				want, count = false, 302
			case "time":
				end := time.Unix(0, 0)
				mid.ExpiresAt = &end
				count--
			case "different-kind":
				mid.Subjects[0].Kind = "service"
				count--
			case "disabled":
				mid.Enabled = false
				count--
			}
			require.NoError(t, e.ReplacePolicySet("t", set))
			got := comparePaths(t, e, req)
			require.Equal(t, want, got.Allowed)
			require.Equal(t, count, got.EvaluatedRules)
			if want {
				require.Equal(t, "0", got.MatchedPolicyID)
			}
		})
	}
}

func TestWildcardRoleAndMixed(t *testing.T) {
	t.Parallel()
	for _, memberships := range []int{0, 1, 7, 9, 32} {
		t.Run(strconv.Itoa(memberships), func(t *testing.T) {
			t.Parallel()
			e, err := core.NewEngine()
			require.NoError(t, err)
			set, req := wildcardSet(300, "role")
			for i := range memberships {
				require.NoError(t, e.RBAC().AddRoleForUser("t", req.SubjectKey(), policy.RoleKey(strconv.Itoa(i))))
			}
			direct := policy.Selector{Kind: "user", ID: "alice"}
			set.Policies[0].Subjects = append(set.Policies[0].Subjects, direct, direct)
			set.Policies[298].Subjects = []policy.Selector{{Kind: "role", ID: "*"}}
			set.Policies[299].Subjects = append(set.Policies[299].Subjects, make([]policy.Selector, 9)...)
			for i := 1; i < len(set.Policies[299].Subjects); i++ {
				set.Policies[299].Subjects[i] = direct
			}
			if memberships > 0 {
				last := &set.Policies[memberships-1]
				last.Effect = policy.Deny
				last.Priority = 1
			}
			require.NoError(t, e.ReplacePolicySet("t", set))
			got := comparePaths(t, e, req)
			require.Equal(t, memberships == 0, got.Allowed)
			if memberships == 0 {
				require.Equal(t, 3, got.EvaluatedRules)
			} else {
				require.Equal(t, memberships+3, got.EvaluatedRules)
			}
		})
	}
}
