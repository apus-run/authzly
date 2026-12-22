package core

import (
	"strconv"
	"strings"
	"testing"

	"github.com/apus-run/authzly/core/policy"
	"github.com/stretchr/testify/require"
)

func TestTypedIndexOverlapAndFanout(t *testing.T) {
	e, err := NewEngine()
	require.NoError(t, err)
	rule := policy.Policy{ID: "one", Effect: policy.Allow, Enabled: true, Condition: "true", Actions: []string{"read", "*"}, Resources: []policy.Selector{{Kind: "doc", ID: "*"}, {Kind: "doc", ID: "1"}}, Subjects: []policy.Selector{{Kind: "user", ID: "*"}}}
	other := rule
	other.ID = "two"
	other.Actions = []string{"write"}
	other.Resources = make([]policy.Selector, maxRuleFanout+1)
	for i := range other.Resources {
		other.Resources[i] = policy.Selector{Kind: "doc", ID: "1"}
	}
	other.Effect = policy.Deny
	set := policy.Set{Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read", "write"}}}, Policies: []policy.Policy{rule, other}}
	require.NoError(t, e.ReplacePolicySet("t", set))
	snap := e.policySet("t")
	require.Same(t, snap.programs[0], snap.programs[1])
	set.Policies[0].Resources[0].Kind = "bad"
	set.Policies[0].Resources[1].ID = "2"
	require.Error(t, e.ReplacePolicySet("t", set))
	require.Same(t, snap, e.policySet("t"))
	req := NewRequest("t", Subject{Kind: "user", ID: "a"}, Resource{Kind: "doc", ID: "1"}, "read")
	req.Explain = true
	d, err := e.Check(t.Context(), req)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	require.Equal(t, 2, d.EvaluatedRules)
	require.Equal(t, 1, strings.Count(strings.Join(d.Trace, " "), "policy=one"))
	req.Action = "write"
	d, err = e.Check(t.Context(), req)
	require.NoError(t, err)
	require.False(t, d.Allowed)
	require.Equal(t, "two", d.MatchedPolicyID)
	require.Equal(t, 3, d.EvaluatedRules)
}

// Adding unrelated subjects triggers the alternate lookup without changing
// any eligible rule. Compare full explanations, including skipped role grants.
func TestHotScopeEquivalence(t *testing.T) {
	t.Parallel()
	rule := func(id, kind, user, effect string) policy.Policy {
		return policy.Policy{ID: id, Enabled: true, Effect: effect, Actions: []string{"read"}, Subjects: []policy.Selector{{Kind: kind, ID: user}}, Resources: []policy.Selector{{Kind: "doc", ID: "42"}}}
	}
	set := policy.Set{
		Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read", "edit"}}},
		Policies: []policy.Policy{
			rule("a", "user", "alice", "allow"),
			rule("b", "role", "absent", "deny"),
			rule("c", "user", "*", "allow"),
			rule("d", "role", "reader", "deny"),
			rule("e", "service", "alice", "deny"),
			rule("f", "user", "error", "allow"),
			rule("g", "user", "alice", "deny"),
			rule("h", "user", "alice", "deny"),
		},
	}
	set.Policies[2].Resources = append(set.Policies[2].Resources, policy.Selector{Kind: "doc", ID: "*"})
	set.Policies[2].Actions = []string{"read", "*"}
	set.Policies[4].Subjects = append(set.Policies[4].Subjects, policy.Selector{Kind: "user", ID: "bob"})
	set.Policies[5].Condition = "resource.missing == 1"
	set.Policies[6].Resources[0].ID = "other"
	set.Policies[7].Enabled = false
	build := func() *Engine {
		t.Helper()
		e, err := NewEngine()
		require.NoError(t, err)
		require.NoError(t, e.RBAC().AddRoleForUser("t", "user:staff", "role:reader"))
		require.NoError(t, e.ReplacePolicySet("t", set))
		return e
	}
	small := build()
	require.Nil(t, small.policySet("t").subjects)
	for i := range hotScopeSize {
		id := strconv.Itoa(i)
		set.Policies = append(set.Policies, rule(id, "user", id, "deny"))
	}
	large := build()
	require.NotNil(t, large.policySet("t").subjects)
	for _, tc := range []struct {
		kind, user     string
		allow, evalErr bool
	}{
		{"user", "alice", true, false},
		{"service", "alice", false, false},
		{"user", "bob", false, false},
		{"user", "staff", false, false},
		{"service", "unknown", false, false},
		{"user", "error", false, true},
	} {
		t.Run(tc.kind+"-"+tc.user, func(t *testing.T) {
			t.Parallel()
			req := NewRequest("t", Subject{Kind: tc.kind, ID: tc.user}, Resource{Kind: "doc", ID: "42"}, "read")
			req.Explain = true
			want, smallErr := small.Check(t.Context(), req)
			require.Equal(t, tc.allow, want.Allowed)
			require.Equal(t, tc.evalErr, smallErr != nil)
			got, largeErr := large.Check(t.Context(), req)
			require.Equal(t, tc.evalErr, largeErr != nil)
			require.Equal(t, want, got)
		})
	}
}
