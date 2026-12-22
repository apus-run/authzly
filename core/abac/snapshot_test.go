package abac

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompiledSnapshotIsolation(t *testing.T) {
	e, err := NewEngine()
	require.NoError(t, err)
	rules := []Policy{
		{ID: "deny", Priority: 3, Expression: "true", Effect: EffectDeny, Resource: "doc", Tenant: "t"},
		{ID: "allow", Priority: 1, Expression: " true ", Effect: EffectAllow, Action: "read"},
		{ID: "miss", Priority: 2, Expression: "false", Effect: EffectDeny, Tenant: "*", Resource: "*", Action: "*"},
		{ID: "skip", Expression: "subject.missing == 1", Effect: EffectDeny, Tenant: "other"},
	}
	require.NoError(t, e.ReplacePolicies(rules))
	old := e.Snapshot()
	require.Same(t, old.rules[1].program, old.rules[3].program)
	rules[0].Expression = "1"
	require.Error(t, e.ReplacePolicies(rules))
	require.Same(t, old, e.Snapshot())
	require.NoError(t, e.ReplacePolicies(nil))
	in := Input{Tenant: "t", ResourceID: "doc", Action: "read"}
	result, err := old.Evaluate(t.Context(), in)
	require.NoError(t, err)
	require.Equal(t, Result{Matched: true, Effect: EffectDeny, MatchedPolicyID: "deny", EvaluatedRules: 3}, result)
	require.Empty(t, e.eval.cache)
	require.False(t, e.HasMatchingPolicies("t", "doc", "read"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = old.Evaluate(ctx, in)
	require.ErrorIs(t, err, context.Canceled)
}

func TestIndexedOrderRetainsEvaluationErrors(t *testing.T) {
	e, err := NewEngine()
	require.NoError(t, err)
	for _, p := range []Policy{
		{ID: "c", Tenant: "t", Expression: "true", Effect: EffectDeny},
		{ID: "b", Resource: "*", Expression: "resource.missing == 1", Effect: EffectAllow},
		{ID: "a", Action: "read", Expression: "true", Effect: EffectAllow},
	} {
		require.NoError(t, e.AddPolicy(p))
	}
	got, err := e.Evaluate(t.Context(), Input{Tenant: "t", Action: "read"})
	require.ErrorContains(t, err, "policy b")
	require.False(t, got.Allowed)
	require.Equal(t, 2, got.EvaluatedRules)
}
