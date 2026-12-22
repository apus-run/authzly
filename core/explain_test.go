package core_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/core/policy"
)

func explainEngine(tb testing.TB, n int) *core.Engine {
	tb.Helper()
	e, err := core.NewEngine()
	require.NoError(tb, err)
	rules := make([]abac.Policy, n)
	for i := range rules {
		rules[i] = abac.Policy{ID: fmt.Sprintf("rule-%04d", i), Effect: abac.EffectAllow, Expression: "subject.team == 'red'"}
	}
	rules[n-1].Effect = abac.EffectDeny
	rules[n-1].Expression = "true"
	require.NoError(tb, e.ABAC().ReplacePolicies(rules))
	return e
}

func TestBoundedExplain(t *testing.T) {
	e := explainEngine(t, 100)
	req := core.Request{Subject: "a", Resource: "d", Action: "read", SubjectAttrs: map[string]any{"team": "private-value"}}
	plain, err := e.Check(t.Context(), req)
	require.NoError(t, err)
	require.Empty(t, plain.Trace)
	req.Explain = true
	d, err := e.Check(t.Context(), req)
	require.NoError(t, err)
	require.LessOrEqual(t, len(d.Trace), 66)
	trace := strings.Join(d.Trace, " ")
	require.Contains(t, trace, "condition=false")
	require.Contains(t, trace, "omitted")
	require.Contains(t, trace, "rule-0099")
	require.NotContains(t, trace, "private-value")
	require.NotContains(t, trace, "subject.team")
	require.Empty(t, plain.Sources)
	raw, err := json.Marshal(plain)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "Sources")
	require.Len(t, d.Sources, 18)
	require.Equal(t, "omitted", d.Sources[16].Outcome)
	require.Equal(t, "rule-0099", d.Sources[17].PolicyID)
	require.Equal(t, "deny", d.Sources[17].Effect)
	d.Trace = nil
	d.Sources = nil
	require.Equal(t, plain, d)
	require.False(t, d.Allowed)
	require.Equal(t, 101, d.EvaluatedRules)
}

func BenchmarkExplain(b *testing.B) {
	for _, explain := range []bool{false, true} {
		b.Run(fmt.Sprintf("enabled=%t", explain), func(b *testing.B) {
			e := explainEngine(b, 10)
			req := core.Request{Subject: "a", Resource: "doc", Action: "read", SubjectAttrs: map[string]any{"team": "blue"}, Explain: explain}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				d, err := e.Check(ctx, req)
				if err != nil || d.Allowed || d.EvaluatedRules != 11 {
					b.Fatal(d, err)
				}
			}
		})
	}
}

func TestExplainWinningGrant(t *testing.T) {
	e, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, e.RBAC().AddRoleForUser("t", "a", "role:editor"))
	require.NoError(t, e.RBAC().AddRoleInheritance("t", "role:editor", "role:writer"))
	require.NoError(t, e.RBAC().AddPolicy("t", "role:writer", "*", "write"))
	req := core.Request{TenantID: "t", Subject: "a", Action: "write", Resource: "d", Explain: true}
	d, err := e.Check(t.Context(), req)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	require.Contains(t, strings.Join(d.Trace, " "), `inheritance=["role:editor" "role:writer"]`)
	e.RBAC().AddSubjectOverride("t", "a", "d", "*", false)
	d, err = e.Check(t.Context(), req)
	require.NoError(t, err)
	require.False(t, d.Allowed)
	require.Contains(t, strings.Join(d.Trace, " "), "source=override")
	require.Len(t, d.Sources, 1)
	require.Equal(t, "override", d.Sources[0].Kind)
	require.Equal(t, "deny", d.Sources[0].Effect)
}

func TestTypedSourcesPreserveDecision(t *testing.T) {
	t.Parallel()
	e, err := core.NewEngine()
	require.NoError(t, err)
	set := editorSet()
	require.NoError(t, e.ReplacePolicySet("t", set))
	require.NoError(t, e.ReplacePolicySet("other", set))
	require.NoError(t, e.RBAC().AddRoleForUser("t", "user:alice", "role:manager"))
	require.NoError(t, e.RBAC().AddRoleInheritance("t", "role:manager", "role:editor"))
	for _, tc := range []struct {
		tenant, owner, want string
		allowed             bool
		path                []string
	}{
		{"t", "alice", "matched", true, []string{"role:manager", "role:editor"}},
		{"t", "private-owner", "condition_false", false, []string{"role:manager", "role:editor"}},
		{"other", "alice", "missing_role", false, nil},
	} {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			req := core.NewRequest(tc.tenant, core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "cms.article", ID: "42", Attributes: map[string]any{"status": "draft"}}, "edit").WithManagedAttributes(nil, map[string]any{"owner": tc.owner})
			plain, checkErr := e.Check(t.Context(), req)
			require.NoError(t, checkErr)
			req.Explain = true
			d, checkErr := e.Check(t.Context(), req)
			require.NoError(t, checkErr)
			batch, batchErr := e.BatchCheck(t.Context(), []core.Request{req})
			require.NoError(t, batchErr)
			require.Equal(t, d, batch[0])
			require.Equal(t, tc.allowed, d.Allowed)
			require.Len(t, d.Sources, 2)
			step := d.Sources[1]
			require.Equal(t, tc.want, step.Outcome)
			require.Equal(t, "draft", step.PolicyID)
			require.Equal(t, "role:editor", step.Principal)
			require.Equal(t, tc.path, step.RolePath)
			require.NotContains(t, fmt.Sprint(d.Sources), "private-owner")
			d.Sources, d.Trace = nil, nil
			require.Equal(t, plain, d)
		})
	}
}

func TestSourceScopeAndScenarioTime(t *testing.T) {
	t.Parallel()
	e, err := core.NewEngine()
	require.NoError(t, err)
	at := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
	end := at.Add(time.Hour)
	set := editorSet()
	p := &set.Policies[0]
	p.Subjects = []policy.Selector{{Kind: "role", ID: "absent"}, {Kind: "user", ID: "alice"}}
	p.ValidFrom, p.ExpiresAt = &at, &end
	p.Condition = `env.time < timestamp("2021-01-01T01:00:00Z")`
	p.Effect = policy.Deny
	require.NoError(t, e.ReplacePolicySet("t", set))
	req := core.NewRequest("t", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "cms.article", ID: "42"}, "edit").WithManagedAttributes(nil, map[string]any{"owner": "bob"})
	req.Explain = true
	for _, tc := range []struct {
		at               time.Time
		outcome, matched string
	}{
		{at.Add(-time.Nanosecond), "not_yet_valid", ""}, {at, "matched", "draft"}, {end, "expired", ""},
	} {
		d, checkErr := e.CheckScenario(t.Context(), req, tc.at)
		require.NoError(t, checkErr)
		require.False(t, d.Allowed)
		require.Equal(t, tc.matched, d.MatchedPolicyID)
		require.Len(t, d.Sources, 2)
		require.Equal(t, tc.outcome, d.Sources[1].Outcome)
		require.Equal(t, "direct", d.Sources[1].Kind)
		require.Equal(t, "user:alice", d.Sources[1].Principal)
	}
	req.Action = "read"
	d, err := e.Check(t.Context(), req)
	require.NoError(t, err)
	require.Len(t, d.Sources, 1)
	require.Equal(t, "no_match", d.Sources[0].Outcome)
}

func TestExplainRetainsDecidingPolicyAfterLimit(t *testing.T) {
	t.Parallel()
	for _, effect := range []string{policy.Allow, policy.Deny} {
		t.Run(effect, func(t *testing.T) {
			t.Parallel()
			e, err := core.NewEngine()
			require.NoError(t, err)
			set := editorSet()
			template := set.Policies[0]
			set.Policies = nil
			for i := range 25 {
				rule := template
				rule.ID = fmt.Sprintf("rule-%02d", i)
				rule.Condition = ""
				if i < 20 {
					rule.Subjects = []policy.Selector{{Kind: "role", ID: "missing"}}
				}
				if i == 24 {
					rule.Effect = effect
				}
				set.Policies = append(set.Policies, rule)
			}
			require.NoError(t, e.ReplacePolicySet("t", set))
			require.NoError(t, e.RBAC().AddRoleForUser("t", "user:alice", "role:editor"))
			req := core.NewRequest("t", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "cms.article", ID: "42"}, "edit").WithManagedAttributes(nil, map[string]any{"owner": "alice"})
			req.Explain = true
			d, err := e.Check(t.Context(), req)
			require.NoError(t, err)
			require.Equal(t, effect == policy.Allow, d.Allowed)
			require.Len(t, d.Sources, 18)
			require.Equal(t, "omitted", d.Sources[16].Outcome)
			require.Equal(t, d.MatchedPolicyID, d.Sources[17].PolicyID)
			require.Equal(t, effect, d.Sources[17].Effect)
			require.Equal(t, []string{"role:editor"}, d.Sources[17].RolePath)
		})
	}
}

func BenchmarkTypedSources(b *testing.B) {
	for _, explain := range []bool{false, true} {
		b.Run(fmt.Sprintf("enabled=%t", explain), func(b *testing.B) {
			e, err := core.NewEngine()
			require.NoError(b, err)
			require.NoError(b, e.ReplacePolicySet("t", editorSet()))
			require.NoError(b, e.RBAC().AddRoleForUser("t", "user:alice", "role:manager"))
			require.NoError(b, e.RBAC().AddRoleInheritance("t", "role:manager", "role:editor"))
			req := core.NewRequest("t", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "cms.article", ID: "42", Attributes: map[string]any{"status": "draft"}}, "edit").WithManagedAttributes(nil, map[string]any{"owner": "bob"})
			req.Explain = explain
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				d, err := e.Check(ctx, req)
				if err != nil || d.Allowed || (len(d.Sources) == 2) != explain {
					b.Fatal(d, err)
				}
			}
		})
	}
}
