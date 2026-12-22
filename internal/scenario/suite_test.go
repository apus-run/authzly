package scenario_test

import (
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/scenario"
)

func TestValidateSuite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		invalid func(*scenario.Suite)
	}{
		{"missing expectation", func(s *scenario.Suite) { s.Cases[0].Allow = nil }},
		{"blank name", func(s *scenario.Suite) { s.Cases[0].Name = " " }},
		{"partial kinds", func(s *scenario.Suite) { s.Cases[0].Resource.Kind = "" }},
		{"wildcard subject", func(s *scenario.Suite) { s.Cases[0].Subject.ID = "*" }},
		{"reserved subject", func(s *scenario.Suite) { s.Bindings[0].Subject.Kind = "role" }},
		{"wildcard binding", func(s *scenario.Suite) { s.Bindings[0].Subject.ID = "*" }},
		{"wildcard role", func(s *scenario.Suite) { s.Bindings[0].Role = "*" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			user := policy.Selector{Kind: "user", ID: "alice"}
			s := scenario.Suite{
				Bindings: []scenario.Binding{{Subject: user, Role: "reader"}},
				Cases:    []scenario.Case{{Name: "explicitly denied", Subject: user, Resource: policy.Selector{Kind: "doc", ID: "1"}, Action: "read", Allow: new(false)}},
			}
			require.NoError(t, s.Validate())
			tc.invalid(&s)
			require.Error(t, s.Validate())
		})
	}
}

func TestCompareUsesSameTimeAndKeepsFixtureDataPrivate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		user := policy.Selector{Kind: "user", ID: "alice"}
		doc := policy.Selector{Kind: "doc", ID: "1"}
		instant := time.Now().UTC()
		end := instant.Add(time.Nanosecond)
		p := policy.Policy{
			ID: "active", Effect: policy.Allow, Enabled: true,
			Subjects: []policy.Selector{{Kind: "role", ID: "reader"}}, Resources: []policy.Selector{doc}, Actions: []string{"read"},
			ValidFrom: &instant, ExpiresAt: &end, Condition: `env.time == timestamp("` + instant.Format(time.RFC3339Nano) + `") && resource.owner == subject.id`,
		}
		set := policy.Set{Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}, ResourceSchema: policy.Schema{"owner": {Type: "string", Source: "managed", Required: true}}}}, Policies: []policy.Policy{p}}
		s := scenario.Suite{
			Bindings: []scenario.Binding{{Subject: user, Role: "reader"}},
			Cases: []scenario.Case{
				{Name: "active", Subject: user, Resource: doc, Action: "read", Allow: new(true), ManagedResource: map[string]any{"owner": "alice"}},
				{Name: "foreign", Subject: user, Resource: doc, Action: "read", Allow: new(false), ManagedResource: map[string]any{"owner": "private-owner"}},
				{Name: "missing", Subject: user, Resource: doc, Action: "read", Allow: new(false)},
			},
		}
		e, err := core.NewEngine()
		require.NoError(t, err)
		require.NoError(t, e.ReplacePolicySet("t", set))
		report, err := s.Compare(t.Context(), "t", 7, set, e)
		require.NoError(t, err)
		require.Equal(t, instant, report.EvaluatedAt)
		require.Zero(t, report.Changed)
		require.Equal(t, 1, report.Failed)
		require.Equal(t, "allow", report.Results[0].After.Effect)
		require.Equal(t, "deny", report.Results[1].After.Effect)
		require.Equal(t, "error", report.Results[2].After.Effect)
		require.False(t, report.Results[2].Passed)
		data, err := json.Marshal(report)
		require.NoError(t, err)
		require.NotContains(t, string(data), "private-owner")
		require.NotContains(t, string(data), "resource.owner")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = s.Compare(ctx, "t", 7, set, e)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, s.Test(ctx, "t", e), context.Canceled)
	})
}
