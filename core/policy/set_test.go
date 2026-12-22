package policy_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core/policy"
)

func TestSchemaSources(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                     string
		field                    policy.Field
		pushed, pulled, expected any
		invalid                  bool
	}{
		{"stored wins", policy.Field{Type: "string"}, "new", "old", "old", false},
		{"opt in override", policy.Field{Type: "string", Overridable: true}, "new", "old", "new", false},
		{"managed only", policy.Field{Type: "string", Source: "managed", Required: true}, "new", nil, nil, true},
		{"request only", policy.Field{Type: "bool", Source: "request"}, false, true, false, false},
		{"integer wire", policy.Field{Type: "int"}, 3.0, nil, int64(3), false},
		{"fractional", policy.Field{Type: "int"}, 3.2, nil, nil, true},
		{"number", policy.Field{Type: "number"}, 7, nil, float64(7), false},
		{"unknown enum", policy.Field{Type: "string", Enum: []string{"draft"}}, "other", nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			schema := policy.Schema{"field": tc.field}
			pull := map[string]any{}
			if tc.pulled != nil {
				pull["field"] = tc.pulled
			}
			got, err := schema.Resolve("resource", map[string]any{"field": tc.pushed}, pull)
			if tc.invalid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expected, got["field"])
		})
	}
}

func TestRejectInvalidSet(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*policy.Set)
	}{
		{"duplicate type", func(s *policy.Set) { s.Resources = append(s.Resources, s.Resources[0]) }},
		{"duplicate policy", func(s *policy.Set) { s.Policies = append(s.Policies, s.Policies[0]) }},
		{"unknown action", func(s *policy.Set) { s.Policies[0].Actions = []string{"write"} }},
		{"unknown kind", func(s *policy.Set) { s.Policies[0].Resources[0].Kind = "other" }},
		{"missing subjects", func(s *policy.Set) { s.Policies[0].Subjects = nil }},
		{"invalid effect", func(s *policy.Set) { s.Policies[0].Effect = "maybe" }},
		{"reserved role", func(s *policy.Set) { s.Resources[0].SubjectSchema = policy.Schema{"roles": {Type: "string"}} }},
		{"invalid source", func(s *policy.Set) {
			s.Resources[0].EnvSchema = policy.Schema{"region": {Type: "string", Source: "managed"}}
		}},
		{"invalid type", func(s *policy.Set) { s.Resources[0].ResourceSchema = policy.Schema{"owner": {Type: "invalid"}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			set := policy.Set{
				Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}},
				Policies:  []policy.Policy{{ID: "p", Subjects: []policy.Selector{{Kind: "user", ID: "*"}}, Resources: []policy.Selector{{Kind: "doc", ID: "*"}}, Actions: []string{"read"}, Effect: policy.Allow}},
			}
			tc.change(&set)
			require.Error(t, set.Validate(nil))
		})
	}
}

func TestValidityBounds(t *testing.T) {
	t.Parallel()
	start := time.Unix(100, 0)
	end := start.Add(time.Minute)
	s := policy.Selector{Kind: "user", ID: "a"}
	r := policy.Selector{Kind: "doc", ID: "1"}
	p := policy.Policy{Enabled: true, ValidFrom: &start, ExpiresAt: &end, Subjects: []policy.Selector{s}, Resources: []policy.Selector{r}, Actions: []string{"read"}}
	require.False(t, p.Matches(start.Add(-time.Nanosecond), s, r, "read", nil))
	require.True(t, p.Matches(start, s, r, "read", nil))
	require.False(t, p.Matches(end, s, r, "read", nil))
}

func TestCloneCompatibility(t *testing.T) {
	t.Parallel()
	stamp := time.Now()
	original := policy.Set{
		Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}, SubjectSchema: policy.Schema{"tag": {Type: "string", Enum: []string{"old"}}}}},
		Policies: []policy.Policy{
			{ID: "direct", Subjects: []policy.Selector{{Kind: "user", ID: "a"}}, Resources: []policy.Selector{{Kind: "doc", ID: "42"}}, Actions: []string{"read"}},
			{ID: "dated", ValidFrom: &stamp, ExpiresAt: &stamp},
			{ID: "invalid\xff"},
			{ID: "empty", Subjects: []policy.Selector{}, Actions: []string{}},
		},
	}
	raw, err := json.Marshal(original)
	require.NoError(t, err)
	var want policy.Set
	require.NoError(t, json.Unmarshal(raw, &want))
	got, err := original.Clone()
	require.NoError(t, err)
	original.Resources[0].Actions[0] = "edit"
	original.Resources[0].SubjectSchema["tag"].Enum[0] = "new"
	original.Policies[0].Subjects[0].ID = "b"
	original.Policies[0].Resources[0].ID = "other"
	original.Policies[0].Actions[0] = "edit"
	stamp = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, want, got)
	_, err = original.Clone()
	require.Error(t, err)
}
