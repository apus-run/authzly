package core_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/core/policy"
)

func TestExplicitDenyAcrossModels(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                    string
		deny, override, allowed bool
		reason                  string
	}{
		{"no role match", false, false, true, "abac allow"},
		{"inherited wildcard deny", true, false, false, "rbac explicit deny"},
		{"direct allow still overrides role", true, true, true, "abac allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, err := core.NewEngine()
			require.NoError(t, err)
			require.NoError(t, e.RBAC().AddRoleForUser("t", "sam", "staff"))
			require.NoError(t, e.RBAC().AddRoleInheritance("t", "staff", "reader"))
			if tc.deny {
				require.NoError(t, e.RBAC().AddPolicy("t", "staff", "doc", "edit"))
				require.NoError(t, e.RBAC().AddDenyPolicy("t", "reader", "*", "edit"))
			}
			if tc.override {
				e.RBAC().AddSubjectOverride("t", "sam", "doc", "edit", true)
			}
			require.NoError(t, e.ABAC().AddPolicy(abac.Policy{ID: "owner", Tenant: "t", Resource: "doc", Action: "edit", Effect: abac.EffectAllow, Expression: "resource.owner == subject.id"}))
			req := core.Request{TenantID: "t", Subject: "sam", Resource: "doc", Action: "edit", ResourceAttrs: map[string]any{"owner": "sam"}}
			d, err := e.Check(t.Context(), req)
			require.NoError(t, err)
			require.Equal(t, tc.allowed, d.Allowed)
			require.Equal(t, tc.reason, d.Reason)
			batch, err := e.BatchCheck(t.Context(), []core.Request{req})
			require.NoError(t, err)
			require.Equal(t, d, batch[0])
		})
	}
}

func editorSet() policy.Set {
	return policy.Set{
		Resources: []policy.ResourceType{{
			Kind: "cms.article", Actions: []string{"edit", "read"},
			ResourceSchema: policy.Schema{"owner": {Type: "string", Source: "managed", Required: true}, "status": {Type: "string", Enum: []string{"draft", "published"}}},
		}},
		Policies: []policy.Policy{{
			ID: "draft", Enabled: true, Effect: policy.Allow,
			Subjects:  []policy.Selector{{Kind: "role", ID: "editor"}},
			Resources: []policy.Selector{{Kind: "cms.article", ID: "*"}}, Actions: []string{"edit"},
			Condition: `subject.id == resource.owner && resource.status == "draft" && subject.kind == "user" && resource.kind == "cms.article"`,
		}},
	}
}

func TestTypedChecks(t *testing.T) {
	t.Parallel()
	e, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, e.RBAC().AddRoleForUser("t", "user:alice", "role:manager"))
	require.NoError(t, e.RBAC().AddRoleInheritance("t", "role:manager", "role:editor"))
	require.NoError(t, e.RBAC().AddPolicy("t", "role:manager", "*", "*"))
	set := editorSet()
	require.NoError(t, e.ReplacePolicySet("t", set))
	set.Policies[0].Enabled = false
	set.Resources[0].Actions[0] = "mutated"
	for _, tc := range []struct {
		name, tenant, kind, user, owner, state, action string
		allow, invalid                                 bool
	}{
		{"role and condition", "t", "user", "alice", "alice", "draft", "edit", true, false},
		{"wrong kind", "t", "service", "alice", "alice", "draft", "edit", false, false},
		{"no role", "t", "user", "bob", "bob", "draft", "edit", false, false},
		{"non owner", "t", "user", "alice", "bob", "draft", "edit", false, false},
		{"failed condition", "t", "user", "alice", "alice", "published", "edit", false, false},
		{"legacy wildcard cannot grant", "t", "user", "alice", "alice", "draft", "read", false, false},
		{"unknown action", "t", "user", "alice", "alice", "draft", "publish", false, true},
		{"unknown tenant", "other", "user", "alice", "alice", "draft", "edit", false, true},
		{"partial kinds", "t", "", "alice", "alice", "draft", "edit", false, true},
		{"enum", "t", "user", "alice", "alice", "invalid", "edit", false, true},
		{"missing managed", "t", "user", "alice", "", "draft", "edit", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := core.NewRequest(tc.tenant, core.Subject{Kind: tc.kind, ID: tc.user, Attributes: map[string]any{"roles": []string{"editor"}, "id": "forged"}},
				core.Resource{Kind: "cms.article", ID: "42", Attributes: map[string]any{"owner": "alice", "status": tc.state}}, tc.action)
			if tc.owner != "" {
				req = req.WithManagedAttributes(nil, map[string]any{"owner": tc.owner})
			}
			req.Explain = true
			d, checkErr := e.Check(t.Context(), req)
			require.Equal(t, tc.allow, d.Allowed)
			if tc.invalid {
				require.ErrorIs(t, checkErr, core.ErrInvalidInput)
			} else {
				require.NoError(t, checkErr)
			}
			if tc.allow {
				require.Equal(t, "draft", d.MatchedPolicyID)
				require.NotEmpty(t, d.Trace)
			}
			require.Equal(t, "forged", req.SubjectAttrs["id"])
		})
	}
}

func TestTypedDenyAndStrictMode(t *testing.T) {
	t.Parallel()
	e, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, e.RBAC().AddRoleForUser("t", "user:a", "editor"))
	req := core.NewRequest("t", core.Subject{Kind: "user", ID: "a"}, core.Resource{Kind: "cms.article", ID: "42", Attributes: map[string]any{"status": "draft"}}, "edit").WithManagedAttributes(nil, map[string]any{"owner": "a"})
	set := editorSet()
	block := policy.Policy{ID: "block", Effect: policy.Deny, Enabled: true, Priority: 10, Actions: []string{"*"}, Subjects: []policy.Selector{{Kind: "user", ID: "*"}}, Resources: []policy.Selector{{Kind: "cms.article", ID: "42"}}}
	set.Policies = append(set.Policies, block)
	require.NoError(t, e.ReplacePolicySet("t", set))
	d, err := e.Check(t.Context(), req)
	require.NoError(t, err)
	require.False(t, d.Allowed)
	require.Equal(t, "block", d.MatchedPolicyID)
	past := time.Now().Add(-time.Hour)
	set.Policies[1].ExpiresAt = &past
	require.NoError(t, e.ReplacePolicySet("t", set))
	d, err = e.Check(t.Context(), req)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	e.SetDecisionMode(core.DecisionModeRBACThenABAC)
	d, err = e.Check(t.Context(), req)
	require.NoError(t, err)
	require.False(t, d.Allowed)
	require.NoError(t, e.RBAC().AddPolicy("t", "editor", "cms.article:42", "edit"))
	d, err = e.Check(t.Context(), req)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	require.NoError(t, e.ABAC().AddPolicy(abac.Policy{ID: "legacy", Tenant: "t", Resource: "cms.article:42", Action: "edit", Effect: abac.EffectDeny, Expression: "true"}))
	d, err = e.Check(t.Context(), req)
	require.NoError(t, err)
	require.False(t, d.Allowed)
	require.Equal(t, "legacy", d.MatchedPolicyID)
}

func TestTypedEvaluationErrorDeniesEarlierAllow(t *testing.T) {
	t.Parallel()
	e, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, e.RBAC().AddRoleForUser("t", "user:a", "editor"))
	req := core.NewRequest("t", core.Subject{Kind: "user", ID: "a"}, core.Resource{Kind: "cms.article", ID: "42"}, "edit").WithManagedAttributes(nil, map[string]any{"owner": "a"})
	set := editorSet()
	set.Policies[0].Condition = "true"
	block := set.Policies[0]
	block.ID, block.Effect, block.Priority, block.Condition = "deny", policy.Deny, 10, `resource.status == "published"`
	set.Policies = append(set.Policies, block)
	require.NoError(t, e.ReplacePolicySet("t", set))
	d, err := e.Check(t.Context(), req)
	require.Error(t, err)
	require.False(t, d.Allowed)
	require.Equal(t, core.EffectDeny, d.Effect)
	results, err := e.BatchCheck(t.Context(), []core.Request{req})
	require.Error(t, err)
	require.Nil(t, results)
}
