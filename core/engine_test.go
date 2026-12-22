package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core/abac"
)

func TestEngine_CheckAndBatch(t *testing.T) {
	t.Parallel()

	eng, err := NewEngine()
	require.NoError(t, err)

	require.NoError(t, eng.RBAC().AddRoleForUser("acme", "alice", "editor"))
	require.NoError(t, eng.RBAC().AddPolicy("acme", "editor", "document", "read"))
	require.NoError(t, eng.RBAC().AddPolicy("acme", "editor", "document", "write"))
	require.NoError(t, eng.ABAC().AddPolicy(abac.Policy{
		ID:         "deny-frozen-doc",
		Tenant:     "acme",
		Resource:   "document",
		Action:     "write",
		Effect:     abac.EffectDeny,
		Expression: `has(resource.frozen) && resource.frozen == true`,
		Priority:   1,
	}))
	require.NoError(t, eng.ABAC().AddPolicy(abac.Policy{
		ID:         "allow-owner-delete",
		Tenant:     "acme",
		Resource:   "document",
		Action:     "delete",
		Effect:     abac.EffectAllow,
		Expression: `has(resource.owner) && resource.owner == subject.id`,
		Priority:   5,
	}))

	tests := []struct {
		name       string
		req        Request
		wantAllow  bool
		wantEffect Effect
		wantPolicy string
		wantReason string
	}{
		{
			name:       "rbac allows read",
			req:        Request{TenantID: "acme", Subject: "alice", Resource: "document", Action: "read"},
			wantAllow:  true,
			wantEffect: EffectAllow,
			wantReason: "rbac allow",
		},
		{
			name: "abac deny overrides rbac allow",
			req: Request{
				TenantID:      "acme",
				Subject:       "alice",
				Resource:      "document",
				Action:        "write",
				ResourceAttrs: map[string]any{"frozen": true},
			},
			wantAllow:  false,
			wantEffect: EffectDeny,
			wantPolicy: "deny-frozen-doc",
			wantReason: "abac explicit deny",
		},
		{
			name: "abac allow grants owner delete without rbac grant",
			req: Request{
				TenantID:      "acme",
				Subject:       "bob",
				Resource:      "document",
				Action:        "delete",
				ResourceAttrs: map[string]any{"owner": "bob"},
			},
			wantAllow:  true,
			wantEffect: EffectAllow,
			wantPolicy: "allow-owner-delete",
			wantReason: "abac allow",
		},
		{
			name:       "default deny when no policy matches",
			req:        Request{TenantID: "acme", Subject: "bob", Resource: "document", Action: "read"},
			wantAllow:  false,
			wantEffect: EffectDeny,
			wantReason: "default deny",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d, checkErr := eng.Check(context.Background(), tt.req)
			require.NoError(t, checkErr)
			require.Equal(t, tt.wantAllow, d.Allowed)
			require.Equal(t, tt.wantEffect, d.Effect)
			require.Equal(t, tt.wantPolicy, d.MatchedPolicyID)
			require.Equal(t, tt.wantReason, d.Reason)
		})
	}

	batch, err := eng.BatchCheck(context.Background(), []Request{
		{TenantID: "acme", Subject: "alice", Resource: "document", Action: "read"},
		{TenantID: "acme", Subject: "bob", Resource: "document", Action: "read"},
	})
	require.NoError(t, err)
	require.Len(t, batch, 2)
	require.True(t, batch[0].Allowed)
	require.False(t, batch[1].Allowed)

	matched, err := eng.Simulate(context.Background(), `env.ip == "10.0.0.1"`, Request{
		ContextAttrs: map[string]any{"ip": "10.0.0.1"},
	})
	require.NoError(t, err)
	require.True(t, matched)
}
