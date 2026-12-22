package abac

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEvaluator(t *testing.T) {
	t.Parallel()

	eval, err := NewEvaluator()
	require.NoError(t, err)

	tests := []struct {
		name    string
		expr    string
		input   Input
		want    bool
		wantErr string
	}{
		{
			name: "owner match evaluates true",
			expr: `resource.owner_id == subject.id && action == "edit"`,
			input: Input{
				SubjectID:     "u1",
				Action:        "edit",
				ResourceAttrs: map[string]any{"owner_id": "u1"},
			},
			want: true,
		},
		{
			name: "non-owner evaluates false",
			expr: `resource.owner_id == subject.id`,
			input: Input{
				SubjectID:     "u2",
				ResourceAttrs: map[string]any{"owner_id": "u1"},
			},
			want: false,
		},
		{
			name:    "non-bool output rejected at compile time",
			expr:    `subject.id`,
			wantErr: "must return bool",
		},
		{
			name:    "empty expression rejected",
			expr:    "   ",
			wantErr: "empty",
		},
		{
			name:    "invalid syntax rejected",
			expr:    `subject.id ===`,
			wantErr: "compile expression",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := eval.Eval(context.Background(), tt.expr, tt.input)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestEngine_DenyOverridesAllow(t *testing.T) {
	t.Parallel()

	eng, err := NewEngine()
	require.NoError(t, err)

	require.NoError(t, eng.AddPolicy(Policy{
		ID:         "allow-owner",
		Tenant:     "t1",
		Resource:   "doc",
		Action:     "write",
		Effect:     EffectAllow,
		Expression: `has(resource.owner_id) && resource.owner_id == subject.id`,
		Priority:   10,
	}))
	require.NoError(t, eng.AddPolicy(Policy{
		ID:         "deny-archived",
		Tenant:     "t1",
		Resource:   "doc",
		Action:     "*",
		Effect:     EffectDeny,
		Expression: `has(resource.status) && resource.status == "archived"`,
		Priority:   20,
	}))

	res, err := eng.Evaluate(context.Background(), Input{
		Tenant:        "t1",
		SubjectID:     "u1",
		ResourceID:    "doc",
		Action:        "write",
		ResourceAttrs: map[string]any{"owner_id": "u1", "status": "active"},
	})
	require.NoError(t, err)
	require.True(t, res.Matched)
	require.True(t, res.Allowed)
	require.Equal(t, "allow-owner", res.MatchedPolicyID)

	res, err = eng.Evaluate(context.Background(), Input{
		Tenant:        "t1",
		SubjectID:     "u1",
		ResourceID:    "doc",
		Action:        "write",
		ResourceAttrs: map[string]any{"owner_id": "u1", "status": "archived"},
	})
	require.NoError(t, err)
	require.True(t, res.Matched)
	require.False(t, res.Allowed)
	require.Equal(t, EffectDeny, res.Effect)
	require.Equal(t, "deny-archived", res.MatchedPolicyID)
}

func TestConcurrentPolicyPublication(t *testing.T) {
	t.Parallel()
	e, err := NewEngine()
	require.NoError(t, err)
	grant := Policy{ID: "grant", Effect: EffectAllow, Expression: "true", Priority: 50}
	require.NoError(t, e.AddPolicy(grant))
	done := make(chan error, 1)
	go func() {
		for range 50 {
			if writeErr := e.AddPolicy(Policy{ID: "early", Effect: EffectDeny, Expression: "false"}); writeErr != nil {
				done <- writeErr
				return
			}
			if writeErr := e.ReplacePolicies([]Policy{grant}); writeErr != nil {
				done <- writeErr
				return
			}
		}
		done <- nil
	}()
	for range 300 {
		res, readErr := e.Evaluate(t.Context(), Input{})
		require.NoError(t, readErr)
		require.True(t, res.Allowed)
	}
	require.NoError(t, <-done)
}
