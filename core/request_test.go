package core_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
)

func TestRequestModel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, subjectKind, resourceKind, subject, resource, action string
		typed, valid                                               bool
	}{
		{"opaque IDs", "", "", "user:alice", "doc:42", "read", false, true},
		{"legacy wildcard", "", "", "alice", "*", "*", false, true},
		{"typed IDs may contain colons", "user", "doc", "team:alice", "folder:42", "read", true, true},
		{"subject kind only", "user", "", "alice", "42", "read", true, false},
		{"resource kind only", "", "doc", "alice", "42", "read", true, false},
		{"role selector as caller", "role", "doc", "reader", "42", "read", true, false},
		{"wildcard instance", "user", "doc", "alice", "*", "read", true, false},
		{"missing subject", "", "", " ", "doc:42", "read", false, false},
		{"missing resource", "user", "doc", "alice", "", "read", true, false},
		{"missing action", "user", "doc", "alice", "42", " ", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := core.NewRequest("", core.Subject{Kind: tc.subjectKind, ID: tc.subject}, core.Resource{Kind: tc.resourceKind, ID: tc.resource}, tc.action)
			require.Equal(t, tc.typed, req.IsTyped())
			if tc.valid {
				require.NoError(t, req.Validate())
				if tc.typed {
					require.Equal(t, "user:team:alice", req.SubjectKey())
					require.Equal(t, "doc:folder:42", req.ResourceKey())
				} else {
					require.Equal(t, tc.subject, req.SubjectKey())
					require.Equal(t, tc.resource, req.ResourceKey())
				}
				return
			}
			require.ErrorIs(t, req.Validate(), core.ErrInvalidInput)
			e, err := core.NewEngine()
			require.NoError(t, err)
			d, err := e.Check(t.Context(), req)
			require.ErrorIs(t, err, core.ErrInvalidInput)
			require.False(t, d.Allowed)
			batch, err := e.BatchCheck(t.Context(), []core.Request{req})
			require.ErrorIs(t, err, core.ErrInvalidInput)
			require.Nil(t, batch)
			if tc.typed {
				matched, simErr := e.Simulate(t.Context(), "true", req)
				require.ErrorIs(t, simErr, core.ErrInvalidInput)
				require.False(t, matched)
			}
		})
	}
}

func TestLegacySimulationAllowsSparseInput(t *testing.T) {
	t.Parallel()
	e, err := core.NewEngine()
	require.NoError(t, err)
	req := core.Request{SubjectAttrs: map[string]any{"team": "finance"}}
	matched, err := e.Simulate(t.Context(), `subject.team == "finance"`, req)
	require.NoError(t, err)
	require.True(t, matched)
	require.EqualError(t, req.Validate(), "subject is required")
}

func BenchmarkRequestValidation(b *testing.B) {
	req := core.NewRequest("default", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "doc", ID: "42"}, "read")
	b.ReportAllocs()
	for b.Loop() {
		if err := req.Validate(); err != nil {
			b.Fatal(err)
		}
	}
}
