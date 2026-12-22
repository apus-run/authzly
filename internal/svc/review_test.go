package svc_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/scenario"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func reviewExample(tb testing.TB) (*svc.ControlService, policy.Set, scenario.Suite) {
	tb.Helper()
	raw, err := os.ReadFile("../../examples/policies/policy.json")
	require.NoError(tb, err)
	var d struct {
		Set policy.Set `json:"policy_set"`
	}
	require.NoError(tb, json.Unmarshal(raw, &d))
	raw, err = os.ReadFile("../../examples/policies/tests.json")
	require.NoError(tb, err)
	var suite scenario.Suite
	require.NoError(tb, json.Unmarshal(raw, &suite))
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), nil, nil)
	require.NoError(tb, err)
	rev, err := ctrl.ReplacePolicySet(tb.Context(), "default", 1, d.Set)
	require.NoError(tb, err)
	require.Equal(tb, int64(2), rev)
	return ctrl, d.Set, suite
}

func TestReviewScenarios(t *testing.T) {
	t.Parallel()
	ctrl, candidate, suite := reviewExample(t)
	ctx := reqctx.WithCaller(t.Context(), reqctx.Caller{TenantID: "default", KeyID: "reviewer"})
	report, err := ctrl.ReviewPolicySet(ctx, "", 2, candidate, suite)
	require.NoError(t, err)
	require.Equal(t, "default", report.TenantID)
	require.Equal(t, int64(2), report.Revision)
	require.False(t, report.EvaluatedAt.IsZero())
	require.Equal(t, 3, report.Count)
	require.Len(t, report.Results, 3)
	require.Zero(t, report.Changed)
	require.Zero(t, report.Failed)
	// A passing diff alone cannot detect wrong expectations.
	suite.Cases[1].Allow = new(true)
	report, err = ctrl.ReviewPolicySet(ctx, "", 2, candidate, suite)
	require.NoError(t, err)
	require.Zero(t, report.Changed)
	require.Equal(t, 1, report.Failed)
	suite.Cases[1].Allow = new(false)
	candidate.Policies[0].Condition = ""
	report, err = ctrl.ReviewPolicySet(ctx, "", 2, candidate, suite)
	require.NoError(t, err)
	require.Equal(t, 1, report.Changed)
	require.Equal(t, 1, report.Failed)
	change := report.Results[1]
	require.False(t, change.Passed)
	require.True(t, change.Changed)
	require.Equal(t, scenario.Outcome{Effect: "deny"}, change.Before)
	require.Equal(t, scenario.Outcome{Effect: "allow", Matched: "read-own"}, change.After)
	require.Equal(t, "deny", report.Results[2].After.Effect)
	current, rev, err := ctrl.GetPolicySet(ctx, "")
	require.NoError(t, err)
	require.Equal(t, int64(2), rev)
	require.NotEmpty(t, current.Policies[0].Condition)
	bindings, err := ctrl.ListSubjectRoles(ctx, "", "")
	require.NoError(t, err)
	require.Empty(t, bindings)
	current.Policies[0].ID = "renamed"
	report, err = ctrl.ReviewPolicySet(ctx, "", 2, current, suite)
	require.NoError(t, err)
	require.Equal(t, 1, report.Changed)
	require.Equal(t, 1, report.Failed)
	require.Equal(t, "renamed", report.Results[0].After.Matched)
	missing := policy.Set{Resources: []policy.ResourceType{}, Policies: []policy.Policy{}}
	report, err = ctrl.ReviewPolicySet(ctx, "", 2, missing, suite)
	require.NoError(t, err)
	require.Equal(t, 3, report.Failed)
	require.Equal(t, "error", report.Results[1].After.Effect)
}

func TestReviewBoundaries(t *testing.T) {
	t.Parallel()
	ctrl, set, suite := reviewExample(t)
	ctx := reqctx.WithCaller(t.Context(), reqctx.Caller{TenantID: "default", KeyID: "reviewer"})
	for _, tc := range []struct {
		name, tenant string
		version      int64
		set          policy.Set
		tests        scenario.Suite
		want         error
	}{
		{"tenant", "other", 2, set, suite, errno.ErrForbidden},
		{"stale", "", 1, set, suite, errno.ErrConflict},
		{"empty", "", 2, set, scenario.Suite{}, errno.ErrInvalidArgument},
		{"missing expectation", "", 2, set, scenario.Suite{Cases: []scenario.Case{{Name: "no expected result"}}}, errno.ErrInvalidArgument},
		{"too many cases", "", 2, set, scenario.Suite{Cases: make([]scenario.Case, 101)}, errno.ErrInvalidArgument},
		{"too many bindings", "", 2, set, scenario.Suite{Cases: suite.Cases, Bindings: make([]scenario.Binding, 501)}, errno.ErrInvalidArgument},
		{"incomplete candidate", "", 2, policy.Set{}, suite, errno.ErrInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ctrl.ReviewPolicySet(ctx, tc.tenant, tc.version, tc.set, tc.tests)
			require.ErrorIs(t, err, tc.want)
			require.Empty(t, got)
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err := ctrl.ReviewPolicySet(cancelled, "", 2, set, suite)
	require.ErrorIs(t, err, context.Canceled)
}

func BenchmarkPolicyReview(b *testing.B) {
	for _, count := range []int{3, 100} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			ctrl, set, suite := reviewExample(b)
			set.Policies[0].Condition = ""
			for len(suite.Cases) < count {
				suite.Cases = append(suite.Cases, suite.Cases[1])
			}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				report, err := ctrl.ReviewPolicySet(ctx, "", 2, set, suite)
				if err != nil || report.Count != count || report.Changed != count-2 {
					b.Fatal(err, report.Count, report.Changed)
				}
			}
		})
	}
}
