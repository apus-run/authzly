package svc_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/scenario"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/pkg/errno"
)

func fixtures(tb testing.TB, suite scenario.Suite) *scenario.Gate {
	tb.Helper()
	file := filepath.Join(tb.TempDir(), "tests.json")
	raw, err := json.Marshal(suite)
	require.NoError(tb, err)
	require.NoError(tb, os.WriteFile(file, raw, 0o600))
	gate, err := scenario.LoadGate([]scenario.Fixture{{Tenant: "default", File: file}})
	require.NoError(tb, err)
	// The running server must not depend on files changing after startup.
	require.NoError(tb, os.Remove(file))
	return gate
}

func TestEnforcedPublication(t *testing.T) {
	t.Parallel()
	_, set, suite := reviewExample(t)
	var notified int
	s, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), nil, func(domain.PolicyChangeEvent) { notified++ }, svc.WithRegressionGate(fixtures(t, suite)))
	require.NoError(t, err)
	ctx := t.Context()
	rev, err := s.ReplacePolicySet(ctx, "default", 1, set)
	require.NoError(t, err)
	require.EqualValues(t, 2, rev)
	_, err = s.ReplacePolicySet(ctx, "default", 1, set)
	require.ErrorIs(t, err, errno.ErrConflict)
	_, err = s.RollbackPolicySet(ctx, "default", 2, 1)
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
	_, err = s.ReplacePolicySet(ctx, "other", 1, set)
	require.ErrorContains(t, err, "unavailable for tenant")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, s.ValidatePolicySet(canceled, "default", 2, set), context.Canceled)
	set.Policies[0].Condition = ""
	suite.Cases[1].Allow = new(true)
	report, err := s.ReviewPolicySet(ctx, "default", 2, set, suite)
	require.NoError(t, err)
	require.Zero(t, report.Failed)
	require.ErrorIs(t, s.ValidatePolicySet(ctx, "default", 2, set), errno.ErrInvalidArgument)
	_, err = s.ReplacePolicySet(ctx, "default", 2, set)
	require.ErrorContains(t, err, "mandatory policy regression failed")
	require.NotContains(t, err.Error(), "bob")
	got, current, err := s.GetPolicySet(ctx, "default")
	require.NoError(t, err)
	require.NotEmpty(t, got.Policies[0].Condition)
	require.EqualValues(t, 2, current)
	require.Equal(t, 1, notified)
	versions, err := s.ListPolicyVersions(ctx, "default", 0, 10)
	require.NoError(t, err)
	require.Len(t, versions, 2)
}

func TestConcurrentGate(t *testing.T) {
	t.Parallel()
	_, set, suite := reviewExample(t)
	gate := fixtures(t, suite)
	bad, err := set.Clone()
	require.NoError(t, err)
	bad.Policies[0].Condition = ""
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			if i%2 == 0 {
				if e := gate.Check(t.Context(), "default", set); e != nil {
					t.Errorf("valid suite: %v", e)
				}
			} else if gate.Check(t.Context(), "default", bad) == nil {
				t.Error("bad document passed")
			}
		})
	}
	wg.Wait()
}

func BenchmarkPublicationValidation(b *testing.B) {
	_, set, suite := reviewExample(b)
	for _, n := range []int{0, 3, 100} {
		b.Run(fmt.Sprintf("cases=%d", n), func(b *testing.B) {
			var gate *scenario.Gate
			if n > 0 {
				cases := make([]scenario.Case, n)
				for i := range cases {
					cases[i] = suite.Cases[i%len(suite.Cases)]
				}
				gate = fixtures(b, scenario.Suite{Bindings: suite.Bindings, Cases: cases})
			}
			s, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), nil, nil, svc.WithRegressionGate(gate))
			require.NoError(b, err)
			b.ReportAllocs()
			for b.Loop() {
				if e := s.ValidatePolicySet(b.Context(), "default", 1, set); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
