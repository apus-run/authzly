package svc_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func releaseSet(effect string) policy.Set {
	return policy.Set{
		Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}},
		Policies:  []policy.Policy{{ID: "one", Enabled: true, Effect: effect, Subjects: []policy.Selector{{Kind: "user", ID: "*"}}, Resources: []policy.Selector{{Kind: "doc", ID: "*"}}, Actions: []string{"read"}, Condition: "true"}},
	}
}

func TestPolicyVersionLifecycle(t *testing.T) {
	mem := repo.NewMemoryStore()
	mem.UpsertTenant(domain.Tenant{ID: "other"})
	store := repo.NewMemoryPolicyAdminStore(mem)
	mgr, err := cache.NewTenantManager(mem, cache.WithConsistencyMode(cache.ConsistencyEventDriven), cache.WithFallbackInterval(time.Hour))
	require.NoError(t, err)
	var events []int64
	ctrl, err := svc.NewControlService(store, cache.NoopNotifier{}, func(ev domain.PolicyChangeEvent) {
		events = append(events, ev.Revision)
		mgr.Invalidate(ev)
	})
	require.NoError(t, err)
	ctx := reqctx.WithCaller(reqctx.WithRequestID(t.Context(), "request-1"), reqctx.Caller{TenantID: "default", KeyID: "publisher"})
	req := core.NewRequest("", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "doc", ID: "1"}, "read")
	check := func(rev int64, want bool) {
		t.Helper()
		ds, checkErr := mgr.BatchCheck(ctx, []core.Request{req, req})
		require.NoError(t, checkErr)
		require.Len(t, ds, 2)
		for _, d := range ds {
			require.Equal(t, rev, d.Revision)
			require.Equal(t, want, d.Allowed)
		}
	}
	set := releaseSet(policy.Allow)
	rev, err := ctrl.ReplacePolicySet(ctx, "", 1, set)
	require.NoError(t, err)
	set.Policies[0].Effect = policy.Deny
	check(rev, true)
	saved, err := ctrl.GetPolicyVersion(ctx, "", rev)
	require.NoError(t, err)
	require.Equal(t, "app:publisher", saved.Actor)
	require.Equal(t, "request-1", saved.RequestID)
	saved.Set.Policies[0].Resources[0].ID = "mutated"
	_, err = store.BumpRevision(ctx, "default")
	require.NoError(t, err)
	rev, err = ctrl.ReplacePolicySet(ctx, "", 3, set)
	require.NoError(t, err)
	check(rev, false)
	for _, tc := range []struct {
		tenant           string
		expected, target int64
		want             error
	}{
		{"other", 4, 2, errno.ErrForbidden}, {"", 4, 3, errno.ErrNotFound}, {"", 3, 2, errno.ErrConflict}, {"", 4, 4, errno.ErrInvalidArgument}, {"", 4, 0, errno.ErrInvalidArgument},
	} {
		_, rollbackErr := ctrl.RollbackPolicySet(ctx, tc.tenant, tc.expected, tc.target)
		require.ErrorIs(t, rollbackErr, tc.want)
	}
	_, err = ctrl.GetPolicyVersion(ctx, "other", 1)
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, err = ctrl.ListPolicyVersions(ctx, "other", 0, 20)
	require.ErrorIs(t, err, errno.ErrForbidden)
	rev, err = ctrl.RollbackPolicySet(ctx, "", 4, 2)
	require.NoError(t, err)
	require.Equal(t, int64(5), rev)
	check(rev, true)
	require.Equal(t, []int64{2, 4, 5}, events)
	versions, err := ctrl.ListPolicyVersions(ctx, "", 0, 2)
	require.NoError(t, err)
	require.Len(t, versions, 2)
	require.Equal(t, "rollback", versions[0].Operation)
	require.Equal(t, int64(2), versions[0].SourceRevision)
	require.Equal(t, int64(4), versions[1].Revision)
	tail, err := ctrl.ListPolicyVersions(ctx, "", 4, 0)
	require.NoError(t, err)
	require.Len(t, tail, 2)
	require.Equal(t, int64(2), tail[0].Revision)
	require.Equal(t, "baseline", tail[1].Operation)
	_, err = ctrl.ListPolicyVersions(ctx, "", 0, 101)
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
}

func TestConcurrentPublishAndRollback(t *testing.T) {
	store := repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore())
	ctrl, err := svc.NewControlService(store, cache.NoopNotifier{}, nil)
	require.NoError(t, err)
	ctx := t.Context()
	rev, err := ctrl.ReplacePolicySet(ctx, "", 1, releaseSet(policy.Allow))
	require.NoError(t, err)
	done := make(chan error, 2)
	go func() { _, writeErr := ctrl.RollbackPolicySet(ctx, "", rev, 1); done <- writeErr }()
	go func() { _, writeErr := ctrl.ReplacePolicySet(ctx, "", rev, releaseSet(policy.Deny)); done <- writeErr }()
	first, second := <-done, <-done
	if first != nil {
		first, second = second, first
	}
	require.NoError(t, first)
	require.ErrorIs(t, second, errno.ErrConflict)
	versions, err := ctrl.ListPolicyVersions(ctx, "", 0, 20)
	require.NoError(t, err)
	require.Len(t, versions, 3)
	require.Equal(t, int64(3), versions[0].Revision)
}

type legacyControl struct{ repo.PolicyAdminStore }

func TestHistoryOptionalAndRollbackRevalidated(t *testing.T) {
	ctx := t.Context()
	store := repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore())
	legacy, err := svc.NewControlService(legacyControl{store}, cache.NoopNotifier{}, nil)
	require.NoError(t, err)
	_, err = legacy.ReplacePolicySet(ctx, "", 1, releaseSet(policy.Allow))
	require.NoError(t, err)
	_, err = legacy.RollbackPolicySet(ctx, "", 2, 1)
	require.ErrorIs(t, err, errno.ErrFeatureNotAvailable)
	bad := releaseSet(policy.Allow)
	bad.Policies[0].Condition = "123"
	_, err = store.ReplacePolicySet(ctx, "default", 2, bad)
	require.NoError(t, err)
	ctrl, err := svc.NewControlService(store, cache.NoopNotifier{}, nil)
	require.NoError(t, err)
	_, err = ctrl.ReplacePolicySet(ctx, "", 3, releaseSet(policy.Deny))
	require.NoError(t, err)
	_, err = ctrl.RollbackPolicySet(ctx, "", 4, 3)
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
	current, rev, err := ctrl.GetPolicySet(ctx, "")
	require.NoError(t, err)
	require.Equal(t, int64(4), rev)
	require.Equal(t, policy.Deny, current.Policies[0].Effect)
}

func BenchmarkVersionHistory(b *testing.B) {
	ctx := b.Context()
	store := repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore())
	ctrl, err := svc.NewControlService(store, cache.NoopNotifier{}, nil)
	require.NoError(b, err)
	set := releaseSet(policy.Allow)
	for i := range 10000 {
		_, err = store.ReplacePolicySet(ctx, "default", int64(i+1), set)
		require.NoError(b, err)
	}
	b.Run("page20", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			vs, readErr := ctrl.ListPolicyVersions(ctx, "default", 5000, 20)
			if readErr != nil || len(vs) != 20 {
				b.Fatal(readErr)
			}
		}
	})
	b.Run("detail", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			v, readErr := ctrl.GetPolicyVersion(ctx, "default", 5000)
			if readErr != nil || len(v.Set.Policies) != 1 {
				b.Fatal(readErr)
			}
		}
	})
}

func BenchmarkPolicyRollback(b *testing.B) {
	ctx := b.Context()
	b.ReportAllocs()
	var ctrl *svc.ControlService
	var rev int64
	for b.Loop() {
		if rev == 0 || rev >= 1024 {
			b.StopTimer()
			var err error
			ctrl, err = svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), cache.NoopNotifier{}, nil)
			require.NoError(b, err)
			rev, err = ctrl.ReplacePolicySet(ctx, "", 1, releaseSet(policy.Allow))
			require.NoError(b, err)
			rev, err = ctrl.ReplacePolicySet(ctx, "", rev, releaseSet(policy.Deny))
			require.NoError(b, err)
			b.StartTimer()
		}
		next, err := ctrl.RollbackPolicySet(ctx, "", rev, 3-rev%2)
		if err != nil {
			b.Fatal(err)
		}
		rev = next
	}
}

func TestValidatePolicySetReadOnly(t *testing.T) {
	t.Parallel()
	var events int
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), cache.NoopNotifier{}, func(domain.PolicyChangeEvent) { events++ })
	require.NoError(t, err)
	ctx := reqctx.WithCaller(t.Context(), reqctx.Caller{TenantID: "default", KeyID: "publisher"})
	candidate := releaseSet(policy.Allow)
	require.NoError(t, ctrl.ValidatePolicySet(ctx, "", 1, candidate))
	require.ErrorIs(t, ctrl.ValidatePolicySet(ctx, "other", 1, candidate), errno.ErrForbidden)
	require.ErrorIs(t, ctrl.ValidatePolicySet(ctx, "", 2, candidate), errno.ErrConflict)
	candidate.Policies[0].Condition = "1 +"
	require.ErrorIs(t, ctrl.ValidatePolicySet(ctx, "", 1, candidate), errno.ErrInvalidArgument)
	set, rev, err := ctrl.GetPolicySet(ctx, "")
	require.NoError(t, err)
	require.Empty(t, set.Policies)
	require.Equal(t, int64(1), rev)
	require.Zero(t, events)
}

func BenchmarkValidatePolicySet(b *testing.B) {
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), cache.NoopNotifier{}, nil)
	require.NoError(b, err)
	set := releaseSet(policy.Allow)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if err := ctrl.ValidatePolicySet(ctx, "default", 1, set); err != nil {
			b.Fatal(err)
		}
	}
}

type failedBroadcast struct {
	cache.NoopNotifier
	event         domain.PolicyChangeEvent
	live, bounded bool
}

func (n *failedBroadcast) Publish(ctx context.Context, ev domain.PolicyChangeEvent) error {
	n.event = ev
	n.live = ctx.Err() == nil
	_, n.bounded = ctx.Deadline()
	return context.DeadlineExceeded
}

func TestCommitSurvivesClientCancellationAndPublishError(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	notifier := &failedBroadcast{}
	var local domain.PolicyChangeEvent
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), notifier, func(ev domain.PolicyChangeEvent) {
		local = ev
		cancel()
	})
	require.NoError(t, err)
	rev, err := ctrl.ReplacePolicySet(ctx, "default", 1, releaseSet(policy.Deny))
	require.NoError(t, err)
	require.Equal(t, int64(2), rev)
	require.Equal(t, domain.PolicyChangeEvent{TenantID: "default", Revision: rev}, local)
	require.Equal(t, local, notifier.event)
	require.True(t, notifier.live && notifier.bounded)
	_, current, err := ctrl.GetPolicySet(t.Context(), "default")
	require.NoError(t, err)
	require.Equal(t, rev, current)
}
