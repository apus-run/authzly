package cache_test

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/apus-run/gala/components/rdb"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
)

func TestSubscriptionLossRequiresRevisionCheck(t *testing.T) {
	t.Parallel()
	redis := miniredis.RunT(t)
	provider, err := rdb.New(&rdb.Options{Addr: redis.Addr()})
	require.NoError(t, err)
	raw, ok := rdb.Unwrap(provider)
	require.True(t, ok)
	t.Cleanup(func() { _ = raw.Close() })
	notifier, err := cache.NewRedisNotifier(provider)
	require.NoError(t, err)
	store := &measuredStore{MemoryStore: repo.NewMemoryStore()}
	mgr, err := cache.NewTenantManager(store, cache.WithSubscription(notifier.CanReuse), cache.WithConsistencyMode(cache.ConsistencyEventDriven), cache.WithFallbackInterval(time.Hour))
	require.NoError(t, err)
	change(t, store, "allow")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	check := func(allow bool) {
		t.Helper()
		d, checkErr := mgr.Check(ctx, testRequest("default"))
		require.NoError(t, checkErr)
		require.Equal(t, allow, d.Allowed)
	}
	check(true)
	check(true)
	require.Equal(t, int64(2), store.checks.Load())
	events := make(chan domain.PolicyChangeEvent, 1)
	subscribe := func() <-chan error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- notifier.Subscribe(ctx, func(ev domain.PolicyChangeEvent) { events <- ev }) }()
		require.Eventually(t, func() bool { return notifier.CanReuse(time.Now()) }, 3*time.Second, time.Millisecond)
		return done
	}
	done := subscribe()
	check(true)
	check(true)
	require.Equal(t, int64(3), store.checks.Load())
	event := domain.PolicyChangeEvent{TenantID: "default", Revision: 10}
	require.NoError(t, notifier.Publish(ctx, event))
	select {
	case got := <-events:
		require.Equal(t, event, got)
	case <-time.After(3 * time.Second):
		t.Fatal("missing notification")
	}
	redis.Close()
	select {
	case receiveErr := <-done:
		require.Error(t, receiveErr)
	case <-time.After(3 * time.Second):
		t.Fatal("disconnect not detected")
	}
	require.False(t, notifier.CanReuse(time.Now()))
	change(t, store, "deny")
	check(false)
	checks := store.checks.Load()
	require.NoError(t, redis.Restart())
	done = subscribe()
	check(false)
	require.Greater(t, store.checks.Load(), checks)
	cancel()
	select {
	case shutdownErr := <-done:
		require.Error(t, shutdownErr)
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked on subscription")
	}
	require.False(t, notifier.CanReuse(time.Now()))
}

func BenchmarkSnapshotCheck(b *testing.B) {
	for _, mode := range []cache.ConsistencyMode{cache.ConsistencyStrict, cache.ConsistencyEventDriven} {
		b.Run(string(mode), func(b *testing.B) {
			s := repo.NewMemoryStore()
			_, err := s.AddRolePolicy("default", domain.RolePolicyRule{RoleCode: "reader", Resource: "doc", Action: "read", Effect: domain.EffectAllow})
			require.NoError(b, err)
			_, err = s.AddSubjectRole("default", domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "reader"})
			require.NoError(b, err)
			mgr, err := cache.NewTenantManager(s, cache.WithConsistencyMode(mode))
			require.NoError(b, err)
			req := testRequest("default")
			ctx := b.Context()
			warm, err := mgr.Check(ctx, req)
			require.NoError(b, err)
			require.True(b, warm.Allowed)
			b.ReportAllocs()
			for b.Loop() {
				if d, checkErr := mgr.Check(ctx, req); checkErr != nil || !d.Allowed {
					b.Fatal(checkErr, d)
				}
			}
		})
	}
}

func TestChannelIsolation(t *testing.T) {
	t.Parallel()
	server := miniredis.RunT(t)
	provider, err := rdb.New(&rdb.Options{Addr: server.Addr()})
	require.NoError(t, err)
	raw, ok := rdb.Unwrap(provider)
	require.True(t, ok)
	t.Cleanup(func() { _ = raw.Close() })
	subscriber, err := cache.NewRedisNotifierOnChannel(provider, "cluster-a")
	require.NoError(t, err)
	legacy, err := cache.NewRedisNotifier(provider)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	got := make(chan domain.PolicyChangeEvent, 4)
	done := make(chan error, 1)
	go func() { done <- subscriber.Subscribe(ctx, func(ev domain.PolicyChangeEvent) { got <- ev }) }()
	require.Eventually(t, func() bool { return subscriber.CanReuse(time.Now()) }, 2*time.Second, time.Millisecond)
	require.NoError(t, legacy.Publish(ctx, domain.PolicyChangeEvent{TenantID: "default", Revision: 100}))
	require.NoError(t, subscriber.Publish(ctx, domain.PolicyChangeEvent{Revision: 99}))
	expected := domain.PolicyChangeEvent{TenantID: "default", Revision: 2}
	require.NoError(t, subscriber.Publish(ctx, expected))
	select {
	case ev := <-got:
		require.Equal(t, expected, ev)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	require.Error(t, <-done)
}
