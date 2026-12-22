package svc

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func TestAuditCollector_GracefulShutdownFlushesBuffer(t *testing.T) {
	t.Parallel()

	store := repo.NewMemoryAuditStore()
	reg := metrics.NewRegistry()
	collector := NewAuditCollector(store, AuditCollectorConfig{
		BufferSize:    64,
		BatchSize:     100, // Larger than record count so only Shutdown flushes
		FlushInterval: time.Hour,
		Metrics:       reg,
	})
	require.NoError(t, collector.StartContext(context.Background()))

	for i := 0; i < 25; i++ {
		collector.Record(domain.AuditLog{
			TenantID:  "acme",
			SubjectID: fmt.Sprintf("user:%d", i),
			Resource:  "doc",
			Action:    "read",
			Allowed:   true,
			Effect:    "allow",
			Reason:    "rbac allowed",
		})
	}

	// Shutdown must flush all 25 buffered items before returning.
	collector.Shutdown()

	logs, err := store.ListAuditLogs(context.Background(), domain.AuditLogFilter{TenantID: "acme", Limit: 50})
	require.NoError(t, err)
	require.Len(t, logs, 25)
	require.Equal(t, uint64(0), reg.AuditDropped())
}

func TestAuditCollector_DropsWhenBufferFull(t *testing.T) {
	t.Parallel()

	store := repo.NewMemoryAuditStore()
	reg := metrics.NewRegistry()
	// Do not start background worker so the buffer fills deterministically.
	collector := NewAuditCollector(store, AuditCollectorConfig{
		BufferSize:    2,
		BatchSize:     10,
		FlushInterval: time.Hour,
		Metrics:       reg,
	})

	for i := 0; i < 5; i++ {
		collector.Record(domain.AuditLog{TenantID: "acme", SubjectID: "u1", Resource: "r", Action: "a"})
	}
	require.Equal(t, uint64(3), reg.AuditDropped())

	collector.Shutdown()
	logs, err := store.ListAuditLogs(context.Background(), domain.AuditLogFilter{TenantID: "acme"})
	require.NoError(t, err)
	require.Len(t, logs, 2)
}

func TestService_RecordsAuditAndMetrics(t *testing.T) {
	t.Parallel()

	mem := repo.NewMemoryStore()
	_, err := mem.AddRolePolicy("default", domain.RolePolicyRule{RoleCode: "reader", Resource: "doc", Action: "read", Effect: domain.EffectAllow})
	require.NoError(t, err)
	_, err = mem.AddSubjectRole("default", domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "reader"})
	require.NoError(t, err)

	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)

	auditStore := repo.NewMemoryAuditStore()
	reg := metrics.NewRegistry()
	collector := NewAuditCollector(auditStore, AuditCollectorConfig{
		BufferSize:    16,
		BatchSize:     1,
		FlushInterval: 10 * time.Millisecond,
		Metrics:       reg,
	})
	require.NoError(t, collector.StartContext(context.Background()))

	service := NewService(mgr, WithAuditRecorder(collector), WithMetrics(reg))
	ctx := reqctx.WithRequestID(context.Background(), "req-42")

	d, err := service.Check(ctx, core.Request{TenantID: "default", Subject: "alice", Resource: "doc", Action: "read"})
	require.NoError(t, err)
	require.True(t, d.Allowed)

	collector.Shutdown()

	logs, err := auditStore.ListAuditLogs(context.Background(), domain.AuditLogFilter{TenantID: "default"})
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.Positive(t, d.Revision)
	require.Equal(t, d.Revision, logs[0].Revision)
	require.Equal(t, "req-42", logs[0].RequestID)
	require.Equal(t, "alice", logs[0].SubjectID)
	require.True(t, logs[0].Allowed)
	require.Contains(t, reg.Render(), `authz_check_total{tenant="default",effect="allow",reason=`)
}

type failingAuditStore struct{ repo.AuditStore }

func (failingAuditStore) BatchInsertAuditLogs(context.Context, []domain.AuditLog) error {
	return context.DeadlineExceeded
}

func TestAuditCountsFailedBatch(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	collector := NewAuditCollector(failingAuditStore{}, AuditCollectorConfig{Metrics: reg})
	for range 3 {
		collector.Record(domain.AuditLog{TenantID: "default"})
	}
	collector.Shutdown()
	require.Equal(t, uint64(3), reg.AuditDropped())
}
