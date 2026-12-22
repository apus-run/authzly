package svc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

type auditSink struct {
	*repo.MemoryAuditStore
	insert func(context.Context, []domain.AuditLog) error
}

func (s *auditSink) BatchInsertAuditLogs(ctx context.Context, rows []domain.AuditLog) error {
	return s.insert(ctx, rows)
}

func TestAllShutdownCallersWaitForDrain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		done := make(chan struct{}, 2)
		var sizes []int
		store := &auditSink{MemoryAuditStore: repo.NewMemoryAuditStore(), insert: func(ctx context.Context, rows []domain.AuditLog) error {
			<-release
			sizes = append(sizes, len(rows))
			return ctx.Err()
		}}
		reg := metrics.NewRegistry()
		collector := NewAuditCollector(store, AuditCollectorConfig{BufferSize: 5, BatchSize: 2, Metrics: reg})
		for range 6 {
			collector.Record(domain.AuditLog{TenantID: "t"})
		}
		for range 2 {
			go func() { collector.Shutdown(); done <- struct{}{} }()
		}
		synctest.Wait()
		require.Empty(t, done)
		collector.Record(domain.AuditLog{})
		collector.RecordOperation(domain.OperationLog{})
		close(release)
		<-done
		<-done
		require.Equal(t, []int{2, 2, 1}, sizes)
		require.Equal(t, uint64(3), reg.AuditDropped())
	})
}

func TestFailedBatchDoesNotBlockOtherStream(t *testing.T) {
	t.Parallel()
	var attempts int
	mem := repo.NewMemoryAuditStore()
	store := &auditSink{MemoryAuditStore: mem, insert: func(ctx context.Context, logs []domain.AuditLog) error {
		attempts++
		if attempts == 1 {
			return errors.New("database interrupted")
		}
		return mem.BatchInsertAuditLogs(ctx, logs)
	}}
	reg := metrics.NewRegistry()
	c := NewAuditCollector(store, AuditCollectorConfig{BatchSize: 3, FlushInterval: time.Hour, Metrics: reg})
	ctx, cancel := context.WithCancel(t.Context())
	require.NoError(t, c.StartContext(ctx))
	cancel()
	c.Record(domain.AuditLog{TenantID: "t"})
	c.RecordOperation(domain.OperationLog{TenantID: "t", Result: "success"})
	c.Record(domain.AuditLog{TenantID: "t"})
	c.Record(domain.AuditLog{TenantID: "t", RequestID: "after"})
	c.Shutdown()
	require.Equal(t, 2, attempts)
	require.Equal(t, uint64(2), reg.AuditDropped())
	f := domain.AuditLogFilter{TenantID: "t"}
	logs, err := store.ListAuditLogs(t.Context(), f)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.Equal(t, "after", logs[0].RequestID)
	ops, err := store.ListOperationLogs(t.Context(), f)
	require.NoError(t, err)
	require.Len(t, ops, 1)
}

func TestAuditConcurrentRecordAndShutdown(t *testing.T) {
	t.Parallel()
	store := repo.NewMemoryAuditStore()
	reg := metrics.NewRegistry()
	c := NewAuditCollector(store, AuditCollectorConfig{BufferSize: 16, BatchSize: 3, Metrics: reg})
	require.NoError(t, c.StartContext(t.Context()))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				c.Record(domain.AuditLog{TenantID: "t"})
			}
		})
	}
	wg.Go(c.Shutdown)
	wg.Go(c.Shutdown)
	wg.Wait()
	rows, err := store.ListAuditLogs(t.Context(), domain.AuditLogFilter{TenantID: "t", Limit: 500})
	require.NoError(t, err)
	require.Equal(t, uint64(400), reg.AuditDropped()+uint64(len(rows)))
}

func TestAuditSameKeyDifferentRequests(t *testing.T) {
	t.Parallel()
	engine, err := core.NewEngine()
	require.NoError(t, err)
	set := policy.Set{Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}}, Policies: []policy.Policy{{
		ID: "p", Enabled: true, Subjects: []policy.Selector{{Kind: "role", ID: "reader"}}, Resources: []policy.Selector{{Kind: "doc", ID: "*"}}, Actions: []string{"read"}, Effect: "allow",
	}}}
	require.NoError(t, engine.ReplacePolicySet("t", set))
	require.NoError(t, engine.RBAC().AddRoleForUser("t", "user:alice", "role:reader"))
	mem := repo.NewMemoryAuditStore()
	c := NewAuditCollector(mem, AuditCollectorConfig{BufferSize: 5})
	service := NewService(engine, WithAuditRecorder(c))
	ctx := reqctx.WithRequestID(t.Context(), "same")
	typed := core.NewRequest("t", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "doc", ID: "42:a"}, "read")
	typed.Explain = true
	legacy := core.Request{TenantID: "t", Subject: "user:alice", Resource: "doc:42:a", Action: "read"}
	ds, err := service.BatchCheck(ctx, []core.Request{typed, legacy})
	require.NoError(t, err)
	require.True(t, ds[0].Allowed)
	require.False(t, ds[1].Allowed)
	ds[0].Sources[1].RolePath[0] = "mutated"
	c.Shutdown()
	f := domain.AuditLogFilter{TenantID: "t", SubjectID: "user:alice", RequestID: "same"}
	rows, err := mem.ListAuditLogs(ctx, f)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Equal(t, rows[0].Resource, rows[1].Resource)
	require.Equal(t, "legacy", rows[0].RequestMode)
	require.Equal(t, "user:alice", rows[0].SubjectRawID)
	require.Equal(t, "doc:42:a", rows[0].ResourceRawID)
	require.Empty(t, rows[0].Sources)
	require.Equal(t, "user", rows[1].SubjectKind)
	require.Equal(t, "alice", rows[1].SubjectRawID)
	require.Equal(t, "doc", rows[1].ResourceKind)
	require.Equal(t, "42:a", rows[1].ResourceRawID)
	require.Equal(t, "role:reader", rows[1].Sources[1].RolePath[0])
	rows[1].Sources[1].RolePath[0] = "mutated"
	f.RequestMode = "typed"
	rows, err = mem.ListAuditLogs(ctx, f)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "role:reader", rows[0].Sources[1].RolePath[0])
}

func TestOperationsSeparateFromDecisions(t *testing.T) {
	t.Parallel()
	mem := repo.NewMemoryAuditStore()
	c := NewAuditCollector(mem, AuditCollectorConfig{BufferSize: 32})
	s, err := NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), nil, nil, WithOperationRecorder(c), WithAuditStore(mem), WithAttributeStore(repo.NewMemoryAttributeStore()))
	require.NoError(t, err)
	ctx := reqctx.WithCaller(reqctx.WithRequestID(t.Context(), "change-1"), reqctx.Caller{KeyID: "operator", TenantID: "default"})
	role := domain.Role{Code: "reader", Name: "reader"}
	_, _, err = s.CreateRole(ctx, role)
	require.NoError(t, err)
	_, _, err = s.CreateRole(ctx, role)
	require.ErrorIs(t, err, errno.ErrConflict)
	rev, err := s.AssignSubjectRole(ctx, "", domain.SubjectRoleBinding{SubjectID: "user:alice", RoleCode: "reader"})
	require.NoError(t, err)
	_, err = s.AssignSubjectRole(ctx, "other", domain.SubjectRoleBinding{SubjectID: "user:alice", RoleCode: "reader"})
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, err = s.UpsertAttributes(ctx, domain.AttributeSet{EntityID: "doc:42", EntityType: domain.EntityTypeResource, Attrs: map[string]any{"owner": "private-owner"}})
	require.NoError(t, err)
	_, err = s.ReplacePolicySet(ctx, "", 1, policy.Set{Resources: []policy.ResourceType{}, Policies: []policy.Policy{}})
	require.ErrorIs(t, err, errno.ErrConflict)
	require.Error(t, s.RevokeApp(ctx, "", "azk_public.private-credential"))
	c.Shutdown()
	rows, err := s.ListOperationLogs(ctx, domain.AuditLogFilter{Actor: "app:operator", RequestID: "change-1"})
	require.NoError(t, err)
	require.Len(t, rows, 6)
	require.Equal(t, "failure", rows[0].Result)
	require.Equal(t, "conflict", rows[1].Result)
	require.Equal(t, "conflict", rows[4].Result)
	require.Equal(t, rev, rows[3].Revision)
	require.Zero(t, rows[2].Revision)
	raw, err := json.Marshal(rows)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "private-")
	rows, err = s.ListOperationLogs(ctx, domain.AuditLogFilter{Target: "user:alice", Operation: "AssignSubjectRole"})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "reader", rows[0].RoleCode)
	require.Equal(t, "default", rows[0].TenantID)
	require.Equal(t, "success", rows[0].Result)
	_, err = s.ListOperationLogs(ctx, domain.AuditLogFilter{TenantID: "other"})
	require.ErrorIs(t, err, errno.ErrForbidden)
	logs, err := s.ListAuditLogs(ctx, domain.AuditLogFilter{})
	require.NoError(t, err)
	require.Empty(t, logs)
	_, err = s.ListAuditLogs(ctx, domain.AuditLogFilter{RequestMode: "unknown"})
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
}

func BenchmarkReviewAuditPage(b *testing.B) {
	for _, count := range []int{100, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			s := repo.NewMemoryAuditStore()
			rows := make([]domain.AuditLog, count)
			for i := range rows {
				rows[i].TenantID = "t"
				rows[i].RequestMode = "typed"
			}
			ctx := b.Context()
			require.NoError(b, s.BatchInsertAuditLogs(ctx, rows))
			f := domain.AuditLogFilter{TenantID: "t", RequestMode: "typed", Limit: 25}
			b.ReportAllocs()
			for b.Loop() {
				got, err := s.ListAuditLogs(ctx, f)
				if err != nil || len(got) != 25 {
					b.Fatal(err, len(got))
				}
			}
		})
	}
}

func TestRequiredDecisionAudit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		fail bool
	}{{"confirmed", false}, {"unavailable", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			engine, err := core.NewEngine()
			require.NoError(t, err)
			set := policy.Set{Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}}, Policies: []policy.Policy{{
				ID: "read", Enabled: true, Effect: "allow", Subjects: []policy.Selector{{Kind: "user", ID: "alice"}}, Resources: []policy.Selector{{Kind: "doc", ID: "*"}}, Actions: []string{"read"},
			}}}
			require.NoError(t, engine.ReplacePolicySet("t", set))
			reg := metrics.NewRegistry()
			var sizes []int
			sink := &auditSink{MemoryAuditStore: repo.NewMemoryAuditStore(), insert: func(ctx context.Context, rows []domain.AuditLog) error {
				_, bounded := ctx.Deadline()
				require.True(t, bounded)
				sizes = append(sizes, len(rows))
				require.True(t, rows[0].Allowed)
				require.Equal(t, "check-1", rows[0].RequestID)
				if len(rows) > 1 {
					require.False(t, rows[1].Allowed)
				}
				if tc.fail {
					return errors.New("sensitive database detail")
				}
				return nil
			}}
			collector := NewAuditCollector(sink, AuditCollectorConfig{Required: true, Metrics: reg})
			s := NewService(engine, WithAuditRecorder(collector), WithMetrics(reg))
			req := core.NewRequest("t", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "doc", ID: "1"}, "read")
			other := req
			other.Subject = "bob"
			ctx := reqctx.WithRequestID(t.Context(), "check-1")
			single, singleErr := s.Check(ctx, req)
			batch, batchErr := s.BatchCheck(ctx, []core.Request{req, other})
			require.Equal(t, []int{1, 2}, sizes)
			collector.Shutdown()
			require.Equal(t, []int{1, 2}, sizes)
			if tc.fail {
				require.ErrorIs(t, singleErr, errno.ErrDependencyFailed)
				require.NotContains(t, singleErr.Error(), "sensitive")
				require.False(t, single.Allowed)
				require.ErrorIs(t, batchErr, errno.ErrDependencyFailed)
				require.Nil(t, batch)
				require.EqualValues(t, 3, reg.AuditDropped())
				require.Contains(t, reg.Render(), "authz_audit_blocked_total 2")
				require.Contains(t, reg.Render(), `effect="error",reason="audit unavailable"} 3`)
				require.NotContains(t, reg.Render(), `effect="allow"`)
			} else {
				require.NoError(t, singleErr)
				require.NoError(t, batchErr)
				require.True(t, single.Allowed)
				require.Len(t, batch, 2)
				require.Zero(t, reg.AuditDropped())
			}
		})
	}
}

func BenchmarkRequiredAudit(b *testing.B) {
	engine, err := core.NewEngine()
	require.NoError(b, err)
	sink := &auditSink{insert: func(_ context.Context, _ []domain.AuditLog) error { return nil }}
	for _, n := range []int{1, 100} {
		b.Run(fmt.Sprintf("items=%d", n), func(b *testing.B) {
			s := NewService(engine, WithAuditRecorder(NewAuditCollector(sink, AuditCollectorConfig{Required: true})))
			items := make([]core.Request, n)
			for i := range items {
				items[i] = core.Request{TenantID: "default", Subject: "alice", Resource: "doc:1", Action: "read"}
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, e := s.BatchCheck(b.Context(), items); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
