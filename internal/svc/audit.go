package svc

import (
	"context"
	"sync"
	"time"

	"github.com/apus-run/gala/components/logger"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/pkg/errno"
)

const (
	defaultAuditBufferSize    = 4096
	defaultAuditBatchSize     = 100
	defaultAuditFlushInterval = 500 * time.Millisecond
	auditFlushTimeout         = 5 * time.Second
)

// AuditRecorder receives authorization decision audit records asynchronously.
type AuditRecorder interface {
	Record(entry domain.AuditLog)
}

// AuditCollectorConfig configures AuditCollector buffering and batching behavior.
type AuditCollectorConfig struct {
	Required      bool
	BufferSize    int
	BatchSize     int
	FlushInterval time.Duration
	Metrics       *metrics.Registry
}

// Keep ordinary decisions inline. Only administrative writes need the optional pointer.
type auditEntry struct {
	decision  domain.AuditLog
	operation *domain.OperationLog
}

// AuditCollector buffers decisions and operations, then writes separate batches to each store.
// It implements bootstrap.TaskRuntime so App.RunContext starts and drains it gracefully.
type AuditCollector struct {
	required      bool
	store         repo.AuditStore
	operations    repo.OperationStore
	batchSize     int
	flushInterval time.Duration
	metrics       *metrics.Registry

	mu      sync.RWMutex
	started bool
	closed  bool
	ch      chan auditEntry
	done    chan struct{}
}

// NewAuditCollector uses operation auditing when the store supports it.
func NewAuditCollector(store repo.AuditStore, cfg AuditCollectorConfig) *AuditCollector {
	bufSize := cfg.BufferSize
	if bufSize <= 0 {
		bufSize = defaultAuditBufferSize
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = defaultAuditBatchSize
	}
	flushInterval := cfg.FlushInterval
	if flushInterval <= 0 {
		flushInterval = defaultAuditFlushInterval
	}
	reg := cfg.Metrics
	if reg == nil {
		reg = metrics.Default
	}
	operations, _ := store.(repo.OperationStore)
	return &AuditCollector{
		required:      cfg.Required,
		operations:    operations,
		store:         store,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		metrics:       reg,
		ch:            make(chan auditEntry, bufSize),
		done:          make(chan struct{}),
	}
}

// confirm bypasses the queue. One BatchCheck maps to one database batch.
func (c *AuditCollector) confirm(ctx context.Context, rows []domain.AuditLog) error {
	start := time.Now()
	defer func() { c.metrics.ObserveStage(metrics.Audit, time.Since(start)) }()
	auditCtx, cancel := context.WithTimeout(ctx, auditFlushTimeout)
	defer cancel()
	if c.store == nil || c.store.BatchInsertAuditLogs(auditCtx, rows) != nil {
		c.metrics.IncAuditBlocked()
		c.metrics.IncAuditDropped(uint64(len(rows)))
		return errno.ErrDependencyFailed.WithMessage("decision audit unavailable")
	}
	return nil
}

// Record enqueues an audit entry without blocking. If the buffer is full or closed,
// the entry is dropped and authz_audit_dropped_total is incremented.
func (c *AuditCollector) Record(entry domain.AuditLog) {
	if c == nil || c.store == nil {
		return
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	c.enqueue(auditEntry{decision: entry.Clone()})
}

// RecordOperation uses the same bounded queue and shutdown barrier.
func (c *AuditCollector) RecordOperation(entry domain.OperationLog) {
	if c == nil || c.operations == nil {
		return
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	c.enqueue(auditEntry{operation: &entry})
}

func (c *AuditCollector) enqueue(entry auditEntry) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		c.metrics.IncAuditDropped(1)
		return
	}
	select {
	case c.ch <- entry:
	default:
		c.metrics.IncAuditDropped(1)
	}
	c.mu.RUnlock()
}

// StartContext starts the background batch writer goroutine.
func (c *AuditCollector) StartContext(ctx context.Context) error {
	if c == nil || c.store == nil {
		return nil
	}
	c.mu.Lock()
	if c.started || c.closed {
		c.mu.Unlock()
		return nil
	}
	c.started = true
	c.mu.Unlock()

	// Drain queued writes even after the server context is canceled.
	go c.run(context.WithoutCancel(ctx))
	return nil
}

// Shutdown stops accepting new records and blocks until all buffered entries are flushed to storage.
func (c *AuditCollector) Shutdown() {
	if c == nil || c.store == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		<-c.done
		return
	}
	c.closed = true
	wasStarted := c.started
	close(c.ch)
	c.mu.Unlock()

	if wasStarted {
		<-c.done
		return
	}
	c.run(context.Background())
}

func (c *AuditCollector) run(ctx context.Context) {
	defer close(c.done)
	ticker := time.NewTicker(c.flushInterval)
	defer ticker.Stop()

	decisions := make([]domain.AuditLog, 0, c.batchSize)
	var operations []domain.OperationLog
	flush := func() {
		if len(decisions) > 0 {
			flushAudit(ctx, c.metrics, decisions, c.store.BatchInsertAuditLogs)
			clear(decisions)
			decisions = decisions[:0]
		}
		if len(operations) > 0 {
			flushAudit(ctx, c.metrics, operations, c.operations.BatchInsertOperationLogs)
			clear(operations)
			operations = operations[:0]
		}
	}

	for {
		select {
		case entry, ok := <-c.ch:
			if !ok {
				flush()
				return
			}
			if entry.operation != nil {
				operations = append(operations, *entry.operation)
			} else {
				decisions = append(decisions, entry.decision)
			}
			if len(decisions)+len(operations) >= c.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func flushAudit[T any](parent context.Context, reg *metrics.Registry, batch []T, write func(context.Context, []T) error) {
	ctx, cancel := context.WithTimeout(parent, auditFlushTimeout)
	defer cancel()
	start := time.Now()
	err := write(ctx, batch)
	reg.ObserveStage(metrics.Audit, time.Since(start))
	if err != nil {
		reg.IncAuditDropped(uint64(len(batch)))
		logger.Error("audit collector batch flush failed", logger.Int("count", len(batch)))
	}
}
