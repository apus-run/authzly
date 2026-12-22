package cache

import (
	"context"
	"sync"
	"time"

	"github.com/apus-run/gala/components/logger"

	"github.com/apus-run/authzly/internal/domain"
)

// Subscriber runs the notification stream alongside the server. Periodic
// revision checks remain active during startup and reconnects.
type Subscriber struct {
	notifier ChangeNotifier
	handle   func(domain.PolicyChangeEvent)
	mu       sync.Mutex
	cancel   context.CancelFunc
	done     chan struct{}
}

func NewSubscriber(notifier ChangeNotifier, manager *TenantManager) *Subscriber {
	return &Subscriber{notifier: notifier, handle: manager.Invalidate}
}

func (s *Subscriber) StartContext(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return nil
	}
	ctx, s.cancel = context.WithCancel(ctx)
	s.done = make(chan struct{})
	go s.consume(ctx)
	return nil
}

func (s *Subscriber) consume(ctx context.Context) {
	defer close(s.done)
	for ctx.Err() == nil {
		// Subscribe blocks until cancellation, a closed stream or a connection error.
		if err := s.notifier.Subscribe(ctx, s.handle); err != nil && ctx.Err() == nil {
			logger.Warn("policy subscription failed, retrying", logger.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (s *Subscriber) Shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		<-s.done
		s.cancel = nil
	}
}
