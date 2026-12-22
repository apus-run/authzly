package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/apus-run/gala/components/rdb"
	"github.com/redis/go-redis/v9"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/metrics"
)

// ChangeNotifier broadcasts and receives policy invalidation events across instances.
type ChangeNotifier interface {
	Publish(ctx context.Context, event domain.PolicyChangeEvent) error
	Subscribe(ctx context.Context, handler func(domain.PolicyChangeEvent)) error
}

// PolicyChangedChannel is the Redis Pub/Sub channel used for cross-instance revision broadcasts.
const PolicyChangedChannel = "authz:policy:changed"

var (
	_ ChangeNotifier = (*RedisNotifier)(nil)
	_ ChangeNotifier = NoopNotifier{}
)

// RedisNotifier broadcasts and subscribes to PolicyChangeEvent messages via Redis Pub/Sub.
type RedisNotifier struct {
	client     redis.UniversalClient
	channel    string
	subscribed atomic.Pointer[time.Time]
}

// NewRedisNotifier creates a RedisNotifier from a Gala rdb.Provider.
func NewRedisNotifier(provider rdb.Provider) (*RedisNotifier, error) {
	return NewRedisNotifierOnChannel(provider, PolicyChangedChannel)
}

// NewRedisNotifierOnChannel isolates deployments sharing a broker. Redis DB
// numbers do not scope Pub/Sub; an empty channel keeps the legacy name.
func NewRedisNotifierOnChannel(provider rdb.Provider, channel string) (*RedisNotifier, error) {
	if strings.TrimSpace(channel) == "" {
		channel = PolicyChangedChannel
	}
	if provider == nil {
		return nil, errors.New("cache: redis provider is nil")
	}
	raw, ok := rdb.Unwrap(provider)
	if !ok {
		return nil, errors.New("cache: unsupported redis provider")
	}
	return &RedisNotifier{
		client:  raw,
		channel: channel,
	}, nil
}

// Publish serializes and publishes a policy change event.
func (n *RedisNotifier) Publish(ctx context.Context, event domain.PolicyChangeEvent) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("cache: marshal change event: %w", err)
	}
	if err := n.client.Publish(ctx, n.channel, payload).Err(); err != nil {
		return fmt.Errorf("cache: publish change event: %w", err)
	}
	return nil
}

// CanReuse excludes leases from before the latest subscription confirmation.
// A reconnect can miss changes even if the previous lease has not expired.
func (n *RedisNotifier) CanReuse(checkedAt time.Time) bool {
	since := n.subscribed.Load()
	return since != nil && !checkedAt.Before(*since)
}

// Subscribe uses Receive so a disconnect immediately ends the current lease.
// The subscriber owns retries. Closing the socket unblocks Receive on shutdown.
func (n *RedisNotifier) Subscribe(ctx context.Context, handler func(domain.PolicyChangeEvent)) error {
	sub := n.client.Subscribe(ctx, n.channel)
	closeSub := func() { _ = sub.Close() }
	stop := context.AfterFunc(ctx, closeSub)
	defer func() {
		if n.subscribed.Swap(nil) != nil {
			metrics.Default.AddSubscriptions(-1)
		}
		if stop() {
			closeSub()
		}
	}()
	for {
		item, err := sub.Receive(ctx)
		if err != nil {
			return fmt.Errorf("cache: receive %s: %w", n.channel, err)
		}
		switch msg := item.(type) {
		case *redis.Subscription:
			if msg.Kind == "subscribe" && msg.Channel == n.channel {
				now := time.Now()
				if n.subscribed.Swap(&now) == nil {
					metrics.Default.AddSubscriptions(1)
				}
			}
		case *redis.Message:
			var ev domain.PolicyChangeEvent
			if handler != nil && json.Unmarshal([]byte(msg.Payload), &ev) == nil &&
				strings.TrimSpace(ev.TenantID) != "" && ev.Revision >= 0 {
				handler(ev)
			}
		}
	}
}

// NoopNotifier is a no-op ChangeNotifier for Standalone or test environments without Redis.
type NoopNotifier struct{}

// Publish is a no-op.
func (NoopNotifier) Publish(context.Context, domain.PolicyChangeEvent) error { return nil }

// Subscribe blocks until ctx is canceled.
func (NoopNotifier) Subscribe(ctx context.Context, _ func(domain.PolicyChangeEvent)) error {
	<-ctx.Done()
	return ctx.Err()
}
