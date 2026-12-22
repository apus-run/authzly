// Package authzsdk provides a Go gRPC client implementing core.Authorizer and core.PermissionLister.
package authzsdk

import (
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	defaultTimeout    = 3 * time.Second
	defaultMaxRetries = 2
	defaultRetryDelay = 50 * time.Millisecond
)

type config struct {
	target      string
	apiKey      string
	tenantID    string
	timeout     time.Duration
	maxRetries  int
	retryDelay  time.Duration
	dialOptions []grpc.DialOption
}

// Option configures a remote authzly Client.
type Option func(*config)

// WithTarget sets the gRPC server address (e.g. "127.0.0.1:9090" or "passthrough:///bufnet").
func WithTarget(target string) Option {
	return func(c *config) { c.target = target }
}

// WithAPIKey configures the M2M "<key_id>.<secret>" credential sent via Authorization metadata.
func WithAPIKey(apiKey string) Option {
	return func(c *config) { c.apiKey = apiKey }
}

// WithTenant sets the default tenant ID applied when Request.TenantID is empty.
func WithTenant(tenantID string) Option {
	return func(c *config) { c.tenantID = tenantID }
}

// WithTimeout sets the per-RPC timeout (defaults to 3s).
func WithTimeout(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithMaxRetries sets the maximum number of retry attempts on transient gRPC errors (defaults to 2).
func WithMaxRetries(n int) Option {
	return func(c *config) {
		if n >= 0 {
			c.maxRetries = n
		}
	}
}

// WithCacheTTL remains for source compatibility. It has no effect.
//
// Deprecated: remove this option. Only the server can verify revocation,
// managed attributes and time boundaries before making a decision.
func WithCacheTTL(_ time.Duration) Option {
	return func(*config) {}
}

// WithDialOptions appends custom gRPC dial options (e.g. TLS credentials or custom dialers).
func WithDialOptions(opts ...grpc.DialOption) Option {
	return func(c *config) {
		c.dialOptions = append(c.dialOptions, opts...)
	}
}

// WithInsecure configures plaintext gRPC transport (intended for loopback/local development).
func WithInsecure() Option {
	return func(c *config) {
		c.dialOptions = append(c.dialOptions, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
}
