package bootstrap

import "context"

//go:generate go tool mockgen -source=./types.go -destination=./mocks/types.mock.go -package=bootstrapmocks -typed

// TaskRuntime manages a background worker lifecycle started before serving traffic
// and shut down gracefully on exit.
type TaskRuntime interface {
	StartContext(ctx context.Context) error
	Shutdown()
}
