package repo

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/apus-run/authzly/internal/domain"
)

// AppStore manages M2M application credentials in authz_apps.
type AppStore interface {
	CreateApp(ctx context.Context, app domain.App) (domain.App, error)
	ListApps(ctx context.Context, tenantID string) ([]domain.App, error)
	GetAppByKeyID(ctx context.Context, keyID string) (domain.App, error)
	RevokeApp(ctx context.Context, tenantID, keyID string) error
}

var _ AppStore = (*MemoryAppStore)(nil)

// MemoryAppStore is a concurrency-safe in-memory AppStore for tests and standalone mode.
type MemoryAppStore struct {
	mu     sync.RWMutex
	nextID int64
	byKey  map[string]domain.App
}

// NewMemoryAppStore constructs an empty MemoryAppStore.
func NewMemoryAppStore() *MemoryAppStore {
	return &MemoryAppStore{
		nextID: 1,
		byKey:  make(map[string]domain.App),
	}
}

func (s *MemoryAppStore) CreateApp(_ context.Context, app domain.App) (domain.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.byKey[app.KeyID]; exists {
		return domain.App{}, domain.ErrConflict
	}
	now := time.Now().UTC()
	app.ID = s.nextID
	s.nextID++
	if app.Status == "" {
		app.Status = domain.AppStatusActive
	}
	app.CreatedAt = now
	app.UpdatedAt = now
	s.byKey[app.KeyID] = app
	return app, nil
}

func (s *MemoryAppStore) ListApps(_ context.Context, tenantID string) ([]domain.App, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.App, 0)
	for key := range s.byKey {
		app := s.byKey[key]
		if tenantID == "" || app.TenantID == tenantID {
			out = append(out, app)
		}
	}
	slices.SortFunc(out, func(a, b domain.App) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *MemoryAppStore) GetAppByKeyID(_ context.Context, keyID string) (domain.App, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	app, ok := s.byKey[keyID]
	if !ok {
		return domain.App{}, domain.ErrNotFound
	}
	return app, nil
}

func (s *MemoryAppStore) RevokeApp(_ context.Context, tenantID, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.byKey[keyID]
	if !ok || (tenantID != "" && app.TenantID != tenantID) {
		return domain.ErrNotFound
	}
	app.Status = domain.AppStatusRevoked
	app.UpdatedAt = time.Now().UTC()
	s.byKey[keyID] = app
	return nil
}
