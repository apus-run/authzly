package repo

import (
	"context"
	"sync"
	"time"

	"github.com/apus-run/authzly/internal/domain"
)

// AttributeStore persists managed subject/resource attributes for Push+Pull ABAC evaluation.
type AttributeStore interface {
	UpsertAttributes(ctx context.Context, attr domain.AttributeSet) (domain.AttributeSet, error)
	GetAttributes(ctx context.Context, tenantID string, entityType domain.EntityType, entityID string) (domain.AttributeSet, error)
	DeleteAttributes(ctx context.Context, tenantID string, entityType domain.EntityType, entityID string) error
}

// DecisionAttributes separates the two namespaces even when their IDs coincide.
type DecisionAttributes struct {
	Subjects, Resources map[string]domain.AttributeSet
}

// DecisionAttributeStore optionally reads both sides from one tenant snapshot.
// Missing IDs are omitted. Failure invalidates the entire read.
type DecisionAttributeStore interface {
	GetDecisionAttributes(ctx context.Context, tenantID string, subjects, resources []string) (DecisionAttributes, error)
}

// BatchAttributeStore optionally fetches one tenant and entity type in a single
// read. Missing IDs are omitted. Any read error fails the whole group.
type BatchAttributeStore interface {
	GetAttributesBatch(ctx context.Context, tenantID string, kind domain.EntityType, ids []string) (map[string]domain.AttributeSet, error)
}

var (
	_ AttributeStore      = (*MemoryAttributeStore)(nil)
	_ BatchAttributeStore = (*MemoryAttributeStore)(nil)
)

type attrKey struct {
	tenantID   string
	entityType domain.EntityType
	entityID   string
}

// MemoryAttributeStore is a concurrency-safe in-memory AttributeStore.
type MemoryAttributeStore struct {
	mu    sync.RWMutex
	items map[attrKey]domain.AttributeSet
}

// NewMemoryAttributeStore creates an empty in-memory AttributeStore.
func NewMemoryAttributeStore() *MemoryAttributeStore {
	return &MemoryAttributeStore{items: make(map[attrKey]domain.AttributeSet)}
}

func (s *MemoryAttributeStore) UpsertAttributes(_ context.Context, attr domain.AttributeSet) (domain.AttributeSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := domain.AttributeSet{
		TenantID:   attr.TenantID,
		EntityType: attr.EntityType,
		EntityID:   attr.EntityID,
		Attrs:      cloneMap(attr.Attrs),
		UpdatedAt:  time.Now().UTC(),
	}
	s.items[attrKey{tenantID: attr.TenantID, entityType: attr.EntityType, entityID: attr.EntityID}] = stored
	stored.Attrs = cloneMap(stored.Attrs)
	return stored, nil
}

func (s *MemoryAttributeStore) GetAttributes(_ context.Context, tenantID string, entityType domain.EntityType, entityID string) (domain.AttributeSet, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[attrKey{tenantID: tenantID, entityType: entityType, entityID: entityID}]
	if !ok {
		return domain.AttributeSet{}, domain.ErrNotFound
	}
	item.Attrs = cloneMap(item.Attrs)
	return item, nil
}

func (s *MemoryAttributeStore) GetAttributesBatch(ctx context.Context, tenantID string, kind domain.EntityType, ids []string) (map[string]domain.AttributeSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make(map[string]domain.AttributeSet, len(ids))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, id := range ids {
		if a, ok := s.items[attrKey{tenantID, kind, id}]; ok {
			a.Attrs = cloneMap(a.Attrs)
			out[id] = a
		}
	}
	return out, nil
}

func (s *MemoryAttributeStore) DeleteAttributes(_ context.Context, tenantID string, entityType domain.EntityType, entityID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := attrKey{tenantID: tenantID, entityType: entityType, entityID: entityID}
	if _, ok := s.items[key]; !ok {
		return domain.ErrNotFound
	}
	delete(s.items, key)
	return nil
}
