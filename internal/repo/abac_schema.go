package repo

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/apus-run/authzly/internal/domain"
)

// SchemaStore persists ABAC attribute schemas per tenant and resource type.
type SchemaStore interface {
	UpsertABACSchema(ctx context.Context, schema domain.ABACSchema) (domain.ABACSchema, error)
	GetABACSchema(ctx context.Context, tenantID, resourceType string) (domain.ABACSchema, error)
	ListABACSchemas(ctx context.Context, tenantID string) ([]domain.ABACSchema, error)
}

var _ SchemaStore = (*MemorySchemaStore)(nil)

type schemaKey struct {
	tenantID     string
	resourceType string
}

// MemorySchemaStore is a concurrency-safe in-memory SchemaStore.
type MemorySchemaStore struct {
	mu     sync.RWMutex
	nextID int64
	items  map[schemaKey]domain.ABACSchema
}

// NewMemorySchemaStore creates an empty in-memory SchemaStore.
func NewMemorySchemaStore() *MemorySchemaStore {
	return &MemorySchemaStore{items: make(map[schemaKey]domain.ABACSchema)}
}

func (s *MemorySchemaStore) UpsertABACSchema(_ context.Context, schema domain.ABACSchema) (domain.ABACSchema, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	key := schemaKey{tenantID: schema.TenantID, resourceType: schema.ResourceType}
	existing, exists := s.items[key]
	if exists {
		schema.ID = existing.ID
		schema.Version = existing.Version + 1
		schema.CreatedAt = existing.CreatedAt
	} else {
		s.nextID++
		schema.ID = s.nextID
		schema.Version = 1
		schema.CreatedAt = now
	}
	schema.UpdatedAt = now
	schema.SubjectSchema = cloneMap(schema.SubjectSchema)
	schema.ResourceSchema = cloneMap(schema.ResourceSchema)
	schema.EnvSchema = cloneMap(schema.EnvSchema)
	s.items[key] = schema
	return cloneSchema(schema), nil
}

func (s *MemorySchemaStore) GetABACSchema(_ context.Context, tenantID, resourceType string) (domain.ABACSchema, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[schemaKey{tenantID: tenantID, resourceType: resourceType}]
	if !ok {
		return domain.ABACSchema{}, domain.ErrNotFound
	}
	return cloneSchema(item), nil
}

func (s *MemorySchemaStore) ListABACSchemas(_ context.Context, tenantID string) ([]domain.ABACSchema, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.ABACSchema, 0)
	for k, v := range s.items {
		if tenantID == "" || k.tenantID == tenantID {
			out = append(out, cloneSchema(v))
		}
	}
	slices.SortFunc(out, func(a, b domain.ABACSchema) int {
		if c := strings.Compare(a.TenantID, b.TenantID); c != 0 {
			return c
		}
		return strings.Compare(a.ResourceType, b.ResourceType)
	})
	return out, nil
}

func cloneSchema(in domain.ABACSchema) domain.ABACSchema {
	in.SubjectSchema = cloneMap(in.SubjectSchema)
	in.ResourceSchema = cloneMap(in.ResourceSchema)
	in.EnvSchema = cloneMap(in.EnvSchema)
	return in
}
