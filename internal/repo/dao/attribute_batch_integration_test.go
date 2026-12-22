//go:build integration

package dao_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo/dao"
)

func TestAttributeBatchPostgres(t *testing.T) {
	conn := postgresTestDB(t)
	ctx := t.Context()
	require.NoError(t, conn.Exec("INSERT INTO authz_tenants(id,name) VALUES ('other','Other')").Error)
	store := dao.NewAttributeDAO(testDBProvider{conn: conn})
	for _, tenant := range []string{"default", "other"} {
		for _, kind := range []domain.EntityType{domain.EntityTypeSubject, domain.EntityTypeResource} {
			for _, id := range []string{"1", "2", "3"} {
				_, err := store.UpsertAttributes(ctx, domain.AttributeSet{TenantID: tenant, EntityType: kind, EntityID: id, Attrs: map[string]any{"owner": tenant + string(kind) + id}})
				require.NoError(t, err)
			}
		}
	}
	rows, err := store.GetAttributesBatch(ctx, "default", domain.EntityTypeSubject, []string{"1", "1", "2", "4"})
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for _, id := range []string{"1", "2"} {
		require.Equal(t, "defaultsubject"+id, rows[id].Attrs["owner"])
	}
	empty, err := store.GetAttributesBatch(ctx, "default", domain.EntityTypeSubject, nil)
	require.NoError(t, err)
	require.Empty(t, empty)

	result, err := store.GetDecisionAttributes(ctx, "default", []string{"1", "1", "2"}, []string{"2", "missing"})
	require.NoError(t, err)
	require.Len(t, result.Subjects, 2)
	require.Len(t, result.Resources, 1)
	require.Equal(t, "defaultsubject2", result.Subjects["2"].Attrs["owner"])
	require.Equal(t, "defaultresource2", result.Resources["2"].Attrs["owner"])
	single, err := store.GetDecisionAttributes(ctx, "other", nil, []string{"3"})
	require.NoError(t, err)
	require.Empty(t, single.Subjects)
	require.Len(t, single.Resources, 1)
	require.Equal(t, "otherresource3", single.Resources["3"].Attrs["owner"])
	single, err = store.GetDecisionAttributes(ctx, "default", []string{"1"}, nil)
	require.NoError(t, err)
	require.Len(t, single.Subjects, 1)
	require.Empty(t, single.Resources)
	require.Equal(t, "defaultsubject1", single.Subjects["1"].Attrs["owner"])
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = store.GetDecisionAttributes(canceled, "default", []string{"1"}, nil)
	require.ErrorIs(t, err, context.Canceled)
	none, err := store.GetDecisionAttributes(canceled, "default", nil, nil)
	require.NoError(t, err)
	require.Empty(t, none.Resources)
	require.Empty(t, none.Subjects)
}

func BenchmarkPostgresDecisionAttributes(b *testing.B) {
	conn := postgresTestDB(b)
	ctx := b.Context()
	store := dao.NewAttributeDAO(testDBProvider{conn: conn})
	for _, kind := range []domain.EntityType{domain.EntityTypeSubject, domain.EntityTypeResource} {
		_, err := store.UpsertAttributes(ctx, domain.AttributeSet{TenantID: "default", EntityType: kind, EntityID: "1", Attrs: map[string]any{"team": "blue"}})
		require.NoError(b, err)
	}
	benchmarkAttributeRead(b, store, "1", nil)
}

func BenchmarkPostgresDecisionAttributesMissing(b *testing.B) {
	// Match the production logger's treatment of absent optional attributes.
	conn := postgresTestDB(b).Session(&gorm.Session{Logger: logger.Discard})
	store := dao.NewAttributeDAO(testDBProvider{conn: conn})
	benchmarkAttributeRead(b, store, "missing", domain.ErrNotFound)
}

func benchmarkAttributeRead(b *testing.B, store *dao.AttributeDAO, id string, wantErr error) {
	b.Helper()
	ctx := b.Context()
	ids := []string{id}
	b.Run("separate", func(b *testing.B) {
		for b.Loop() {
			for _, kind := range []domain.EntityType{domain.EntityTypeSubject, domain.EntityTypeResource} {
				if _, err := store.GetAttributes(ctx, "default", kind, id); !errors.Is(err, wantErr) {
					b.Fatalf("lookup returned %v, want %v", err, wantErr)
				}
			}
		}
	})
	b.Run("combined", func(b *testing.B) {
		for b.Loop() {
			if _, err := store.GetDecisionAttributes(ctx, "default", ids, ids); err != nil {
				b.Fatal(err)
			}
		}
	})
}
