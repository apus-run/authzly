package svc_test

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
)

func BenchmarkBatchCheck(b *testing.B) {
	for _, distinct := range []int{1, 100} {
		b.Run(fmt.Sprintf("resources=%d", distinct), func(b *testing.B) {
			ctx := b.Context()
			mem := repo.NewMemoryStore()
			attrs := repo.NewMemoryAttributeStore()
			_, err := mem.AddABACPolicy("default", domain.ABACPolicy{ID: "owner", Resource: "*", Action: "read", Effect: domain.EffectAllow, Expression: "subject.id == resource.owner", Enabled: true})
			if err != nil {
				b.Fatal(err)
			}
			mgr, err := cache.NewTenantManager(mem)
			if err != nil {
				b.Fatal(err)
			}
			service := svc.NewService(mgr, svc.WithServiceAttributeStore(attrs))
			items := make([]core.Request, 100)
			for i := range items {
				id := strconv.Itoa(i % distinct)
				if i < distinct {
					_, putErr := attrs.UpsertAttributes(ctx, domain.AttributeSet{TenantID: "default", EntityType: domain.EntityTypeResource, EntityID: id, Attrs: map[string]any{"owner": "a"}})
					if putErr != nil {
						b.Fatal(putErr)
					}
				}
				items[i] = core.Request{Subject: "a", Resource: id, Action: "read"}
			}
			if _, warmErr := service.BatchCheck(ctx, items); warmErr != nil {
				b.Fatal(warmErr)
			}
			b.ReportAllocs()
			for b.Loop() {
				results, checkErr := service.BatchCheck(ctx, items)
				if checkErr != nil || len(results) != len(items) || !results[99].Allowed {
					b.Fatal(checkErr)
				}
			}
		})
	}
}
