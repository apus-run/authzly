package svc

import (
	"context"
	"errors"
	"fmt"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
)

type attributeReads struct {
	ids    []string
	first  map[string]int
	values map[string]domain.AttributeSet
}

func (r *attributeReads) add(id string, index int) {
	if r.first == nil {
		r.first = make(map[string]int)
	}
	if _, ok := r.first[id]; !ok {
		r.first[id] = index
		r.ids = append(r.ids, id)
	}
}

// Keep the read plan request-local. Only store data is shared between items,
// never caller-supplied attributes or a decision.
func (s *Service) enrichBatch(ctx context.Context, items []core.Request) error {
	type tenantReads struct {
		subjects, resources attributeReads
		indexes             []int
	}
	groups := make(map[string]*tenantReads)
	var order []string
	for i := range items {
		req := &items[i]
		group := groups[req.TenantID]
		if group == nil {
			group = &tenantReads{}
			groups[req.TenantID] = group
			order = append(order, req.TenantID)
		}
		group.indexes = append(group.indexes, i)
		group.subjects.add(req.SubjectKey(), i)
		group.resources.add(req.ResourceKey(), i)
	}
	store, combined := s.attrs.(repo.DecisionAttributeStore)
	for _, tenant := range order {
		group := groups[tenant]
		if combined {
			if err := ctx.Err(); err != nil {
				return err
			}
			attrs, err := store.GetDecisionAttributes(ctx, tenant, group.subjects.ids, group.resources.ids)
			if err != nil {
				return fmt.Errorf("items[%d]: pull decision attributes: %w", group.indexes[0], err)
			}
			group.subjects.values, group.resources.values = attrs.Subjects, attrs.Resources
		} else {
			if err := group.subjects.load(ctx, s.attrs, tenant, domain.EntityTypeSubject); err != nil {
				return err
			}
			if err := group.resources.load(ctx, s.attrs, tenant, domain.EntityTypeResource); err != nil {
				return err
			}
		}
		for _, i := range group.indexes {
			req := &items[i]
			sk, rk := req.SubjectKey(), req.ResourceKey()
			subject := group.subjects.values[sk].Attrs
			resource := group.resources.values[rk].Attrs
			*req = applyAttributes(ctx, *req, subject, resource)
		}
	}
	return nil
}

func (r *attributeReads) load(ctx context.Context, store repo.AttributeStore, tenant string, kind domain.EntityType) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bulk, ok := store.(repo.BatchAttributeStore); ok {
		values, err := bulk.GetAttributesBatch(ctx, tenant, kind, r.ids)
		if err != nil {
			return fmt.Errorf("items[%d]: pull %s attributes: %w", r.first[r.ids[0]], kind, err)
		}
		r.values = values
		return nil
	}
	r.values = make(map[string]domain.AttributeSet, len(r.ids))
	for _, id := range r.ids {
		a, err := store.GetAttributes(ctx, tenant, kind, id)
		if errors.Is(err, domain.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("items[%d]: pull %s attributes: %w", r.first[id], kind, err)
		}
		r.values[id] = a
	}
	return nil
}
