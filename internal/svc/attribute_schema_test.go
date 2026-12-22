package svc

import (
	"context"
	"testing"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
)

func TestService_Check_PushPullAttributeMerge(t *testing.T) {
	ctx := context.Background()
	mem := repo.NewMemoryStore()
	attrs := repo.NewMemoryAttributeStore()
	schemas := repo.NewMemorySchemaStore()

	mgr, err := cache.NewTenantManager(mem)
	if err != nil {
		t.Fatalf("NewTenantManager: %v", err)
	}
	ctrl, err := NewControlService(
		repo.NewMemoryPolicyAdminStore(mem),
		cache.NoopNotifier{},
		mgr.Invalidate,
		WithAttributeStore(attrs),
		WithSchemaStore(schemas),
	)
	if err != nil {
		t.Fatalf("NewControlService: %v", err)
	}

	// Create an ABAC policy requiring subject.dept == resource.dept && subject.level >= 3
	_, _, err = ctrl.CreateABACPolicy(ctx, domain.ABACPolicy{
		ID:         "p-dept-match",
		TenantID:   "default",
		Name:       "dept-match",
		Resource:   "doc:1",
		Action:     "read",
		Effect:     domain.EffectAllow,
		Expression: `subject.dept == resource.dept && subject.level >= 3`,
		Priority:   10,
		Enabled:    true,
	})
	if err != nil {
		t.Fatalf("CreateABACPolicy: %v", err)
	}

	// Store managed (Pull) attributes for subject and resource.
	if _, err = ctrl.UpsertAttributes(ctx, domain.AttributeSet{
		TenantID:   "default",
		EntityType: domain.EntityTypeSubject,
		EntityID:   "user:alice",
		Attrs:      map[string]any{"dept": "eng", "level": 5},
	}); err != nil {
		t.Fatalf("UpsertAttributes(subject): %v", err)
	}
	if _, err = ctrl.UpsertAttributes(ctx, domain.AttributeSet{
		TenantID:   "default",
		EntityType: domain.EntityTypeResource,
		EntityID:   "doc:1",
		Attrs:      map[string]any{"dept": "eng"},
	}); err != nil {
		t.Fatalf("UpsertAttributes(resource): %v", err)
	}

	svc := NewService(mgr, WithServiceAttributeStore(attrs))

	// 1. Pure Pull: request sends no attributes, decision succeeds using stored Pull attributes.
	dec, err := svc.Check(ctx, core.Request{
		TenantID: "default",
		Subject:  "user:alice",
		Resource: "doc:1",
		Action:   "read",
	})
	if err != nil {
		t.Fatalf("Check(pull): %v", err)
	}
	if !dec.Allowed {
		t.Fatalf("expected allow from managed Pull attributes, got deny: %s", dec.Reason)
	}

	// 2. Push overrides Pull per key: Push dept="sales" overrides Pull dept="eng" while Pull level=5 remains.
	callerAttrs := map[string]any{"dept": "sales"}
	dec2, err := svc.Check(ctx, core.Request{
		TenantID:     "default",
		Subject:      "user:alice",
		Resource:     "doc:1",
		Action:       "read",
		SubjectAttrs: callerAttrs,
	})
	if err != nil {
		t.Fatalf("Check(push override): %v", err)
	}
	if dec2.Allowed {
		t.Fatalf("expected deny when Push dept overrides Pull dept")
	}
	if _, mutated := callerAttrs["level"]; mutated {
		t.Fatalf("caller SubjectAttrs map must not be mutated")
	}

	// 3. BatchCheck also applies Push+Pull merge.
	batch, err := svc.BatchCheck(ctx, []core.Request{
		{TenantID: "default", Subject: "user:alice", Resource: "doc:1", Action: "read"},
		{TenantID: "default", Subject: "user:alice", Resource: "doc:1", Action: "read", SubjectAttrs: map[string]any{"level": 1}},
	})
	if err != nil {
		t.Fatalf("BatchCheck: %v", err)
	}
	if len(batch) != 2 || !batch[0].Allowed || batch[1].Allowed {
		t.Fatalf("unexpected BatchCheck results: %+v", batch)
	}
}

func TestControlService_AttributesAndABACSchemas(t *testing.T) {
	ctx := context.Background()
	mem := repo.NewMemoryStore()
	ctrl, err := NewControlService(
		repo.NewMemoryPolicyAdminStore(mem),
		cache.NoopNotifier{},
		nil,
		WithAttributeStore(repo.NewMemoryAttributeStore()),
		WithSchemaStore(repo.NewMemorySchemaStore()),
	)
	if err != nil {
		t.Fatalf("NewControlService: %v", err)
	}

	// Managed attributes CRUD + validation.
	if _, err = ctrl.UpsertAttributes(ctx, domain.AttributeSet{
		EntityType: "invalid",
		EntityID:   "u1",
	}); err == nil {
		t.Fatalf("expected error for invalid entity_type")
	}

	saved, err := ctrl.UpsertAttributes(ctx, domain.AttributeSet{
		TenantID:   "default",
		EntityType: domain.EntityTypeSubject,
		EntityID:   "u1",
		Attrs:      map[string]any{"region": "cn-shanghai"},
	})
	if err != nil {
		t.Fatalf("UpsertAttributes: %v", err)
	}
	if saved.Attrs["region"] != "cn-shanghai" {
		t.Fatalf("unexpected saved attrs: %+v", saved.Attrs)
	}

	got, err := ctrl.GetAttributes(ctx, "default", domain.EntityTypeSubject, "u1")
	if err != nil || got.Attrs["region"] != "cn-shanghai" {
		t.Fatalf("GetAttributes failed: got=%+v err=%v", got, err)
	}

	if err = ctrl.DeleteAttributes(ctx, "default", domain.EntityTypeSubject, "u1"); err != nil {
		t.Fatalf("DeleteAttributes: %v", err)
	}
	if _, err = ctrl.GetAttributes(ctx, "default", domain.EntityTypeSubject, "u1"); err == nil {
		t.Fatalf("expected not found after delete")
	}

	// ABAC Schema CRUD + version increment.
	v1, err := ctrl.UpsertABACSchema(ctx, domain.ABACSchema{
		TenantID:       "default",
		ResourceType:   "order",
		SubjectSchema:  map[string]any{"dept": "string"},
		ResourceSchema: map[string]any{"amount": "int"},
		EnvSchema:      map[string]any{"ip": "string"},
	})
	if err != nil {
		t.Fatalf("UpsertABACSchema v1: %v", err)
	}
	if v1.Version != 1 {
		t.Fatalf("expected version 1, got %d", v1.Version)
	}

	v2, err := ctrl.UpsertABACSchema(ctx, domain.ABACSchema{
		TenantID:       "default",
		ResourceType:   "order",
		SubjectSchema:  map[string]any{"dept": "string", "level": "int"},
		ResourceSchema: map[string]any{"amount": "int"},
	})
	if err != nil {
		t.Fatalf("UpsertABACSchema v2: %v", err)
	}
	if v2.Version != 2 {
		t.Fatalf("expected version 2, got %d", v2.Version)
	}

	gotSchema, err := ctrl.GetABACSchema(ctx, "default", "order")
	if err != nil || gotSchema.Version != 2 {
		t.Fatalf("GetABACSchema failed: got=%+v err=%v", gotSchema, err)
	}

	list, err := ctrl.ListABACSchemas(ctx, "default")
	if err != nil || len(list) != 1 || list[0].ResourceType != "order" {
		t.Fatalf("ListABACSchemas failed: list=%+v err=%v", list, err)
	}
}
