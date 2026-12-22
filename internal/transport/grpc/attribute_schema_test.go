package grpc

import (
	"context"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
)

func TestControlHandler_GRPC_AttributesAndSchemas(t *testing.T) {
	ctx := context.Background()
	mem := repo.NewMemoryStore()
	ctrlSvc, err := svc.NewControlService(
		repo.NewMemoryPolicyAdminStore(mem),
		cache.NoopNotifier{},
		nil,
		svc.WithAttributeStore(repo.NewMemoryAttributeStore()),
		svc.WithSchemaStore(repo.NewMemorySchemaStore()),
	)
	if err != nil {
		t.Fatalf("NewControlService: %v", err)
	}
	h := NewControlHandler(ctrlSvc)

	attrStruct, err := structpb.NewStruct(map[string]any{"dept": "sec", "clearance": 4})
	if err != nil {
		t.Fatalf("NewStruct: %v", err)
	}
	upResp, err := h.UpsertAttributes(ctx, &authzv1.UpsertAttributesRequest{
		TenantId:   "default",
		EntityType: "subject",
		EntityId:   "u-9",
		Attrs:      attrStruct,
	})
	if err != nil {
		t.Fatalf("UpsertAttributes: %v", err)
	}
	if upResp.GetAttributes().GetAttrs().AsMap()["dept"] != "sec" {
		t.Fatalf("unexpected attrs: %+v", upResp.GetAttributes().GetAttrs().AsMap())
	}

	getResp, err := h.GetAttributes(ctx, &authzv1.GetAttributesRequest{
		TenantId:   "default",
		EntityType: "subject",
		EntityId:   "u-9",
	})
	if err != nil || getResp.GetAttributes().GetEntityId() != "u-9" {
		t.Fatalf("GetAttributes: resp=%+v err=%v", getResp, err)
	}

	if _, err = h.DeleteAttributes(ctx, &authzv1.DeleteAttributesRequest{
		TenantId:   "default",
		EntityType: "subject",
		EntityId:   "u-9",
	}); err != nil {
		t.Fatalf("DeleteAttributes: %v", err)
	}

	subjSchema, _ := structpb.NewStruct(map[string]any{"dept": "string"})
	resSchema, _ := structpb.NewStruct(map[string]any{"owner": "string"})
	scResp, err := h.UpsertABACSchema(ctx, &authzv1.UpsertABACSchemaRequest{
		TenantId:       "default",
		ResourceType:   "ticket",
		SubjectSchema:  subjSchema,
		ResourceSchema: resSchema,
	})
	if err != nil || scResp.GetSchema().GetVersion() != 1 {
		t.Fatalf("UpsertABACSchema: resp=%+v err=%v", scResp, err)
	}

	listResp, err := h.ListABACSchemas(ctx, &authzv1.ListABACSchemasRequest{TenantId: "default"})
	if err != nil || len(listResp.GetSchemas()) != 1 {
		t.Fatalf("ListABACSchemas: resp=%+v err=%v", listResp, err)
	}
}
