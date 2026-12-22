// Command standalone demonstrates a remote gRPC AuthzService consumed via sdk/go and plugins/http.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
	httpplugin "github.com/apus-run/authzly/plugins/http"
	authzsdk "github.com/apus-run/authzly/sdk/go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	const documentResource, editorRole = "doc", "editor"
	ctx := context.Background()

	// 1. Start an in-process standalone gRPC AuthzService backed by memory storage.
	mem := repo.NewMemoryStore()
	mem.UpsertTenant(domain.Tenant{
		ID:           "acme",
		Name:         "Acme Corp",
		DecisionMode: domain.DecisionModeHybridDenyOverrides,
	})
	if _, err := mem.AddRolePolicy("acme", domain.RolePolicyRule{
		RoleCode: editorRole, Resource: documentResource, Action: "read", Effect: domain.EffectAllow,
	}); err != nil {
		return fmt.Errorf("add role policy: %w", err)
	}
	if _, err := mem.AddRolePolicy("acme", domain.RolePolicyRule{
		RoleCode: editorRole, Resource: documentResource, Action: "write", Effect: domain.EffectAllow,
	}); err != nil {
		return fmt.Errorf("add role policy: %w", err)
	}
	if _, err := mem.AddSubjectRole("acme", domain.SubjectRoleBinding{
		SubjectID: "user:bob", RoleCode: editorRole,
	}); err != nil {
		return fmt.Errorf("add subject role: %w", err)
	}

	mgr, err := cache.NewTenantManager(mem)
	if err != nil {
		return fmt.Errorf("init tenant manager: %w", err)
	}
	service := svc.NewService(mgr)

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	authzv1.RegisterAuthzServiceServer(srv, authzgrpc.NewHandler(service))
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	// 2. Connect via sdk/go implementing core.Authorizer & core.PermissionLister.
	// In production, replace WithDialOptions(bufconn) with WithTarget("authzly.internal:9090").
	client, err := authzsdk.New(
		authzsdk.WithTarget("passthrough:///bufnet"),
		authzsdk.WithTenant("acme"),
		authzsdk.WithInsecure(),
		authzsdk.WithDialOptions(grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		})),
	)
	if err != nil {
		return fmt.Errorf("new sdk client: %w", err)
	}
	defer func() { _ = client.Close() }()

	dec, err := client.Check(ctx, core.Request{
		Subject:  "user:bob",
		Resource: documentResource,
		Action:   "write",
	})
	if err != nil {
		return fmt.Errorf("remote check: %w", err)
	}
	fmt.Printf("Standalone SDK Check: allowed=%v reason=%s\n", dec.Allowed, dec.Reason)

	perms, err := client.ListSubjectPermissions(ctx, "acme", "user:bob")
	if err != nil {
		return fmt.Errorf("list subject permissions: %w", err)
	}
	fmt.Printf("Subject permissions count: %d (roles=%v)\n", len(perms.Permissions), perms.Roles)

	// 3. Use the remote SDK client seamlessly with plugins/http.
	handler := httpplugin.Middleware(client, documentResource, "read")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/docs/1", http.NoBody)
	req.Header.Set("X-Subject-ID", "user:bob")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	fmt.Printf("net/http Middleware GET /docs/1: status=%d\n", rec.Code)
	return nil
}
