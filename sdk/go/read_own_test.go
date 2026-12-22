package authzsdk_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/rest"
	errmw "github.com/apus-run/authzly/pkg/httpx/middlewares/error"
	authzsdk "github.com/apus-run/authzly/sdk/go"
)

// Use the published example as the contract across independent embedded and
// server engines. Only the server reads managed values from the store.
func TestReadOwnContract(t *testing.T) {
	raw, err := os.ReadFile("../../examples/policies/policy.json")
	require.NoError(t, err)
	var doc struct {
		Tenant string     `json:"tenant_id"`
		Set    policy.Set `json:"policy_set"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	local, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, local.ReplacePolicySet(doc.Tenant, doc.Set))
	require.NoError(t, local.RBAC().AddRoleForUser(doc.Tenant, "user:alice", "role:reader"))

	mem := repo.NewMemoryStore()
	admin := repo.NewMemoryPolicyAdminStore(mem)
	_, err = admin.ReplacePolicySet(t.Context(), doc.Tenant, 1, doc.Set)
	require.NoError(t, err)
	revision, err := mem.AddSubjectRole(doc.Tenant, domain.SubjectRoleBinding{SubjectID: "user:alice", RoleCode: "reader"})
	require.NoError(t, err)
	manager, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	attrs := repo.NewMemoryAttributeStore()
	service := svc.NewService(manager, svc.WithServiceAttributeStore(attrs))
	router := gin.New()
	router.Use(errmw.NewBuilder().Build())
	rest.NewHandler(service).RegisterRoutes(router)
	dial := serveTestGRPC(t, service)
	const target = "passthrough:///read-own"
	sdk, err := authzsdk.New(authzsdk.WithTarget(target), authzsdk.WithInsecure(), authzsdk.WithTenant(doc.Tenant), authzsdk.WithDialOptions(dial))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sdk.Close()) })
	conn, err := grpc.NewClient(target, dial, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	rpc := authzv1.NewAuthzServiceClient(conn)

	// The same store keys do not imply the same request model.
	legacy := core.Request{TenantID: doc.Tenant, Subject: "user:alice", Resource: "doc:42", Action: "read"}
	legacyCode, legacyBody := checkHTTP(t, router, legacy)
	require.Equal(t, http.StatusOK, legacyCode)
	require.False(t, legacyBody.Typed)
	require.False(t, legacyBody.Allowed)

	// Serialize mutations of doc:42 to exercise an ownership change at the same revision.
	for _, tc := range []struct {
		name, subject, owner, resource string
		allow, invalid                 bool
	}{
		{"reader owns document", "alice", "alice", "42", true, false},
		{"document transferred", "alice", "bob", "42", false, false},
		{"owner lacks role", "bob", "bob", "42", false, false},
		{"missing managed owner", "alice", "", "43", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := core.NewRequest(doc.Tenant, core.Subject{Kind: "user", ID: tc.subject}, core.Resource{Kind: "doc", ID: tc.resource}, "read")
			req.Explain = true
			var managed map[string]any
			if tc.owner != "" {
				managed = map[string]any{"owner": tc.owner}
				_, writeErr := attrs.UpsertAttributes(t.Context(), domain.AttributeSet{
					TenantID: doc.Tenant, EntityType: domain.EntityTypeResource, EntityID: req.ResourceKey(), Attrs: managed,
				})
				require.NoError(t, writeErr)
			}
			want, localErr := local.Check(t.Context(), req.WithManagedAttributes(nil, managed))
			remote, sdkErr := sdk.Check(t.Context(), req)
			wire, rpcErr := rpc.Check(t.Context(), &authzv1.CheckRequest{
				Explain: true, TenantId: doc.Tenant, SubjectKind: "user", Subject: tc.subject, ResourceKind: "doc", Resource: tc.resource, Action: "read",
			})
			code, body := checkHTTP(t, router, req)
			require.Equal(t, tc.allow, want.Allowed)
			if tc.invalid {
				require.ErrorIs(t, localErr, core.ErrInvalidInput)
				require.Equal(t, codes.InvalidArgument, status.Code(sdkErr))
				require.Equal(t, codes.InvalidArgument, status.Code(rpcErr))
				require.False(t, remote.Allowed)
				require.Equal(t, http.StatusBadRequest, code)
				return
			}
			require.NoError(t, localErr)
			require.NoError(t, sdkErr)
			require.NoError(t, rpcErr)
			require.Equal(t, http.StatusOK, code)
			require.True(t, wire.GetTyped())
			require.True(t, body.Typed)
			require.Equal(t, revision, remote.Revision)
			require.Equal(t, remote.Revision, wire.GetRevision())
			require.Equal(t, remote.Revision, body.Revision)
			want.Revision = remote.Revision
			require.Equal(t, want, remote)
			require.Equal(t, want.Sources, body.Sources)
			require.Len(t, wire.GetSources(), len(want.Sources))
			require.NotEmpty(t, body.Sources)
			step := body.Sources[len(body.Sources)-1]
			require.Equal(t, "read-own", step.PolicyID)
			switch {
			case tc.subject != "alice":
				require.Equal(t, "missing_role", step.Outcome)
			case !tc.allow:
				require.Equal(t, "condition_false", step.Outcome)
			default:
				require.Equal(t, []string{"role:reader"}, step.RolePath)
			}
			require.Equal(t, want.Allowed, wire.GetAllowed())
			require.Equal(t, want.Allowed, body.Allowed)
			require.Equal(t, want.MatchedPolicyID, wire.GetMatchedPolicyId())
			require.Equal(t, want.MatchedPolicyID, body.Matched)
			require.Equal(t, want.Reason, body.Reason)
			require.Equal(t, want.Reason, wire.GetReason())
		})
	}
}

type checkResult struct {
	Sources  []core.Source `json:"sources"`
	Typed    bool          `json:"typed"`
	Revision int64         `json:"revision"`
	Allowed  bool          `json:"allowed"`
	Matched  string        `json:"matched_policy_id"`
	Reason   string        `json:"reason"`
}

func checkHTTP(t *testing.T, handler http.Handler, req core.Request) (int, checkResult) {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"explain":   req.Explain,
		"tenant_id": req.TenantID, "subject_kind": req.SubjectKind, "subject": req.Subject,
		"resource_kind": req.ResourceKind, "resource": req.Resource, "action": req.Action,
	})
	require.NoError(t, err)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/authz/check", bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	var response struct {
		Data checkResult `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	return rec.Code, response.Data
}
