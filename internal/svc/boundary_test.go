package svc_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func TestCallerScopeAndTrustedInput(t *testing.T) {
	t.Parallel()
	mem := repo.NewMemoryStore()
	mem.UpsertTenant(domain.Tenant{ID: "acme"})
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	attrs := repo.NewMemoryAttributeStore()
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(mem), cache.NoopNotifier{}, mgr.Invalidate, svc.WithAttributeStore(attrs), svc.WithAuditStore(repo.NewMemoryAuditStore()))
	require.NoError(t, err)
	data := svc.NewService(mgr, svc.WithServiceAttributeStore(attrs))
	ctx := reqctx.WithCaller(t.Context(), reqctx.Caller{TenantID: "acme", KeyID: "app"})
	req := core.Request{Subject: "a", Resource: "d", Action: "edit", SubjectAttrs: map[string]any{"id": "other", "roles": []string{"fake"}}, ResourceAttrs: map[string]any{"id": "fake", "owner": "other"}, ContextAttrs: map[string]any{"time": "fake"}}
	_, err = mem.AddSubjectRole("acme", domain.SubjectRoleBinding{SubjectID: "a", RoleCode: "editor"})
	require.NoError(t, err)
	_, err = ctrl.UpsertAttributes(ctx, domain.AttributeSet{EntityType: domain.EntityTypeResource, EntityID: "d", Attrs: map[string]any{"owner": "a"}})
	require.NoError(t, err)
	expr := `tenant == "acme" && subject.id == "a" && resource.id == "d" && resource.owner == subject.id && "editor" in subject.roles && !("fake" in subject.roles) && env.time.getFullYear() > 2000`
	_, _, err = ctrl.CreateABACPolicy(ctx, domain.ABACPolicy{ID: "owner", Name: "owner", Resource: "d", Action: "edit", Expression: expr, Effect: domain.EffectAllow, Enabled: true})
	require.NoError(t, err)
	d, err := data.Check(ctx, req)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	ok, err := data.Simulate(ctx, expr, req)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "other", req.ResourceAttrs["owner"])
	foreign := req
	foreign.TenantID = "default"
	d, err = data.Check(ctx, foreign)
	require.ErrorIs(t, err, errno.ErrForbidden)
	require.False(t, d.Allowed)
	batch, err := data.BatchCheck(ctx, []core.Request{req, foreign})
	require.ErrorIs(t, err, errno.ErrForbidden)
	require.Nil(t, batch)
	_, err = data.Simulate(ctx, expr, foreign)
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, err = data.ListSubjectPermissions(ctx, "default", "a")
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, err = ctrl.ListTenants(ctx)
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, err = ctrl.ListAuditLogs(ctx, domain.AuditLogFilter{TenantID: "default"})
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, err = ctrl.ListRoles(ctx, "default")
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, _, err = ctrl.CreateRole(ctx, domain.Role{TenantID: "default", Code: "editor", Name: "editor"})
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, _, err = ctrl.GetPolicySet(ctx, "default")
	require.ErrorIs(t, err, errno.ErrForbidden)
	_, err = ctrl.ReplacePolicySet(ctx, "default", 1, policy.Set{})
	require.ErrorIs(t, err, errno.ErrForbidden)
}

func TestPolicySetPublication(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem, cache.WithConsistencyMode(cache.ConsistencyEventDriven))
	require.NoError(t, err)
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(mem), cache.NoopNotifier{}, mgr.Invalidate)
	require.NoError(t, err)
	set, rev, err := ctrl.GetPolicySet(ctx, "")
	require.NoError(t, err)
	set.Resources = append(set.Resources, policy.ResourceType{Kind: "doc", Actions: []string{"read"}})
	set.Policies = append(set.Policies, policy.Policy{ID: "reader", Effect: policy.Allow, Enabled: true, Actions: []string{"read"}, Subjects: []policy.Selector{{Kind: "user", ID: "*"}}, Resources: []policy.Selector{{Kind: "doc", ID: "*"}}})
	versions := make(chan error, 2)
	for range 2 {
		go func() { _, writeErr := ctrl.ReplacePolicySet(ctx, "", rev, set); versions <- writeErr }()
	}
	first, second := <-versions, <-versions
	if first != nil {
		first, second = second, first
	}
	require.NoError(t, first)
	require.ErrorIs(t, second, errno.ErrConflict)
	set.Policies[0].Condition = "123"
	_, err = ctrl.ReplacePolicySet(ctx, "", rev+1, set)
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
	current, revision, err := ctrl.GetPolicySet(ctx, "")
	require.NoError(t, err)
	require.Equal(t, rev+1, revision)
	require.Empty(t, current.Policies[0].Condition)
	request := core.NewRequest("", core.Subject{Kind: "user", ID: "a"}, core.Resource{Kind: "doc", ID: "1"}, "read")
	d, err := mgr.Check(ctx, request)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	current.Policies[0].Enabled = false
	_, err = ctrl.ReplacePolicySet(ctx, "", revision, current)
	require.NoError(t, err)
	d, err = mgr.Check(ctx, request)
	require.NoError(t, err)
	require.False(t, d.Allowed)
}

func TestManagedInstanceAttributes(t *testing.T) {
	t.Parallel()
	ctx := reqctx.WithCaller(t.Context(), reqctx.Caller{TenantID: "default", KeyID: "app"})
	store := repo.NewMemoryStore()
	attrs := repo.NewMemoryAttributeStore()
	mgr, err := cache.NewTenantManager(store)
	require.NoError(t, err)
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(store), cache.NoopNotifier{}, mgr.Invalidate, svc.WithAttributeStore(attrs))
	require.NoError(t, err)
	data := svc.NewService(mgr, svc.WithServiceAttributeStore(attrs))
	set := policy.Set{
		Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"edit"}, ResourceSchema: policy.Schema{"owner": {Type: "string", Required: true, Source: "managed"}}}},
		Policies:  []policy.Policy{{ID: "owner", Enabled: true, Effect: policy.Allow, Subjects: []policy.Selector{{Kind: "user", ID: "*"}}, Resources: []policy.Selector{{Kind: "doc", ID: "*"}}, Actions: []string{"edit"}, Condition: "resource.owner == subject.id"}},
	}
	_, err = ctrl.ReplacePolicySet(ctx, "", 1, set)
	require.NoError(t, err)
	_, err = ctrl.UpsertAttributes(ctx, domain.AttributeSet{EntityType: domain.EntityTypeResource, EntityID: "doc:1", Attrs: map[string]any{"owner": "alice"}})
	require.NoError(t, err)
	req := core.NewRequest("", core.Subject{Kind: "user", ID: "bob"}, core.Resource{Kind: "doc", ID: "1", Attributes: map[string]any{"owner": "bob"}}, "edit")
	owner := req
	owner.Subject = "alice"
	results, err := data.BatchCheck(ctx, []core.Request{req, owner})
	require.NoError(t, err)
	require.False(t, results[0].Allowed)
	require.True(t, results[1].Allowed)
	ok, err := data.Simulate(ctx, set.Policies[0].Condition, req)
	require.NoError(t, err)
	require.False(t, ok)
	req.Resource = "2"
	d, err := data.Check(ctx, req)
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
	require.False(t, d.Allowed)
}

func TestInvalidTypedInputStopsBeforeAttributeLookup(t *testing.T) {
	t.Parallel()
	engine, err := core.NewEngine()
	require.NoError(t, err)
	attrs := &legacyAttrs{AttributeStore: repo.NewMemoryAttributeStore()}
	service := svc.NewService(engine, svc.WithServiceAttributeStore(attrs))
	ctx := reqctx.WithCaller(t.Context(), reqctx.Caller{TenantID: "acme", KeyID: "app"})
	valid := core.NewRequest("", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "doc", ID: "42"}, "read")
	invalid := valid
	invalid.Action = " "
	d, err := service.Check(ctx, invalid)
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
	require.False(t, d.Allowed)
	results, err := service.BatchCheck(ctx, []core.Request{valid, invalid})
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
	require.Nil(t, results)
	matched, err := service.Simulate(ctx, "true", invalid)
	require.ErrorIs(t, err, errno.ErrInvalidArgument)
	require.False(t, matched)
	invalid.TenantID = "foreign"
	_, err = service.Simulate(ctx, "true", invalid)
	require.ErrorIs(t, err, errno.ErrForbidden)
	require.Zero(t, attrs.reads)
}
