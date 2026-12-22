package core_test

import (
	"context"
	"slices"
	"testing"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
)

func TestEngine_RoleAsAttributeAndExplain(t *testing.T) {
	eng, err := core.NewEngine()
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	_ = eng.RBAC().AddRoleInheritance("t1", "role:admin", "role:editor")
	_ = eng.RBAC().AddRoleInheritance("t1", "role:editor", "role:viewer")
	_ = eng.RBAC().AddRoleForUser("t1", "alice", "role:admin")

	if err = eng.ABAC().AddPolicy(abac.Policy{
		ID:         "p-role-attr",
		Tenant:     "t1",
		Resource:   "article",
		Action:     "publish",
		Effect:     abac.EffectAllow,
		Expression: `"editor" in subject.roles && has(resource.status) && resource.status == "draft"`,
		Priority:   10,
	}); err != nil {
		t.Fatalf("add abac policy: %v", err)
	}

	dec, err := eng.Check(context.Background(), core.Request{
		TenantID:      "t1",
		Subject:       "alice",
		Resource:      "article",
		Action:        "publish",
		ResourceAttrs: map[string]any{"status": "draft"},
		Explain:       true,
	})
	if err != nil || !dec.Allowed || dec.MatchedPolicyID != "p-role-attr" {
		t.Fatalf("expected allow via Role-as-Attribute, got allowed=%v policy=%q reason=%q err=%v", dec.Allowed, dec.MatchedPolicyID, dec.Reason, err)
	}
	if len(dec.Trace) == 0 {
		t.Fatalf("expected non-empty explain trace")
	}
}

func TestEngine_RBACThenABACMode(t *testing.T) {
	eng, err := core.NewEngine()
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	eng.SetDecisionMode(core.DecisionModeRBACThenABAC)

	_ = eng.RBAC().AddRoleForUser("t1", "alice", "role:writer")
	_ = eng.RBAC().AddPolicy("t1", "role:writer", "doc", "edit")
	_ = eng.RBAC().AddPolicy("t1", "role:writer", "doc", "read")

	// ABAC narrows "doc:edit" to owner only; "doc:read" has no ABAC policy so RBAC allow suffices.
	if err = eng.ABAC().AddPolicy(abac.Policy{
		ID:         "p-owner-edit",
		Tenant:     "t1",
		Resource:   "doc",
		Action:     "edit",
		Effect:     abac.EffectAllow,
		Expression: `has(resource.owner) && resource.owner == subject.id`,
		Priority:   10,
	}); err != nil {
		t.Fatalf("add abac policy: %v", err)
	}

	ctx := context.Background()

	// 1. RBAC deny short-circuits even if ABAC would match
	dec, err := eng.Check(ctx, core.Request{
		TenantID:      "t1",
		Subject:       "bob",
		Resource:      "doc",
		Action:        "edit",
		ResourceAttrs: map[string]any{"owner": "bob"},
	})
	if err != nil || dec.Allowed || dec.Reason != "rbac deny" {
		t.Fatalf("expected rbac deny short-circuit for bob, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}

	// 2. RBAC allow + no matching ABAC policy -> allow
	dec, err = eng.Check(ctx, core.Request{
		TenantID: "t1", Subject: "alice", Resource: "doc", Action: "read",
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allow when no ABAC policy matches scope, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}

	// 3. RBAC allow + ABAC policy fails -> deny
	dec, err = eng.Check(ctx, core.Request{
		TenantID:      "t1",
		Subject:       "alice",
		Resource:      "doc",
		Action:        "edit",
		ResourceAttrs: map[string]any{"owner": "bob"},
	})
	if err != nil || dec.Allowed || dec.Reason != "abac not matched" {
		t.Fatalf("expected abac not matched deny, got allowed=%v reason=%q err=%v", dec.Allowed, dec.Reason, err)
	}

	// 4. RBAC allow + ABAC policy matches -> allow
	dec, err = eng.Check(ctx, core.Request{
		TenantID:      "t1",
		Subject:       "alice",
		Resource:      "doc",
		Action:        "edit",
		ResourceAttrs: map[string]any{"owner": "alice"},
	})
	if err != nil || !dec.Allowed || dec.MatchedPolicyID != "p-owner-edit" {
		t.Fatalf("expected allow when both RBAC and ABAC pass, got allowed=%v policy=%q err=%v", dec.Allowed, dec.MatchedPolicyID, err)
	}
}

func TestEngine_ListSubjectPermissions(t *testing.T) {
	eng, err := core.NewEngine()
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	_ = eng.RBAC().AddRoleInheritance("t1", "role:admin", "role:viewer")
	_ = eng.RBAC().AddPolicy("t1", "role:viewer", "doc", "read")
	_ = eng.RBAC().AddPolicy("t1", "role:admin", "doc", "delete")
	_ = eng.RBAC().AddRoleForUser("t1", "alice", "role:admin")
	eng.RBAC().AddSubjectOverride("t1", "alice", "doc", "delete", false) // explicit deny removes delete
	eng.RBAC().AddSubjectOverride("t1", "alice", "billing", "export", true)

	sp, err := eng.ListSubjectPermissions(context.Background(), "t1", "alice")
	if err != nil {
		t.Fatalf("list subject permissions: %v", err)
	}
	if !slices.Equal(sp.Roles, []string{"admin", "viewer"}) {
		t.Fatalf("expected roles [admin viewer], got %v", sp.Roles)
	}
	if len(sp.Permissions) != 2 {
		t.Fatalf("expected 2 effective permissions (billing:export, doc:read), got %+v", sp.Permissions)
	}
}
