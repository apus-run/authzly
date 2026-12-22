// Command dao generates type-safe queries from the authorization models without a live database.
package main

import (
	"gorm.io/gen"

	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/projection"
)

// policyQueries keeps PostgreSQL-specific operations in the generated query layer.
type policyQueries interface {
	// SELECT MIN(boundary) AS next FROM (
	//   SELECT valid_from AS boundary FROM authz_subject_roles WHERE tenant_id = @tenantID AND valid_from > now()
	//   UNION ALL
	//   SELECT expires_at FROM authz_subject_roles WHERE tenant_id = @tenantID AND expires_at > now()
	//   UNION ALL
	//   SELECT valid_from FROM authz_subject_overrides WHERE tenant_id = @tenantID AND valid_from > now()
	//   UNION ALL
	//   SELECT expires_at FROM authz_subject_overrides WHERE tenant_id = @tenantID AND expires_at > now()
	// ) AS boundaries
	NextBoundary(tenantID string) (projection.SnapshotBoundary, error)

	// UPDATE @@table SET policy_set = CAST(@document AS jsonb), revision = revision + 1, updated_at = now()
	// WHERE tenant_id = @tenantID AND revision = @expected RETURNING revision
	ReplacePolicySet(tenantID string, expected int64, document string) (int64, error)

	// UPDATE @@table SET revision = revision + 1, updated_at = now()
	// WHERE tenant_id = @tenantID RETURNING revision
	BumpRevision(tenantID string) (int64, error)
}

func main() {
	g := gen.NewGenerator(gen.Config{OutPath: "internal/repo/dao/query"})
	g.ApplyBasic(
		model.Tenant{}, model.App{}, model.AuditLog{}, model.OperationLog{},
		model.Role{}, model.RoleInclusion{}, model.RolePolicy{},
		model.SubjectRole{}, model.SubjectOverride{},
		model.ABACSchema{}, model.ABACPolicy{}, model.Attribute{}, model.PolicyVersion{},
	)
	g.ApplyInterface(func(policyQueries) {}, model.PolicyState{})
	g.Execute()
}
