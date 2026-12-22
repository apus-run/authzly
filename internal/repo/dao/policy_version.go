package dao

import (
	"context"
	"encoding/json"

	"github.com/apus-run/gala/components/db"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.PolicyVersionReader = (*PolicyVersionDAO)(nil)

// PolicyVersionDAO reads published policy history.
type PolicyVersionDAO struct{ database }

func NewPolicyVersionDAO(provider db.Provider) *PolicyVersionDAO {
	return &PolicyVersionDAO{database{provider: provider}}
}

// Only the row created by the trigger in this transaction may be annotated.
func annotatePolicyVersion(ctx context.Context, tx *query.Query, tenant string, rev int64, change domain.PolicyChange) error {
	v := tx.PolicyVersion
	return requireAffected(v.WithContext(ctx).Where(v.TenantID.Eq(tenant), v.Revision.Eq(rev)).UpdateSimple(
		v.Operation.Value(change.OperationName()), v.SourceRevision.Value(change.SourceRevision),
		v.Actor.Value(change.Actor), v.RequestID.Value(change.RequestID)))
}

func versionMetadata(r *model.PolicyVersion) domain.PolicyVersion {
	return domain.PolicyVersion{
		TenantID: r.TenantID, Revision: r.Revision, Operation: r.Operation, CreatedAt: r.CreatedAt.UTC(),
		PolicyChange: domain.PolicyChange{SourceRevision: r.SourceRevision, Actor: r.Actor, RequestID: r.RequestID},
	}
}

func (d *PolicyVersionDAO) ListPolicyVersions(ctx context.Context, tenant string, before int64, limit int) ([]domain.PolicyVersion, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	v := q.PolicyVersion
	stmt := v.WithContext(ctx).Omit(v.PolicySet).Where(v.TenantID.Eq(tenant))
	if before > 0 {
		stmt = stmt.Where(v.Revision.Lt(before))
	}
	rows, err := stmt.Order(v.Revision.Desc()).Limit(limit).Find()
	if err != nil {
		return nil, mapPGError(err)
	}
	out := make([]domain.PolicyVersion, len(rows))
	for i, r := range rows {
		out[i] = versionMetadata(r)
	}
	return out, nil
}

func (d *PolicyVersionDAO) GetPolicyVersion(ctx context.Context, tenant string, revision int64) (domain.PolicyRelease, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return domain.PolicyRelease{}, err
	}
	v := q.PolicyVersion
	r, err := v.WithContext(ctx).Where(v.TenantID.Eq(tenant), v.Revision.Eq(revision)).Take()
	if err != nil {
		return domain.PolicyRelease{}, mapPGError(err)
	}
	release := domain.PolicyRelease{PolicyVersion: versionMetadata(r)}
	if err := json.Unmarshal([]byte(r.PolicySet), &release.Set); err != nil {
		return domain.PolicyRelease{}, err
	}
	return release, nil
}
