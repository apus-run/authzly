package dao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var (
	_ repo.PolicyStateStore     = (*PolicyStateDAO)(nil)
	_ repo.PolicyPublisher      = (*PolicyStateDAO)(nil)
	_ repo.PolicyRevisionWriter = (*PolicyStateDAO)(nil)
)

// PolicyStateDAO manages current policy sets and revisions.
type PolicyStateDAO struct{ database }

func NewPolicyStateDAO(provider db.Provider) *PolicyStateDAO {
	return &PolicyStateDAO{database{provider: provider}}
}

func createPolicyState(ctx context.Context, tx *query.Query, tenantID string) error {
	return mapPGError(tx.PolicyState.WithContext(ctx).Create(&model.PolicyState{TenantID: tenantID, Revision: 1}))
}

func readPolicySet(ctx context.Context, q *query.Query, tenant string) (policy.Set, int64, error) {
	a := q.PolicyState
	row, err := a.WithContext(ctx).Select(a.PolicySet, a.Revision).Where(a.TenantID.Eq(tenant)).Take()
	if err != nil {
		return policy.Set{}, 0, mapPGError(err)
	}
	var set policy.Set
	err = json.Unmarshal([]byte(row.PolicySet), &set)
	return set, row.Revision, err
}

func (d *PolicyStateDAO) GetPolicySet(ctx context.Context, tenant string) (policy.Set, int64, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return policy.Set{}, 0, err
	}
	return readPolicySet(ctx, q, tenant)
}

func (d *PolicyStateDAO) ReplacePolicySet(ctx context.Context, tenant string, expected int64, set policy.Set) (int64, error) {
	return d.PublishPolicySet(ctx, tenant, expected, set, domain.PolicyChange{})
}

func (d *PolicyStateDAO) PublishPolicySet(ctx context.Context, tenant string, expected int64, set policy.Set, change domain.PolicyChange) (int64, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return 0, err
	}
	raw, err := json.Marshal(set)
	if err != nil {
		return 0, err
	}
	var rev int64
	err = q.Transaction(func(tx *query.Query) error {
		var writeErr error
		rev, writeErr = tx.PolicyState.WithContext(ctx).ReplacePolicySet(tenant, expected, string(raw))
		if errors.Is(writeErr, gorm.ErrRecordNotFound) {
			if _, _, checkErr := readPolicySet(ctx, tx, tenant); checkErr != nil {
				return checkErr
			}
			return domain.ErrConflict
		}
		if writeErr != nil {
			return writeErr
		}
		return annotatePolicyVersion(ctx, tx, tenant, rev, change)
	})
	if err != nil {
		return 0, mapPGError(err)
	}
	return rev, nil
}

// BumpRevision atomically increments and returns the tenant's policy revision.
func (d *PolicyStateDAO) BumpRevision(ctx context.Context, tenantID string) (int64, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return 0, err
	}
	return bumpRevision(ctx, q, tenantID)
}

func bumpRevision(ctx context.Context, q *query.Query, tenantID string) (int64, error) {
	rev, err := q.PolicyState.WithContext(ctx).BumpRevision(tenantID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, domain.ErrTenantNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("dao: bump revision for tenant %q: %w", tenantID, err)
	}
	return rev, nil
}
