package dao

import (
	"context"

	"github.com/apus-run/authzly/internal/repo/dao/query"
)

// mutatePolicy runs a policy change and the tenant revision increment in the
// same transaction. Tenant creation and publication manage their own revisions.
func (d *database) mutatePolicy(ctx context.Context, tenantID string, write func(*query.Query) error) (int64, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return 0, err
	}
	var rev int64
	err = q.Transaction(func(tx *query.Query) error {
		if writeErr := write(tx); writeErr != nil {
			return mapPGError(writeErr)
		}
		var bumpErr error
		rev, bumpErr = bumpRevision(ctx, tx, tenantID)
		return bumpErr
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}
