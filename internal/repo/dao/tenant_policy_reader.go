package dao

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
)

var _ repo.TenantPolicyReader = (*TenantPolicyReader)(nil)

// TenantPolicyReader projects per-tenant policy snapshots from PostgreSQL with MVCC consistency.
type TenantPolicyReader struct{ database }

// NewTenantPolicyReader uses the request's Gala database connection.
func NewTenantPolicyReader(provider db.Provider) *TenantPolicyReader {
	return &TenantPolicyReader{database{provider: provider}}
}

// NewTenantPolicyReaderFromGorm binds a policy reader to an existing database connection.
func NewTenantPolicyReaderFromGorm(gormDB *gorm.DB) *TenantPolicyReader {
	return &TenantPolicyReader{database{db: gormDB}}
}

// CheckRevision checks both the policy version and the next validity boundary.
func (r *TenantPolicyReader) CheckRevision(ctx context.Context, tenantID string, loadedRev int64, nextBoundary *time.Time) (upToDate bool, currentRev int64, err error) {
	q, err := r.queries(ctx)
	if err != nil {
		return false, 0, err
	}
	h, err := readHeader(ctx, q, tenantID)
	if err != nil {
		return false, h.Revision, err
	}
	fresh := h.Revision == loadedRev && (nextBoundary == nil || h.Now.Before(*nextBoundary))
	return fresh, h.Revision, nil
}

// LoadTenantSnapshot reads the tenant's policies and next time boundary in one MVCC snapshot.
func (r *TenantPolicyReader) LoadTenantSnapshot(ctx context.Context, tenantID string) (*domain.TenantSnapshot, error) {
	q, err := r.queries(ctx)
	if err != nil {
		return nil, err
	}
	tx := q.Begin(&sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if tx.Error != nil {
		return nil, fmt.Errorf("dao: begin snapshot tx: %w", tx.Error)
	}
	defer func() { _ = tx.Rollback() }()

	h, err := readHeader(ctx, tx.Query, tenantID)
	if err != nil {
		return nil, err
	}
	snap := &domain.TenantSnapshot{TenantID: tenantID, DecisionMode: h.DecisionMode, Revision: h.Revision}
	snap.PolicySet, _, err = readPolicySet(ctx, tx.Query, tenantID)
	if err != nil {
		return nil, err
	}
	snap.RoleInclusions, err = roleInclusions(ctx, tx.Query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("dao: load role inclusions: %w", err)
	}
	snap.RolePolicies, err = rolePolicies(ctx, tx.Query, tenantID, "")
	if err != nil {
		return nil, fmt.Errorf("dao: load role policies: %w", err)
	}
	snap.SubjectRoles, err = subjectRoles(ctx, tx.Query, tenantID, "", &h.Now)
	if err != nil {
		return nil, fmt.Errorf("dao: load subject roles: %w", err)
	}
	snap.SubjectOverrides, err = subjectOverrides(ctx, tx.Query, tenantID, "", &h.Now)
	if err != nil {
		return nil, fmt.Errorf("dao: load subject overrides: %w", err)
	}
	snap.ABACPolicies, err = abacPolicies(ctx, tx.Query, tenantID, true)
	if err != nil {
		return nil, fmt.Errorf("dao: load abac policies: %w", err)
	}

	boundary, err := tx.PolicyState.WithContext(ctx).NextBoundary(tenantID)
	if err != nil {
		return nil, fmt.Errorf("dao: load next boundary: %w", err)
	}
	snap.NextBoundary = boundary.Next
	return snap, nil
}
