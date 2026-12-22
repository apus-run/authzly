package model

import (
	"time"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
)

type AuditLog struct {
	RequestMode     string        `gorm:"column:request_mode"`
	SubjectKind     string        `gorm:"column:subject_kind"`
	SubjectRawID    string        `gorm:"column:subject_raw_id"`
	ResourceKind    string        `gorm:"column:resource_kind"`
	ResourceRawID   string        `gorm:"column:resource_raw_id"`
	Sources         []core.Source `gorm:"column:sources;serializer:json;type:jsonb"`
	Revision        int64         `gorm:"column:revision"`
	ID              int64         `gorm:"column:id;primaryKey;autoIncrement"`
	TenantID        string        `gorm:"column:tenant_id"`
	RequestID       string        `gorm:"column:request_id"`
	SubjectID       string        `gorm:"column:subject_id"`
	Resource        string        `gorm:"column:resource"`
	Action          string        `gorm:"column:action"`
	Allowed         bool          `gorm:"column:allowed"`
	Effect          string        `gorm:"column:effect"`
	Reason          string        `gorm:"column:reason"`
	MatchedPolicyID string        `gorm:"column:matched_policy_id"`
	LatencyUS       int           `gorm:"column:latency_us"`
	CreatedAt       time.Time     `gorm:"column:created_at"`
}

func (AuditLog) TableName() string { return "authz_audit_logs" }

type OperationLog domain.OperationLog

func (OperationLog) TableName() string { return "authz_operation_logs" }
