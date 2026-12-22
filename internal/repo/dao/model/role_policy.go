package model

type RolePolicy struct {
	ID       int64
	TenantID string
	RoleID   int64
	Resource string
	Action   string
	Effect   string
}

func (RolePolicy) TableName() string { return "authz_role_policies" }
