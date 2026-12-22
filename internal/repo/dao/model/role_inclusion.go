package model

type RoleInclusion struct {
	ID           int64
	TenantID     string
	ParentRoleID int64
	ChildRoleID  int64
}

func (RoleInclusion) TableName() string { return "authz_role_inclusions" }
