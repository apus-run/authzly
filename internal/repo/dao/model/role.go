package model

import "github.com/apus-run/authzly/internal/domain"

type Role struct {
	domain.Role
}

func (Role) TableName() string { return "authz_roles" }
