package internal_test

import (
	"context"
	"strconv"
	"testing"

	"gitee.com/flycash/permission-platform/internal/domain"
	"gitee.com/flycash/permission-platform/internal/repository"
	"gitee.com/flycash/permission-platform/internal/service/rbac"
)

type cached struct {
	repository.UserPermissionRepository
	grants []domain.UserPermission
}

func (c cached) GetAll(_ context.Context, biz, user int64) ([]domain.UserPermission, error) {
	if biz != 1 || user != 1 {
		return nil, nil
	}
	return c.grants, nil
}

func fixture(b *testing.B, size int) func(string, string) (bool, error) {
	c := cached{grants: make([]domain.UserPermission, size)}
	for i := range c.grants {
		c.grants[i] = domain.UserPermission{UserID: 1, BizID: 1, Effect: domain.EffectAllow, Permission: domain.Permission{Resource: domain.Resource{Type: "doc", Key: strconv.Itoa(i)}, Action: "read"}}
	}
	s := rbac.NewPermissionService(c)
	ctx := b.Context()
	return func(id, action string) (bool, error) {
		return s.Check(ctx, 1, 1, domain.Resource{Type: "doc", Key: id}, []string{action})
	}
}
