package internal_test

import (
	"log/slog"
	"strconv"
	"testing"

	"github.com/eko/authz/backend/internal/entity/manager"
	"github.com/eko/authz/backend/internal/entity/model"
	"github.com/eko/authz/backend/internal/entity/repository"
	"github.com/eko/authz/backend/internal/event"
	"gorm.io/gorm"
)

type silent struct{ event.Dispatcher }

func (silent) Dispatch(event.EventType, any) error { return nil }

type users struct {
	repository.Base[model.Principal]
	user *model.Principal
}

func (u users) Get(id string, _ ...repository.QueryOption) (*model.Principal, error) {
	if id != "1" {
		return nil, gorm.ErrRecordNotFound
	}
	return u.user, nil
}

// Stand in for a warm exact-key repository. There are no direct grants.
type compiled struct {
	manager.CompiledPolicyRepository
	grants map[string]*model.CompiledPolicy
}

func (c compiled) GetByFields(f map[string]repository.FieldValue, _ ...repository.QueryOption) (*model.CompiledPolicy, error) {
	ids, _ := f["policy_id"].Value.([]string)
	if len(ids) == 1 && ids[0] == "p" && f["principal_id"].Value == "" && f["resource_kind"].Value == "doc" && f["action_id"].Value == "read" {
		if row := c.grants[f["resource_value"].Value.(string)]; row != nil {
			return row, nil
		}
	}
	return nil, gorm.ErrRecordNotFound
}

func fixture(_ *testing.B, size int) func(string, string) (bool, error) {
	u := users{user: &model.Principal{Roles: []*model.Role{{Policies: []*model.Policy{{ID: "p"}}}}}}
	c := compiled{grants: make(map[string]*model.CompiledPolicy, size)}
	for i := range size {
		id := strconv.Itoa(i)
		c.grants[id] = &model.CompiledPolicy{PolicyID: "p", ResourceKind: "doc", ResourceValue: id, ActionID: "read"}
	}
	m := manager.NewCompiledPolicy(c, u, slog.New(slog.DiscardHandler), silent{})
	return func(id, action string) (bool, error) { return m.IsAllowed("1", "doc", id, action) }
}
