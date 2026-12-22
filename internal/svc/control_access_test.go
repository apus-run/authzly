package svc

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

type accessAuthorizer struct {
	core.Authorizer
	evaluate func(context.Context, []core.Request) ([]core.Decision, error)
}

func (a accessAuthorizer) BatchCheck(ctx context.Context, batch []core.Request) ([]core.Decision, error) {
	return a.evaluate(ctx, batch)
}

func TestControlAccessFailsClosed(t *testing.T) {
	t.Parallel()
	caller := reqctx.Caller{AppID: 42, TenantID: "acme", KeyID: "caller"}
	ops := map[core.Permission][]string{
		{Resource: "control.assignment", Action: "write"}: {"AssignSubjectRole", "RevokeSubjectRole"},
		{}: {"Unknown"},
	}
	for _, tc := range []struct {
		name      string
		decisions []core.Decision
		err       error
		allowed   bool
	}{
		{name: "same decision for shared permissions", decisions: []core.Decision{{Allowed: true}}, allowed: true},
		{name: "denied", decisions: []core.Decision{{Allowed: false}}},
		{name: "missing result"},
		{name: "extra result", decisions: []core.Decision{{Allowed: true}, {Allowed: true}}},
		{name: "failed batch", decisions: []core.Decision{{Allowed: true}}, err: errors.New("unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := reqctx.WithCaller(t.Context(), caller)
			calls := 0
			auth := &Authenticator{enabled: true, authorizer: accessAuthorizer{evaluate: func(actual context.Context, batch []core.Request) ([]core.Decision, error) {
				calls++
				require.Equal(t, ctx, actual)
				require.Len(t, batch, 1)
				require.Equal(t, "system", batch[0].TenantID)
				require.Equal(t, "app:caller", batch[0].Subject)
				require.Equal(t, "control.assignment", batch[0].Resource)
				require.Equal(t, "write", batch[0].Action)
				require.Equal(t, "acme", batch[0].SubjectAttrs["tenant_id"])
				return tc.decisions, tc.err
			}}}
			ctrl := &ControlService{}
			_, err := ctrl.ControlAccess(t.Context(), auth, "acme", ops)
			require.ErrorIs(t, err, errno.ErrUnauthorized)
			_, err = ctrl.ControlAccess(ctx, auth, "other", ops)
			require.ErrorIs(t, err, errno.ErrForbidden)
			result, err := ctrl.ControlAccess(ctx, auth, "", ops)
			require.Equal(t, 1, calls)
			if tc.err != nil || len(tc.decisions) != 1 {
				require.ErrorIs(t, err, errno.ErrDependencyFailed)
				require.Empty(t, result)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "acme", result.TenantID)
			require.Equal(t, map[string]bool{"Unknown": false, "AssignSubjectRole": tc.allowed, "RevokeSubjectRole": tc.allowed}, result.Operations)
		})
	}
}

func TestAuthorizeControlPermissionsRequiresOneSnapshot(t *testing.T) {
	t.Parallel()
	checks := []core.Permission{{Resource: "control.policy", Action: "validate"}, {Resource: "control.policy", Action: "read"}}
	caller := reqctx.Caller{TenantID: "t", KeyID: "reviewer"}
	allow := core.Decision{Allowed: true, Revision: 7}
	deny := core.Decision{Revision: 7}
	for _, tc := range []struct {
		name      string
		decisions []core.Decision
		err, want error
	}{
		{"both", []core.Decision{allow, allow}, nil, nil},
		{"only read", []core.Decision{deny, allow}, nil, errno.ErrForbidden},
		{"only validate", []core.Decision{allow, deny}, nil, errno.ErrForbidden},
		{"incomplete", []core.Decision{allow}, nil, errno.ErrDependencyFailed},
		{"mixed versions", []core.Decision{allow, {Allowed: true, Revision: 8}}, nil, errno.ErrDependencyFailed},
		{"dependency failure", []core.Decision{allow, allow}, errors.New("failed"), errno.ErrDependencyFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls int
			auth := &Authenticator{enabled: true, authorizer: accessAuthorizer{evaluate: func(ctx context.Context, requests []core.Request) ([]core.Decision, error) {
				calls++
				require.Equal(t, t.Context(), ctx)
				require.Len(t, requests, len(checks))
				for i, p := range checks {
					require.Equal(t, controlRequest(caller, p.Resource, p.Action), requests[i])
				}
				return tc.decisions, tc.err
			}}}
			require.ErrorIs(t, auth.AuthorizeControlPermissions(t.Context(), caller, nil), errno.ErrForbidden)
			require.ErrorIs(t, auth.AuthorizeControlPermissions(t.Context(), caller, []core.Permission{checks[0], {}}), errno.ErrForbidden)
			require.ErrorIs(t, auth.AuthorizeControlPermissions(t.Context(), caller, checks), tc.want)
			require.Equal(t, 1, calls)
		})
	}
}
