package authzsdk

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core"
)

var (
	ErrTypedUnsupported                       = errors.New("authzsdk: server did not acknowledge typed authorization")
	_                   core.Authorizer       = (*Client)(nil)
	_                   core.PermissionLister = (*Client)(nil)
)

// Client is a concurrency-safe gRPC client for authzly implementing core.Authorizer
// and core.PermissionLister with zero dependency on authzly/internal.
type Client struct {
	conn       *grpc.ClientConn
	rpc        authzv1.AuthzServiceClient
	apiKey     string
	tenantID   string
	timeout    time.Duration
	maxRetries int
	retryDelay time.Duration
}

// New dials an authzly gRPC server and returns a ready-to-use Client.
func New(opts ...Option) (*Client, error) {
	cfg := config{
		timeout:    defaultTimeout,
		maxRetries: defaultMaxRetries,
		retryDelay: defaultRetryDelay,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if strings.TrimSpace(cfg.target) == "" {
		return nil, errors.New("authzsdk: target is required")
	}
	conn, err := grpc.NewClient(cfg.target, cfg.dialOptions...)
	if err != nil {
		return nil, fmt.Errorf("authzsdk: dial %q: %w", cfg.target, err)
	}
	return &Client{
		conn:       conn,
		rpc:        authzv1.NewAuthzServiceClient(conn),
		apiKey:     strings.TrimSpace(cfg.apiKey),
		tenantID:   strings.TrimSpace(cfg.tenantID),
		timeout:    cfg.timeout,
		maxRetries: cfg.maxRetries,
		retryDelay: cfg.retryDelay,
	}, nil
}

// Close closes the underlying gRPC connection.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Check evaluates a single authorization request remotely, including after a policy change.
func (c *Client) Check(ctx context.Context, req core.Request) (core.Decision, error) {
	req = c.applyDefaultTenant(req)
	pbReq, err := toProtoRequest(req)
	if err != nil {
		return core.Decision{Effect: core.EffectDeny, Reason: err.Error()}, err
	}
	var resp *authzv1.CheckResponse
	err = c.doWithRetry(ctx, req.TenantID, func(callCtx context.Context) error {
		var rpcErr error
		resp, rpcErr = c.rpc.Check(callCtx, pbReq)
		return rpcErr
	})
	if err != nil {
		return core.Decision{Allowed: false, Effect: core.EffectDeny, Reason: "remote check error"}, err
	}
	if req.IsTyped() && !resp.GetTyped() {
		return core.Decision{Effect: core.EffectDeny}, ErrTypedUnsupported
	}
	return fromProtoDecision(resp), nil
}

// BatchCheck evaluates multiple authorization requests in order.
func (c *Client) BatchCheck(ctx context.Context, items []core.Request) ([]core.Decision, error) {
	pbItems := make([]*authzv1.CheckRequest, 0, len(items))
	tenant := c.tenantID
	for i := range items {
		item := c.applyDefaultTenant(items[i])
		if tenant == "" && item.TenantID != "" {
			tenant = item.TenantID
		}
		pbItem, err := toProtoRequest(item)
		if err != nil {
			return nil, err
		}
		pbItems = append(pbItems, pbItem)
	}
	var resp *authzv1.BatchCheckResponse
	err := c.doWithRetry(ctx, tenant, func(callCtx context.Context) error {
		var rpcErr error
		resp, rpcErr = c.rpc.BatchCheck(callCtx, &authzv1.BatchCheckRequest{Items: pbItems})
		return rpcErr
	})
	if err != nil {
		return nil, err
	}
	results := resp.GetResults()
	if len(results) != len(items) {
		return nil, errors.New("authzsdk: incomplete batch response")
	}
	out := make([]core.Decision, 0, len(items))
	for i := range items {
		r := results[i]
		if items[i].IsTyped() && !r.GetTyped() {
			return nil, ErrTypedUnsupported
		}
		out = append(out, fromProtoDecision(r))
	}
	return out, nil
}

// Simulate compiles and evaluates a candidate CEL expression remotely without persisting it.
func (c *Client) Simulate(ctx context.Context, expr string, req core.Request) (bool, error) {
	req = c.applyDefaultTenant(req)
	pbInput, err := toProtoRequest(req)
	if err != nil {
		return false, err
	}
	var resp *authzv1.SimulateResponse
	err = c.doWithRetry(ctx, req.TenantID, func(callCtx context.Context) error {
		var rpcErr error
		resp, rpcErr = c.rpc.Simulate(callCtx, &authzv1.SimulateRequest{
			Expression: expr,
			Input:      pbInput,
		})
		return rpcErr
	})
	if err != nil {
		return false, err
	}
	if resp.GetError() != "" {
		return false, errors.New(resp.GetError())
	}
	if req.IsTyped() && !resp.GetTyped() {
		return false, ErrTypedUnsupported
	}
	return resp.GetMatched(), nil
}

// ListSubjectPermissions returns the subject's expanded roles and effective RBAC permissions.
func (c *Client) ListSubjectPermissions(ctx context.Context, tenantID, subject string) (core.SubjectPermissions, error) {
	tenant := strings.TrimSpace(tenantID)
	if tenant == "" {
		tenant = c.tenantID
	}
	var resp *authzv1.ListSubjectPermissionsResponse
	err := c.doWithRetry(ctx, tenant, func(callCtx context.Context) error {
		var rpcErr error
		resp, rpcErr = c.rpc.ListSubjectPermissions(callCtx, &authzv1.ListSubjectPermissionsRequest{
			TenantId: tenant,
			Subject:  subject,
		})
		return rpcErr
	})
	if err != nil {
		return core.SubjectPermissions{}, err
	}
	perms := make([]core.Permission, 0, len(resp.GetPermissions()))
	for _, p := range resp.GetPermissions() {
		perms = append(perms, core.Permission{
			Resource: p.GetResource(),
			Action:   p.GetAction(),
			Effect:   p.GetEffect(),
			Source:   p.GetSource(),
		})
	}
	return core.SubjectPermissions{
		TenantID:    resp.GetTenantId(),
		Subject:     resp.GetSubject(),
		Roles:       resp.GetRoles(),
		Permissions: perms,
	}, nil
}

func (c *Client) applyDefaultTenant(req core.Request) core.Request {
	if strings.TrimSpace(req.TenantID) == "" && c.tenantID != "" {
		req.TenantID = c.tenantID
	}
	return req
}

func (c *Client) doWithRetry(ctx context.Context, tenantID string, fn func(context.Context) error) error {
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		callCtx, cancel := c.prepareContext(ctx, tenantID)
		err := fn(callCtx)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if !isRetryable(err) || attempt == c.maxRetries {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.retryDelay * time.Duration(attempt+1)):
		}
	}
	return lastErr
}

func (c *Client) prepareContext(ctx context.Context, tenantID string) (context.Context, context.CancelFunc) {
	var pairs []string
	if c.apiKey != "" {
		pairs = append(pairs, "authorization", "Bearer "+c.apiKey)
	}
	if t := strings.TrimSpace(tenantID); t != "" {
		pairs = append(pairs, "x-tenant-id", t)
	}
	if len(pairs) > 0 {
		ctx = metadata.AppendToOutgoingContext(ctx, pairs...)
	}
	if c.timeout > 0 {
		return context.WithTimeout(ctx, c.timeout)
	}
	return ctx, func() {}
}

func isRetryable(err error) bool {
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.DeadlineExceeded
}

func toProtoRequest(req core.Request) (*authzv1.CheckRequest, error) {
	// Keep wire validation of required fields and the legacy sparse Simulate
	// contract. Reject ambiguous kinds locally even when dialing old nodes.
	if err := req.ValidateKinds(); err != nil {
		return nil, err
	}
	sub, err := mapToStruct(req.SubjectAttrs)
	if err != nil {
		return nil, fmt.Errorf("subject_attrs: %w", err)
	}
	res, err := mapToStruct(req.ResourceAttrs)
	if err != nil {
		return nil, fmt.Errorf("resource_attrs: %w", err)
	}
	env, err := mapToStruct(req.ContextAttrs)
	if err != nil {
		return nil, fmt.Errorf("context_attrs: %w", err)
	}
	return &authzv1.CheckRequest{
		TenantId:      req.TenantID,
		SubjectKind:   req.SubjectKind,
		ResourceKind:  req.ResourceKind,
		Subject:       req.Subject,
		Resource:      req.Resource,
		Action:        req.Action,
		SubjectAttrs:  sub,
		ResourceAttrs: res,
		ContextAttrs:  env,
		Explain:       req.Explain,
	}, nil
}

func mapToStruct(m map[string]any) (*structpb.Struct, error) {
	if len(m) == 0 {
		return nil, nil //nolint:nilnil // An absent optional protobuf attribute map has no wire payload.
	}
	return structpb.NewStruct(m)
}

func fromProtoSources(sources []*authzv1.DecisionSource) []core.Source {
	if len(sources) == 0 {
		return nil
	}
	out := make([]core.Source, len(sources))
	for i, s := range sources {
		out[i] = core.Source{
			Layer: s.GetLayer(), Kind: s.GetKind(), Outcome: s.GetOutcome(), Effect: s.GetEffect(),
			PolicyID: s.GetPolicyId(), Principal: s.GetPrincipal(), RolePath: s.GetRolePath(), Resource: s.GetResource(), Action: s.GetAction(),
		}
	}
	return out
}

func fromProtoDecision(resp *authzv1.CheckResponse) core.Decision {
	eff := core.EffectDeny
	if resp.GetEffect() == authzv1.DecisionEffect_DECISION_EFFECT_ALLOW {
		eff = core.EffectAllow
	}
	return core.Decision{
		Allowed:         resp.GetAllowed(),
		Effect:          eff,
		Reason:          resp.GetReason(),
		Revision:        resp.GetRevision(),
		MatchedPolicyID: resp.GetMatchedPolicyId(),
		EvaluatedRules:  int(resp.GetEvaluatedRules()),
		Trace:           resp.GetTrace(),
		Sources:         fromProtoSources(resp.GetSources()),
	}
}
