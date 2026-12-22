package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/apus-run/authzly/core/policy"
)

// Request is a normalized authorization check input.
type Request struct {
	TenantID        string
	SubjectKind     string
	ResourceKind    string
	managedSubject  map[string]any
	managedResource map[string]any
	Subject         string
	Resource        string
	Action          string
	SubjectAttrs    map[string]any
	ResourceAttrs   map[string]any
	ContextAttrs    map[string]any
	Explain         bool
}

// Subject and Resource hold instance IDs. Kind is the namespace, never an ID prefix supplied by CEL.
type Subject struct {
	Kind       string
	ID         string
	Attributes map[string]any
}

type Resource struct {
	Kind       string
	ID         string
	Attributes map[string]any
}

// NewRequest builds an input for either Engine or the remote SDK.
// Kinds select the request model. IDs are never parsed for type information.
func NewRequest(tenant string, subject Subject, resource Resource, action string) Request {
	return Request{
		TenantID: tenant, SubjectKind: subject.Kind, Subject: subject.ID, SubjectAttrs: subject.Attributes,
		ResourceKind: resource.Kind, Resource: resource.ID, ResourceAttrs: resource.Attributes, Action: action,
	}
}

// SubjectKey is the role binding and attribute lookup key.
func (r Request) SubjectKey() string {
	return policy.Selector{Kind: r.SubjectKind, ID: r.Subject}.Key()
}

// ResourceKey is the legacy policy and attribute lookup key.
func (r Request) ResourceKey() string {
	return policy.Selector{Kind: r.ResourceKind, ID: r.Resource}.Key()
}

// WithManagedAttributes supplies trusted store values to a local engine. Never accepted on the wire.
func (r Request) WithManagedAttributes(subject, resource map[string]any) Request {
	r.managedSubject, r.managedResource = subject, resource
	return r
}

var ErrInvalidInput = errors.New("invalid authorization input")

// IsTyped reports typed intent even if one kind is missing. Validate rejects
// incomplete pairs so callers cannot fall back to legacy authorization.
func (r Request) IsTyped() bool {
	return r.SubjectKind != "" || r.ResourceKind != ""
}

// ValidateKinds checks the type and wildcard constraints only.
func (r Request) ValidateKinds() error {
	if !r.IsTyped() {
		return nil
	}
	if !policy.ValidKind(r.SubjectKind) || !policy.ValidKind(r.ResourceKind) || r.SubjectKind == policy.RoleKind {
		return fmt.Errorf("%w: subject_kind and resource_kind must be valid and provided together", ErrInvalidInput)
	}
	if r.Subject == policy.Wildcard || r.Resource == policy.Wildcard || r.Action == policy.Wildcard {
		return fmt.Errorf("%w: typed checks require concrete IDs and actions", ErrInvalidInput)
	}
	return nil
}

// Keep existing error messages while supporting errors.Is(err, ErrInvalidInput).
type missingFieldError string

func (f missingFieldError) Error() string { return string(f) + " is required" }
func (f missingFieldError) Unwrap() error { return ErrInvalidInput }

// Validate checks a single Check or BatchCheck item, independent of tenant policy.
func (r Request) Validate() error {
	if err := r.ValidateKinds(); err != nil {
		return err
	}
	if strings.TrimSpace(r.Subject) == "" {
		return missingFieldError("subject")
	}
	if strings.TrimSpace(r.Resource) == "" {
		return missingFieldError("resource")
	}
	if strings.TrimSpace(r.Action) == "" {
		return missingFieldError("action")
	}
	return nil
}

// NormalizeTenant applies the default for unbound callers. An authenticated
// service must resolve caller scope before applying any default.
func NormalizeTenant(tenant string) string {
	t := strings.TrimSpace(tenant)
	if t == "" {
		return "default"
	}
	return t
}

// Compute the tenant and both lookup keys once per evaluation, without
// replacing the original IDs used by CEL and typed policy selectors.
type requestKeys struct {
	tenant, subject, resource string
}

func (r Request) keys() requestKeys {
	return requestKeys{NormalizeTenant(r.TenantID), r.SubjectKey(), r.ResourceKey()}
}
