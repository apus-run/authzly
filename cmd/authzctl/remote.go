package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/scenario"
)

type publication struct {
	Revision int64 `json:"revision"`
}

func call(ctx context.Context, method, tenant string, body io.Reader, target any) error {
	base, err := url.Parse(os.Getenv("AUTHZLY_URL"))
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return errors.New("set AUTHZLY_URL to the Authzly server URL")
	}
	host := base.Hostname()
	localHTTP := base.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
	if base.Scheme != "https" && !localHTTP {
		return errors.New("AUTHZLY_URL requires HTTPS outside loopback")
	}
	endpoint := base.JoinPath("api/v1/admin/policy-set")
	endpoint.RawQuery = url.Values{tenantField: {tenant}}.Encode()
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body) //nolint:gosec // G704: operator-configured server, fixed route, HTTPS or loopback only.
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := os.Getenv("AUTHZLY_API_KEY"); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req) //nolint:gosec // G704: only the checked operator endpoint, redirects disabled.
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusConflict {
		return errors.New("revision conflict: review policy diff before updating the expected revision")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("policy request: %s", resp.Status)
	}
	var result struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return err
	}
	if result.Code != http.StatusOK {
		return fmt.Errorf("policy response code %d", result.Code)
	}
	return json.Unmarshal(result.Data, target)
}

func apply(ctx context.Context, doc document, out *json.Encoder) error {
	body, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	var result publication
	if err := call(ctx, http.MethodPut, doc.Tenant, bytes.NewReader(body), &result); err != nil {
		return err
	}
	if result.Revision <= doc.Revision {
		return errors.New("server did not confirm a new revision")
	}
	return out.Encode(result)
}

func compare(ctx context.Context, dir string, doc document, next *core.Engine, out *json.Encoder) error {
	var current document
	if err := call(ctx, http.MethodGet, doc.Tenant, nil, &current); err != nil {
		return err
	}
	if current.Revision <= 0 || current.Set.Policies == nil || current.Set.Resources == nil {
		return errors.New("missing remote policy set")
	}
	report, err := compareScenarios(ctx, dir, current, doc.Tenant, next)
	if err != nil {
		return err
	}
	// Preserve the existing diff shape, including candidate evaluation errors.
	type change struct {
		Name   string           `json:"name"`
		Before scenario.Outcome `json:"before"`
		After  scenario.Outcome `json:"after"`
	}
	impact := make([]change, 0, report.Changed)
	var failures []string
	for _, row := range report.Results {
		if row.Changed || row.After.Effect == "error" {
			impact = append(impact, change{Name: row.Name, Before: row.Before, After: row.After})
		}
		if !row.Passed {
			failures = append(failures, row.Name)
		}
	}
	result := map[string]any{
		tenantField:         doc.Tenant,
		"expected_revision": doc.Revision,
		"current_revision":  current.Revision,
		"changes":           diff(current.Set, doc.Set),
		"scenario_count":    report.Count,
		"scenario_changes":  impact,
	}
	if len(failures) > 0 {
		result["scenario_failures"] = failures
	}
	return out.Encode(result)
}

func entries(set policy.Set) map[string]any {
	all := make(map[string]any, len(set.Policies)+len(set.Resources))
	for i := range set.Resources {
		all["resource/"+set.Resources[i].Kind] = &set.Resources[i]
	}
	for i := range set.Policies {
		all["policy/"+set.Policies[i].ID] = &set.Policies[i]
	}
	return all
}

func diff(old, next policy.Set) []string {
	a, b := entries(old), entries(next)
	changes := []string{}
	for key, value := range a {
		switch candidate, exists := b[key]; {
		case !exists:
			changes = append(changes, "remove "+key)
		case !reflect.DeepEqual(value, candidate):
			changes = append(changes, "modify "+key)
		}
	}
	for key := range b {
		if _, exists := a[key]; !exists {
			changes = append(changes, "add "+key)
		}
	}
	slices.Sort(changes)
	return changes
}
