// Command authzctl validates, tests, compares and publishes versioned policy documents.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/buildinfo"
)

const (
	tenantField = "tenant_id"
	usage       = "authzctl policy validate|test|diff|apply DIRECTORY"
)

func main() {
	if buildinfo.PrintVersion(os.Args[1:], os.Stdout) {
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdout)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type document struct {
	Tenant   string     `json:"tenant_id"`
	Revision int64      `json:"revision"`
	Set      policy.Set `json:"policy_set"`
}

func readJSON(path string, target any) error {
	file, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err = dec.Decode(target); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !errors.Is(dec.Decode(new(any)), io.EOF) {
		return fmt.Errorf("%s: expected a single JSON document", path)
	}
	return nil
}

func load(dir string) (document, *core.Engine, error) {
	var doc document
	if err := readJSON(filepath.Join(dir, "policy.json"), &doc); err != nil {
		return doc, nil, err
	}
	if doc.Tenant == "" || strings.TrimSpace(doc.Tenant) != doc.Tenant || doc.Revision < 1 || doc.Set.Resources == nil || doc.Set.Policies == nil {
		return doc, nil, errors.New("policy.json requires tenant_id, positive revision, resources and policies")
	}
	engine, err := core.NewEngine()
	if err != nil {
		return doc, nil, err
	}
	err = engine.ReplacePolicySet(doc.Tenant, doc.Set)
	return doc, engine, err
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "--help" {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	if len(args) != 3 || args[0] != "policy" {
		return errors.New(usage)
	}
	action, dir := args[1], args[2]
	doc, engine, err := load(dir)
	if err != nil {
		return err
	}
	result := json.NewEncoder(out)
	switch action {
	case "validate":
		return result.Encode(map[string]any{"valid": true, tenantField: doc.Tenant, "revision": doc.Revision})
	case "diff":
		return compare(ctx, dir, doc, engine, result)
	case "test", "apply":
		count, testErr := testPolicy(ctx, dir, doc.Tenant, engine)
		if testErr != nil && (action != "apply" || !errors.Is(testErr, os.ErrNotExist)) {
			return testErr
		}
		if action == "test" {
			return result.Encode(map[string]int{"passed": count})
		}
		return apply(ctx, doc, result)
	default:
		return errors.New(usage)
	}
}
