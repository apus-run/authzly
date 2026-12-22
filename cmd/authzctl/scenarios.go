package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/scenario"
)

func testPolicy(ctx context.Context, dir, tenant string, engine *core.Engine) (int, error) {
	var tests scenario.Suite
	if err := readJSON(filepath.Join(dir, "tests.json"), &tests); err != nil {
		return 0, err
	}
	if err := tests.Test(ctx, tenant, engine); err != nil {
		return 0, err
	}
	return len(tests.Cases), nil
}

// Keep diff offline: only the published document is fetched from the server.
func compareScenarios(ctx context.Context, dir string, current document, tenant string, next *core.Engine) (scenario.Report, error) {
	var tests scenario.Suite
	if err := readJSON(filepath.Join(dir, "tests.json"), &tests); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return scenario.Report{}, nil
		}
		return scenario.Report{}, err
	}
	return tests.Compare(ctx, tenant, current.Revision, current.Set, next)
}
