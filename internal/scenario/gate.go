package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
)

// Gate owns the operator-supplied suites for the lifetime of a server.
// A nil gate preserves deployments without mandatory regression.
type Gate struct{ suites map[string]Suite }

type Fixture struct {
	Tenant string `mapstructure:"tenant"`
	File   string `mapstructure:"file"`
}

func LoadGate(files []Fixture) (*Gate, error) {
	if len(files) == 0 {
		return nil, errors.New("publication requires at least one tenant suite")
	}
	g := &Gate{suites: make(map[string]Suite, len(files))}
	for _, file := range files {
		if file.Tenant == "" || strings.TrimSpace(file.Tenant) != file.Tenant {
			return nil, errors.New("invalid regression tenant")
		}
		if _, ok := g.suites[file.Tenant]; ok {
			return nil, fmt.Errorf("duplicate regression tenant %q", file.Tenant)
		}
		suite, err := loadFixture(file.File)
		if err != nil {
			return nil, fmt.Errorf("regression suite for %q: %w", file.Tenant, err)
		}
		g.suites[file.Tenant] = suite
	}
	return g, nil
}

func loadFixture(path string) (Suite, error) {
	f, err := os.Open(path)
	if err != nil {
		return Suite{}, err
	}
	defer f.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return Suite{}, err
	}
	if len(data) > limit {
		return Suite{}, errors.New("suite exceeds 4 MiB")
	}
	var s Suite
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if decodeErr := dec.Decode(&s); decodeErr != nil {
		return Suite{}, decodeErr
	}
	if !errors.Is(dec.Decode(new(any)), io.EOF) {
		return Suite{}, errors.New("unexpected trailing data")
	}
	return s, s.ValidateLimits()
}

func (s Suite) ValidateLimits() error {
	if len(s.Cases) > 100 || len(s.Bindings) > 500 {
		return errors.New("at most 100 cases and 500 bindings per review")
	}
	return s.Validate()
}

func (g *Gate) Check(ctx context.Context, tenant string, set policy.Set) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	suite, ok := g.suites[tenant]
	if !ok {
		return errors.New("required regression suite unavailable for tenant")
	}
	next, err := core.NewEngine()
	if err != nil {
		return err
	}
	if compileErr := next.ReplacePolicySet(tenant, set); compileErr != nil {
		return compileErr
	}
	if testErr := suite.Test(ctx, tenant, next); testErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Avoid disclosing trusted fixture values or evaluation errors to a publisher.
		return errors.New("mandatory policy regression failed")
	}
	return nil
}
