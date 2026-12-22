// Command migrate manages PostgreSQL schema migrations using golang-migrate.
//
// Usage:
//
//	go run ./cmd/migrate create <name>
//	go run ./cmd/migrate up [steps]
//	go run ./cmd/migrate down <steps>
//	go run ./cmd/migrate goto <version>
//	go run ./cmd/migrate force <version>
//	go run ./cmd/migrate version
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	_ "github.com/lib/pq"
	"github.com/spf13/pflag"

	"github.com/apus-run/authzly/internal/buildinfo"
	"github.com/apus-run/authzly/internal/infra/conf"
)

var validMigrationName = regexp.MustCompile(`^[a-z0-9][a-z0-9_]*$`)

func main() {
	if buildinfo.PrintVersion(os.Args[1:], os.Stdout) {
		return
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "migrate: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := pflag.NewFlagSet("migrate", pflag.ContinueOnError)
	confPath := fs.StringP("conf", "c", "", "config file path (overrides ENV_CONFIG)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: migrate [-c config.yaml] <create|up|down|goto|force|version> [arg]")
	}

	cfgFile := strings.TrimSpace(*confPath)
	if cfgFile == "" {
		cfgFile = strings.TrimSpace(os.Getenv("ENV_CONFIG"))
	}
	if cfgFile == "" {
		cfgFile = "configs/config.yaml"
	}

	v, err := conf.LoadConfig(cfgFile)
	if err != nil {
		return err
	}

	var cfg struct {
		DB struct {
			DSN string `mapstructure:"dsn"`
		} `mapstructure:"db"`
		Migrate struct {
			Dir string `mapstructure:"dir"`
		} `mapstructure:"migrate"`
	}
	if err = v.Unmarshal(&cfg); err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	if cfg.Migrate.Dir == "" {
		cfg.Migrate.Dir = "./migrations"
	}

	cmd := rest[0]
	if cmd == "create" {
		if len(rest) != 2 {
			return errors.New("usage: migrate create <snake_case_name>")
		}
		return createMigration(cfg.Migrate.Dir, rest[1], time.Now().UTC(), out)
	}

	if cfg.DB.DSN == "" {
		return errors.New("db.dsn is required")
	}
	absDir, err := filepath.Abs(cfg.Migrate.Dir)
	if err != nil {
		return fmt.Errorf("resolve migrate dir: %w", err)
	}

	m, err := migrate.New("file://"+filepath.ToSlash(absDir), cfg.DB.DSN)
	if err != nil {
		return fmt.Errorf("init migrator: %w", err)
	}
	defer func() {
		_, _ = m.Close()
	}()

	return executeCommand(m, cmd, rest[1:], out)
}

func executeCommand(m *migrate.Migrate, cmd string, args []string, out io.Writer) error {
	switch cmd {
	case "up":
		if len(args) == 0 {
			err := m.Up()
			if errors.Is(err, migrate.ErrNoChange) {
				fmt.Fprintln(out, "no migrations to apply")
				return nil
			}
			return err
		}
		steps, err := parsePositiveInt(args[0])
		if err != nil {
			return fmt.Errorf("invalid steps: %w", err)
		}
		return m.Steps(steps)
	case "down":
		if len(args) != 1 {
			return errors.New("usage: migrate down <positive_steps>")
		}
		steps, err := parsePositiveInt(args[0])
		if err != nil {
			return fmt.Errorf("invalid steps: %w", err)
		}
		return m.Steps(-steps)
	case "goto":
		if len(args) != 1 {
			return errors.New("usage: migrate goto <version>")
		}
		version, err := strconv.ParseUint(args[0], 10, 64)
		if err != nil {
			return fmt.Errorf("invalid version: %w", err)
		}
		err = m.Migrate(uint(version))
		if errors.Is(err, migrate.ErrNoChange) {
			fmt.Fprintln(out, "already at target version")
			return nil
		}
		return err
	case "force":
		if len(args) != 1 {
			return errors.New("usage: migrate force <version>")
		}
		version, err := strconv.Atoi(args[0])
		if err != nil {
			return fmt.Errorf("invalid version: %w", err)
		}
		return m.Force(version)
	case "version":
		version, dirty, err := m.Version()
		if errors.Is(err, migrate.ErrNilVersion) {
			fmt.Fprintln(out, "version: none")
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "version: %d (dirty=%v)\n", version, dirty)
		return nil
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func parsePositiveInt(raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("must be a positive integer, got %q", raw)
	}
	return n, nil
}

func createMigration(dir, name string, now time.Time, out io.Writer) error {
	if !validMigrationName.MatchString(name) {
		return fmt.Errorf("invalid migration name %q: use lowercase snake_case", name)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create migrate dir: %w", err)
	}
	version := now.Format("20060102150405")
	upFile := filepath.Join(dir, fmt.Sprintf("%s_%s.up.sql", version, name))
	downFile := filepath.Join(dir, fmt.Sprintf("%s_%s.down.sql", version, name))

	for _, file := range []string{upFile, downFile} {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return fmt.Errorf("create %s: %w", file, err)
		}
		_ = f.Close()
		fmt.Fprintln(out, file)
	}
	return nil
}
