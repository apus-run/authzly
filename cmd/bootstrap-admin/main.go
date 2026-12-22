// Command bootstrap-admin provisions the first system application offline.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apus-run/authzly/internal/buildinfo"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/data"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/repo/dao"
	"github.com/apus-run/authzly/internal/svc"
)

func main() {
	if buildinfo.PrintVersion(os.Args[1:], os.Stdout) {
		return
	}
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: bootstrap-admin CONFIG NEW_KEY_FILE")
	}
	cfg, err := conf.LoadConfig(args[0])
	if err != nil {
		return err
	}
	storage, err := conf.ReadStorageConfig(cfg)
	if err != nil {
		return err
	}
	auth, err := conf.ReadAuthConfig(cfg)
	if err != nil {
		return err
	}
	if storage.Driver != conf.StorageDriverPostgres || !auth.Enabled {
		return errors.New("bootstrap requires PostgreSQL and auth.enabled")
	}
	ring, err := keyring.New(auth.HMAC)
	if err != nil {
		return err
	}
	provider, cleanup, err := data.InitDB(cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	apps := dao.NewAppDAO(provider)
	ctrl, err := svc.NewControlService(dao.NewPolicyAdminStore(provider), nil, nil, svc.WithAppStore(apps), svc.WithKeyring(ring))
	if err != nil {
		return err
	}
	return apps.BootstrapSystemApp(ctx, func(tx context.Context) error {
		secret, issueErr := ctrl.ProvisionAdmin(tx)
		if issueErr != nil {
			return issueErr
		}
		return saveKey(args[1], secret)
	})
}

// Write before committing. An unwritable destination rolls back the grant.
// Never overwrite or print an existing credential.
func saveKey(path, secret string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(filepath.Base(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(secret + "\n"); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
