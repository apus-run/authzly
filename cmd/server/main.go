package main

import (
	"fmt"
	"os"

	"github.com/apus-run/gala/components/logger"

	"github.com/apus-run/authzly/internal/buildinfo"
)

func main() {
	if buildinfo.PrintVersion(os.Args[1:], os.Stdout) {
		return
	}
	if err := run(); err != nil {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	app, cleanup, err := initApp()
	if err != nil {
		return fmt.Errorf("init app: %w", err)
	}
	defer cleanup()
	if err := app.Run(); err != nil {
		return fmt.Errorf("run app: %w", err)
	}
	return nil
}
