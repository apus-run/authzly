// Package ioc assembles infrastructure and transport handlers for application startup.
package ioc

import (
	"github.com/apus-run/gala/components/conf"
	"github.com/apus-run/gala/components/db"

	"github.com/apus-run/authzly/internal/infra/data"
	"github.com/apus-run/authzly/internal/infra/logger"
)

// InitServerDB initializes structured logging before opening the PostgreSQL connection.
func InitServerDB(v *conf.V) (db.Provider, func(), error) {
	if err := logger.InitLogger(v); err != nil {
		return nil, nil, err
	}
	return data.InitDB(v)
}
