package data

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm/logger"
)

type dbLogger struct{ logger.Interface }

func newDBLogger(writer logger.Writer, debug bool) dbLogger {
	level := logger.Warn
	if debug {
		level = logger.Info
	}
	return dbLogger{logger.New(writer, logger.Config{
		SlowThreshold: 200 * time.Millisecond,
		LogLevel:      level,
	})}
}

func (l dbLogger) LogMode(level logger.LogLevel) logger.Interface {
	return dbLogger{l.Interface.LogMode(level)}
}

// ParamsFilter strips bound SQL parameters before GORM renders log traces.
func (dbLogger) ParamsFilter(_ context.Context, sql string, _ ...interface{}) (statement string, params []interface{}) {
	return sql, nil
}

func (l dbLogger) Trace(ctx context.Context, begin time.Time, query func() (string, int64), err error) {
	if err != nil {
		var postgresErr interface{ SQLState() string }
		switch {
		case errors.Is(err, logger.ErrRecordNotFound):
			// Missing optional attributes are normal. Keep slow-query logging.
			err = nil
		case errors.As(err, &postgresErr):
			err = fmt.Errorf("PostgreSQL error (SQLSTATE %s)", postgresErr.SQLState())
		case errors.Is(err, context.Canceled):
			err = context.Canceled
		case errors.Is(err, context.DeadlineExceeded):
			err = context.DeadlineExceeded
		default:
			err = fmt.Errorf("database error (%T)", err)
		}
	}
	l.Interface.Trace(ctx, begin, query, err)
}
