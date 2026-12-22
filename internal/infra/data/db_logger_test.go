package data

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type bufWriter struct{ bytes.Buffer }

func (w *bufWriter) Printf(format string, args ...interface{}) {
	fmt.Fprintf(&w.Buffer, format, args...)
}

type fakePGError struct{ code string }

func (e fakePGError) Error() string {
	return "duplicate key value violates unique constraint: secret-email@example.com"
}
func (e fakePGError) SQLState() string { return e.code }

func TestDBLoggerExpectedMiss(t *testing.T) {
	t.Parallel()
	var out bufWriter
	l := newDBLogger(&out, false)
	query := func() (string, int64) { return "SELECT optional_attributes", 0 }
	l.Trace(t.Context(), time.Now(), query, gorm.ErrRecordNotFound)
	require.Empty(t, out.String())
	l.Trace(t.Context(), time.Now().Add(-time.Second), query, gorm.ErrRecordNotFound)
	require.Contains(t, out.String(), "optional_attributes")
}

func TestDBLogger_RedactsParamsAndDriverDetails(t *testing.T) {
	t.Parallel()

	var out bufWriter
	l := newDBLogger(&out, true)

	sql, params := l.ParamsFilter(context.Background(), "SELECT * FROM users WHERE email = $1", "secret@example.com")
	require.Equal(t, "SELECT * FROM users WHERE email = $1", sql)
	require.Nil(t, params)

	l.Trace(context.Background(), time.Now(), func() (string, int64) {
		return "INSERT INTO users VALUES ($1)", 0
	}, fakePGError{code: "23505"})
	require.Contains(t, out.String(), "SQLSTATE 23505")
	require.NotContains(t, out.String(), "secret-email@example.com")

	out.Reset()
	l.Trace(context.Background(), time.Now(), func() (string, int64) {
		return "SELECT 1", 0
	}, errors.New("raw secret token"))
	require.NotContains(t, out.String(), "raw secret token")
	require.Contains(t, out.String(), "database error")
}
