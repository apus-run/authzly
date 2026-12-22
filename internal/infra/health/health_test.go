package health

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestReadiness_Check(t *testing.T) {
	t.Parallel()

	pgErr := errors.New("pg down")
	redisErr := errors.New("redis down")

	tests := []struct {
		name      string
		readiness *Readiness
		wantErrs  []error
	}{
		{
			name: "all checks healthy",
			readiness: NewCustomReadiness(
				NamedCheck{Name: "postgres", Ping: func(context.Context) error { return nil }},
				NamedCheck{Name: "redis", Ping: func(context.Context) error { return nil }},
			),
		},
		{
			name: "aggregates multiple failing checks",
			readiness: NewCustomReadiness(
				NamedCheck{Name: "postgres", Ping: func(context.Context) error { return pgErr }},
				NamedCheck{Name: "redis", Ping: func(context.Context) error { return redisErr }},
			),
			wantErrs: []error{pgErr, redisErr},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.readiness.Check(context.Background())
			if len(tt.wantErrs) == 0 {
				require.NoError(t, err)
				return
			}
			for _, want := range tt.wantErrs {
				require.ErrorIs(t, err, want)
			}
		})
	}
}

func TestHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name       string
		path       string
		readiness  *Readiness
		wantStatus int
	}{
		{
			name:       "healthz returns 200",
			path:       "/healthz",
			readiness:  NewCustomReadiness(),
			wantStatus: http.StatusOK,
		},
		{
			name:       "readyz returns 200 when ready",
			path:       "/readyz",
			readiness:  NewCustomReadiness(NamedCheck{Name: "db", Ping: func(context.Context) error { return nil }}),
			wantStatus: http.StatusOK,
		},
		{
			name:       "readyz returns 503 when dependency fails",
			path:       "/readyz",
			readiness:  NewCustomReadiness(NamedCheck{Name: "db", Ping: func(context.Context) error { return errors.New("down") }}),
			wantStatus: http.StatusServiceUnavailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := gin.New()
			NewHandler(tt.readiness).RegisterRoutes(engine)

			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.path, http.NoBody)
			engine.ServeHTTP(rec, req)
			require.Equal(t, tt.wantStatus, rec.Code)
		})
	}
}
