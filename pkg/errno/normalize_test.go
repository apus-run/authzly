package errno

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/apus-run/gala/pkg/errcode"
	"github.com/stretchr/testify/require"
)

func TestNormalize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		err        error
		wantNil    bool
		wantStatus int
		wantReason string
	}{
		{
			name:    "nil error returns nil",
			wantNil: true,
		},
		{
			name:       "context canceled maps to canceled",
			err:        fmt.Errorf("query failed: %w", context.Canceled),
			wantStatus: errcode.ErrCanceled.HTTPStatus(),
			wantReason: errcode.ErrCanceled.Reason(),
		},
		{
			name:       "deadline exceeded maps to timeout",
			err:        fmt.Errorf("rpc failed: %w", context.DeadlineExceeded),
			wantStatus: errcode.ErrTimeout.HTTPStatus(),
			wantReason: errcode.ErrTimeout.Reason(),
		},
		{
			name:       "known app error is preserved",
			err:        ErrForbidden.WithMessage("policy denied"),
			wantStatus: http.StatusForbidden,
			wantReason: "FORBIDDEN",
		},
		{
			name:       "unknown error maps to internal server error",
			err:        errors.New("unexpected sql driver detail"),
			wantStatus: http.StatusInternalServerError,
			wantReason: "INTERNAL_SERVER",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Normalize(tt.err)
			if tt.wantNil {
				require.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			require.Equal(t, tt.wantStatus, got.HTTPStatus())
			require.Equal(t, tt.wantReason, got.Reason())
		})
	}
}
