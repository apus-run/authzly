package error

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apus-run/gala/components/ginx"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/pkg/errno"
)

func TestErrorMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name       string
		handler    gin.HandlerFunc
		wantStatus int
		wantCode   int
		wantMsg    string
	}{
		{
			name: "maps known app error to matching status",
			handler: func(c *gin.Context) {
				_ = c.Error(errno.ErrForbidden.WithMessage("access denied"))
			},
			wantStatus: http.StatusForbidden,
			wantCode:   http.StatusForbidden,
			wantMsg:    "access denied",
		},
		{
			name: "redacts unknown internal error",
			handler: func(c *gin.Context) {
				_ = c.Error(errors.New("raw db error"))
			},
			wantStatus: http.StatusInternalServerError,
			wantCode:   http.StatusInternalServerError,
			wantMsg:    "Internal Server Error",
		},
		{
			name: "does not overwrite already written response",
			handler: func(c *gin.Context) {
				c.JSON(http.StatusTeapot, ginx.Result{Code: http.StatusTeapot, Msg: "custom", Data: map[string]any{}})
				_ = c.Error(errno.ErrInternalServer)
			},
			wantStatus: http.StatusTeapot,
			wantCode:   http.StatusTeapot,
			wantMsg:    "custom",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := gin.New()
			engine.Use(NewBuilder().Build())
			engine.GET("/test", tt.handler)

			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/test", http.NoBody)
			engine.ServeHTTP(rec, req)

			require.Equal(t, tt.wantStatus, rec.Code)
			var body ginx.Result
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			require.Equal(t, tt.wantCode, body.Code)
			require.Equal(t, tt.wantMsg, body.Msg)
		})
	}
}
