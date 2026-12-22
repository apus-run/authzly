// Package httpx provides unified HTTP JSON response helpers and pagination parsing.
package httpx

import (
	"net/http"
	"strings"

	"github.com/apus-run/gala/components/ginx"
	"github.com/apus-run/gala/pkg/lang/value"
)

// JSONOK writes a standard success response: HTTP 200 with code=200.
// An empty msg defaults to "OK" and a nil data encodes as {}.
func JSONOK(ctx *ginx.Context, msg string, data any) {
	msg = value.Or(msg, http.StatusText(http.StatusOK))
	if data == nil {
		data = map[string]any{}
	}
	ctx.JSON(http.StatusOK, ginx.Result{Code: http.StatusOK, Msg: msg, Data: data})
}

// JSONE writes a standard error response where HTTP status and code match.
// A nil data encodes as {}.
func JSONE(ctx *ginx.Context, code int, msg string, data any) {
	if data == nil {
		data = map[string]any{}
	}
	ctx.JSON(code, ginx.Result{Code: code, Msg: msg, Data: data})
}

// BearerToken extracts a Bearer token from an Authorization header value.
func BearerToken(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
