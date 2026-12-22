// Package errno defines shared application error sentinels and normalization rules.
package errno

import (
	"net/http"

	"github.com/apus-run/gala/pkg/errcode"
)

// Common errors are copy-on-write errcode sentinels. Request paths may safely
// decorate them with WithMessage/KV/Wrap without mutating the shared value.
var (
	ErrBadRequest          = errcode.New(http.StatusBadRequest, "BAD_REQUEST", "Bad Request")
	ErrUnauthorized        = errcode.New(http.StatusUnauthorized, "UNAUTHORIZED", "Unauthorized")
	ErrForbidden           = errcode.New(http.StatusForbidden, "FORBIDDEN", "Forbidden")
	ErrInvalidArgument     = errcode.New(http.StatusBadRequest, "INVALID_ARGUMENTS", "Invalid Arguments")
	ErrNotFound            = errcode.New(http.StatusNotFound, "NOT_FOUND", "Not Found")
	ErrConflict            = errcode.New(http.StatusConflict, "CONFLICT", "Conflict")
	ErrTooManyRequests     = errcode.New(http.StatusTooManyRequests, "TOO_MANY_REQUESTS", "Too Many Requests")
	ErrInternalServer      = errcode.New(http.StatusInternalServerError, "INTERNAL_SERVER", "Internal Server Error")
	ErrDependencyFailed    = errcode.New(http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Service Unavailable")
	ErrFeatureNotAvailable = errcode.ErrNotImplemented.WithMessage("Not Implemented")
)
