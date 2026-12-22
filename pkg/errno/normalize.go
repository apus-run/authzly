package errno

import (
	"context"
	"errors"

	"github.com/apus-run/gala/pkg/errcode"
)

// Normalize converts an arbitrary error into an application AppError with
// consistent external messaging and safe internal error redaction.
func Normalize(err error, mappers ...errcode.Mapper) *errcode.AppError {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, context.Canceled):
		return errcode.ErrCanceled.Wrap(err)
	case errors.Is(err, context.DeadlineExceeded):
		return errcode.ErrTimeout.Wrap(err)
	}
	appErr := errcode.Normalize(err, mappers...)
	if appErr.Is(errcode.ErrInternal) {
		return ErrInternalServer.Wrap(err)
	}
	return appErr
}
