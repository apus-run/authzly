// Package error renders errors attached to gin.Context into unified JSON responses.
package error

import (
	"github.com/apus-run/gala/components/ginx"
	"github.com/apus-run/gala/components/logger"
	"github.com/apus-run/gala/pkg/errcode"
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/httpx"
)

type Builder struct{}

func NewBuilder() *Builder { return &Builder{} }

func (b *Builder) Build() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := ginx.WrapContext(c)
		c.Next()

		if len(c.Errors) == 0 {
			return
		}

		err := c.Errors.Last().Err
		appErr := errno.Normalize(err)
		if appErr == nil {
			return
		}

		logRequestError(ctx, "rest request failed", err)
		if c.Writer.Written() {
			return
		}
		_, body := errcode.Respond(appErr)
		data := any(body.Metadata)
		if body.Metadata == nil {
			data = map[string]any{}
		}
		httpx.JSONE(ctx, appErr.HTTPStatus(), body.Detail, data)
		c.Abort()
	}
}

func logRequestError(ctx *ginx.Context, msg string, err error) {
	if err == nil {
		return
	}
	attrs := []any{
		logger.String("request_id", ctx.GetRequestId()),
		logger.String("path", ctx.URLPath()),
		logger.String("error", err.Error()),
	}
	if errcode.HTTPStatus(err) >= 500 {
		logger.Error(msg, attrs...)
		return
	}
	logger.Warn(msg, attrs...)
}
