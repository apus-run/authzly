package health

import (
	"errors"
	"net/http"

	"github.com/apus-run/gala/components/ginx"
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/httpx"
)

// Handler exposes liveness and readiness HTTP endpoints.
type Handler struct {
	readiness *Readiness
}

func NewHandler(readiness *Readiness) *Handler {
	return &Handler{readiness: readiness}
}

func (h *Handler) RegisterRoutes(engine gin.IRoutes) {
	engine.GET("/healthz", ginx.Handle(h.Healthz))
	engine.GET("/readyz", ginx.Handle(h.Readyz))
}

func (h *Handler) Healthz(ctx *ginx.Context) {
	httpx.JSONOK(ctx, http.StatusText(http.StatusOK), map[string]string{"status": "ok"})
}

func (h *Handler) Readyz(ctx *ginx.Context) {
	var err error
	if h == nil || h.readiness == nil {
		err = errors.New("readiness checker is not configured")
	} else {
		err = h.readiness.Check(ctx.GetContext())
	}
	if err != nil {
		appErr := errno.ErrDependencyFailed.Wrap(err)
		_ = ctx.Error(appErr)
		ctx.AbortWithStatusJSON(appErr.HTTPStatus(), ginx.Result{
			Code: appErr.HTTPStatus(),
			Msg:  appErr.Message(),
			Data: map[string]any{},
		})
		return
	}
	httpx.JSONOK(ctx, http.StatusText(http.StatusOK), map[string]string{"status": "ready"})
}
