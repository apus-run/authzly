// Package web serves the same-origin management UI. All tenant data
// goes through the existing authenticated API routes.
package web

import (
	"bytes"
	_ "embed"
	"net/http"

	"github.com/a-h/templ"
	"github.com/gin-gonic/gin"
)

//go:generate go tool templ generate -path .

//go:embed assets/styles.css
var styles []byte

//go:embed assets/app.js
var app []byte

//go:embed assets/model.js
var model []byte

//go:embed assets/ui.js
var ui []byte

//go:embed assets/review.js
var review []byte

//go:embed assets/management.js
var management []byte

//go:embed assets/vendor/basecoat-1.4.9.min.css
var basecoatCSS []byte

//go:embed assets/vendor/htmx-2.0.11.min.js
var htmxJS []byte

// RegisterRoutes exposes the public, data-free console and its page fragments.
func RegisterRoutes(r gin.IRouter) {
	r.GET("/console/", func(c *gin.Context) { render(c, consoleDocument()) })
	r.GET("/console/views/:page", func(c *gin.Context) {
		page, ok := findConsolePage(c.Param("page"))
		if !ok {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		render(c, pageFrame(page))
	})
	r.GET("/console/styles.css", asset("text/css", styles))
	r.GET("/console/basecoat-1.4.9.min.css", asset("text/css", basecoatCSS))
	r.GET("/console/htmx-2.0.11.min.js", asset("text/javascript", htmxJS))
	r.GET("/console/app.js", asset("text/javascript", app))
	r.GET("/console/model.js", asset("text/javascript", model))
	r.GET("/console/ui.js", asset("text/javascript", ui))
	r.GET("/console/review.js", asset("text/javascript", review))
	r.GET("/console/management.js", asset("text/javascript", management))
}

func render(c *gin.Context, component templ.Component) {
	var body bytes.Buffer
	if err := component.Render(c.Request.Context(), &body); err != nil {
		_ = c.Error(err)
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	consoleHeaders(c)
	c.Data(http.StatusOK, "text/html; charset=utf-8", body.Bytes())
}

func asset(mime string, body []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		consoleHeaders(c)
		c.Data(http.StatusOK, mime+"; charset=utf-8", body)
	}
}

func consoleHeaders(c *gin.Context) {
	c.Header("Cache-Control", "no-cache")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
}
