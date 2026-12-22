package httpx

import (
	"fmt"
	"net/url"
	"reflect"
	"strconv"

	"github.com/apus-run/gala/components/db/page"
	"github.com/apus-run/gala/components/ginx"
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/pkg/errno"
)

// Pagination parses offset and limit query parameters using Gala pagination defaults.
func Pagination(ctx *ginx.Context) (offset, limit int, err error) {
	return ParsePagination(ctx.Request.URL.Query())
}

// ParsePagination reads offset and limit from an already decoded query map.
func ParsePagination(query url.Values) (offset, limit int, err error) {
	var params page.Params
	if raw := query.Get("offset"); raw != "" {
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 {
			return 0, 0, fmt.Errorf("invalid offset %q: %w", raw, errno.ErrInvalidArgument)
		}
	}
	if raw := query.Get("limit"); raw != "" {
		params.Size, err = strconv.Atoi(raw)
		if err != nil || params.Size < 1 || params.Size > page.MaxSize {
			return 0, 0, fmt.Errorf("invalid limit %q: %w", raw, errno.ErrInvalidArgument)
		}
	}
	return offset, params.Limit(), nil
}

// JSONPage writes a standard paginated list response, encoding nil slices as [].
func JSONPage(ctx *ginx.Context, items any, total int64, offset, limit int) {
	v := reflect.ValueOf(items)
	if !v.IsValid() || (v.Kind() == reflect.Slice && v.IsNil()) {
		items = []any{}
	}
	JSONOK(ctx, "OK", gin.H{
		"items":  items,
		"total":  total,
		"offset": offset,
		"limit":  limit,
	})
}
