package httpx

import (
	"net/url"
	"testing"

	"github.com/apus-run/gala/components/db/page"
	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/pkg/errno"
)

func TestParsePagination(t *testing.T) {
	t.Parallel()

	var defaultParams page.Params
	tests := []struct {
		name       string
		query      url.Values
		wantOffset int
		wantLimit  int
		wantErr    error
	}{
		{
			name:       "defaults when omitted",
			query:      url.Values{},
			wantOffset: 0,
			wantLimit:  defaultParams.Limit(),
		},
		{
			name:       "valid offset and limit",
			query:      url.Values{"offset": {"20"}, "limit": {"50"}},
			wantOffset: 20,
			wantLimit:  50,
		},
		{
			name:    "negative offset fails",
			query:   url.Values{"offset": {"-1"}},
			wantErr: errno.ErrInvalidArgument,
		},
		{
			name:    "zero limit fails",
			query:   url.Values{"limit": {"0"}},
			wantErr: errno.ErrInvalidArgument,
		},
		{
			name:    "limit exceeding max fails",
			query:   url.Values{"limit": {"999999"}},
			wantErr: errno.ErrInvalidArgument,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			offset, limit, err := ParsePagination(tt.query)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantOffset, offset)
			require.Equal(t, tt.wantLimit, limit)
		})
	}
}

func TestBearerToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		header string
		want   string
	}{
		{name: "empty header", header: "", want: ""},
		{name: "standard bearer", header: "Bearer abc.def", want: "abc.def"},
		{name: "case insensitive scheme", header: "bearer   token123  ", want: "token123"},
		{name: "non bearer scheme", header: "Basic dXNlcjpwYXNz", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, BearerToken(tt.header))
		})
	}
}
