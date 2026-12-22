package domain_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/domain"
)

func TestGrantValidity(t *testing.T) {
	t.Parallel()
	start := time.Unix(100, 0)
	end := start.Add(time.Hour)
	before := start.Add(-time.Nanosecond)
	for _, tc := range []struct {
		name        string
		from, until *time.Time
		now         time.Time
		valid       bool
		active      bool
		next        *time.Time
	}{
		{"permanent", nil, nil, start, true, true, nil},
		{"scheduled", &start, &end, before, true, false, &start},
		{"start inclusive", &start, &end, start, true, true, &end},
		{"end exclusive", &start, &end, end, true, false, nil},
		{"no start", nil, &end, start, true, true, &end},
		{"no end", &start, nil, end, true, true, nil},
		{"empty", &start, &start, before, false, false, nil},
		{"reversed", &end, &start, before, false, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			binding := domain.SubjectRoleBinding{ValidFrom: tc.from, ExpiresAt: tc.until}
			override := domain.SubjectOverrideRule{ValidFrom: tc.from, ExpiresAt: tc.until}
			window := binding.Validity()
			require.Equal(t, window, override.Validity())
			require.Equal(t, tc.valid, window.Valid())
			require.Equal(t, tc.active, window.ActiveAt(tc.now))
			next, ok := window.NextBoundary(tc.now)
			require.Equal(t, tc.next != nil, ok)
			if tc.next != nil {
				require.Equal(t, *tc.next, next)
			}
		})
	}
}
