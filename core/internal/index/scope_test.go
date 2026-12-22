package index

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMergeAllScopes(t *testing.T) {
	s := make(Scopes)
	i := 7
	for _, tenant := range []string{"t", "*"} {
		for _, resource := range []string{"r", "*"} {
			for _, action := range []string{"a", "*"} {
				s.Add(tenant, resource, action, i)
				s.Add(tenant, resource, action, 8)
				s.Add(tenant, resource, action, 8)
				i--
			}
		}
	}
	s.Add("other", "r", "a", 9)
	for _, test := range []struct {
		tenant, resource, action string
		want                     []int
	}{
		{"t", "r", "a", []int{0, 1, 2, 3, 4, 5, 6, 7, 8}},
		{"*", "*", "*", []int{0, 8}},
		{"t", "*", "a", []int{0, 1, 4, 5, 8}},
	} {
		cursor := s.Lookup(test.tenant, test.resource, test.action)
		var got []int
		for i, ok := cursor.Next(); ok; i, ok = cursor.Next() {
			got = append(got, i)
		}
		require.Equal(t, test.want, got)
	}
}
