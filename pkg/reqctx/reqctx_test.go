package reqctx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRequestContext(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	require.Empty(t, RequestID(ctx))
	_, ok := TenantID(ctx)
	require.False(t, ok)
	_, ok = SubjectID(ctx)
	require.False(t, ok)

	ctx = WithRequestID(ctx, "req-123")
	ctx = WithTenantID(ctx, "tenant-acme")
	ctx = WithSubjectID(ctx, "user-42")

	require.Equal(t, "req-123", RequestID(ctx))
	tenant, ok := TenantID(ctx)
	require.True(t, ok)
	require.Equal(t, "tenant-acme", tenant)
	subject, ok := SubjectID(ctx)
	require.True(t, ok)
	require.Equal(t, "user-42", subject)
}
