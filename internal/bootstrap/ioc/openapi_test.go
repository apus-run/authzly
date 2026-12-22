package ioc

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/internal/infra/conf"
	"github.com/apus-run/authzly/internal/infra/health"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/controlperm"
	"github.com/apus-run/authzly/internal/transport/rest"
)

var ginParamPattern = regexp.MustCompile(`:([A-Za-z0-9_]+)`)

func normalizeGinPath(path string) string {
	return ginParamPattern.ReplaceAllString(path, "{$1}")
}

// TestOpenAPI_MatchesRegisteredRoutes ensures api/openapi/openapi.yaml stays in
// lockstep with all HTTP routes registered by InitHTTP.
func TestOpenAPI_MatchesRegisteredRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)

	specPath := filepath.Join("..", "..", "..", "api", "openapi", "openapi.yaml")
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile(specPath)
	require.NoError(t, err)
	require.NoError(t, doc.Validate(context.Background()))

	var specRoutes []string
	for path, item := range doc.Paths.Map() {
		for method := range item.Operations() {
			specRoutes = append(specRoutes, method+" "+path)
		}
	}
	sort.Strings(specRoutes)

	memStore := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(memStore)
	require.NoError(t, err)
	ctrlSvc, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(memStore), cache.NoopNotifier{}, mgr.Invalidate)
	require.NoError(t, err)

	server := InitHTTP(
		&conf.ServerConfig{},
		health.NewHandler(health.NewCustomReadiness()),
		rest.NewHandler(svc.NewService(mgr)),
		rest.NewControlHandler(ctrlSvc),
		nil,
	)

	routes := server.Router().Routes()
	ginRoutes := make([]string, 0, len(routes))
	for _, r := range routes {
		ginRoutes = append(ginRoutes, r.Method+" "+normalizeGinPath(r.Path))
		if strings.HasPrefix(r.Path, "/api/v1/admin/") {
			require.NotEmpty(t, controlperm.HTTP(r.Method, r.Path, true), "%s %s has no control permission", r.Method, r.Path)
		}
	}
	for _, method := range authzv1.ControlService_ServiceDesc.Methods {
		require.NotEmpty(t, controlperm.RPC(method.MethodName, true), "no control permission for %s", method.MethodName)
	}
	sort.Strings(ginRoutes)

	require.Equal(t, specRoutes, ginRoutes)
}
