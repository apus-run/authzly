package rest_test

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apus-run/authzly/internal/scenario"
)

func TestReviewUsesCLIExamplesAndRejectsConflicts(t *testing.T) {
	r := setupControlRouter(t)
	const path = "/api/v1/admin/policy-set"
	raw, err := os.ReadFile("../../../examples/policies/policy.json")
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Equal(t, http.StatusOK, doJSON(t, r, http.MethodPut, path, doc).Code)
	tests, err := os.ReadFile("../../../examples/policies/tests.json")
	require.NoError(t, err)
	doc["scenarios"] = json.RawMessage(tests)
	require.Equal(t, http.StatusConflict, doJSON(t, r, http.MethodPost, path+"/review", doc).Code)
	doc["revision"] = 2
	resp := doJSON(t, r, http.MethodPost, path+"/review", doc)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var env struct{ Data scenario.Report }
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &env))
	require.Equal(t, 3, env.Data.Count)
	require.Zero(t, env.Data.Failed)
	require.Zero(t, env.Data.Changed)
	// Bound the entire document, including a valid suite with a large name.
	largeSuite := strings.Replace(string(tests), "reader owns the document", strings.Repeat("a", 4<<20), 1)
	doc["scenarios"] = json.RawMessage(largeSuite)
	require.Equal(t, http.StatusBadRequest, doJSON(t, r, http.MethodPost, path+"/review", doc).Code)
	doc["scenarios"] = json.RawMessage(tests)
	// Review inputs never become part of a policy document.
	require.Equal(t, http.StatusBadRequest, doJSON(t, r, http.MethodPut, path, doc).Code)
	require.Equal(t, http.StatusBadRequest, doJSON(t, r, http.MethodPost, path+"/validate", doc).Code)
	for _, invalid := range []string{`null`, `{"unknown":0}`, `{"cases":[]}`, `{"cases":[{"allow":false,"tenant_id":"other"}]}`} {
		doc["scenarios"] = json.RawMessage(invalid)
		require.Equal(t, http.StatusBadRequest, doJSON(t, r, http.MethodPost, path+"/review", doc).Code)
	}
}
