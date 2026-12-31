package intercept

import (
	"slices"
	"testing"
)

// verify_graphql and race_http send requests of the agent's making. They enter
// the rules and the judge by default, and a setting saved before they existed
// covers them through WebFetch.
func TestTheVerifierToolsEnterTheInterceptRules(t *testing.T) {
	for _, name := range []string{"verify_graphql", "race_http"} {
		if !slices.Contains(defaultEnabledTools, name) {
			t.Errorf("%s is not intercepted by default", name)
		}
		if !slices.Contains(interceptToolAliases["WebFetch"], name) {
			t.Errorf("a saved setting that intercepts WebFetch does not cover %s", name)
		}
	}
	// The offline ones stay out: they send nothing.
	for _, name := range []string{"verify_jwt", "ingest_openapi_surface"} {
		if slices.Contains(defaultEnabledTools, name) {
			t.Errorf("%s sends no request and does not need the rules", name)
		}
	}
}
