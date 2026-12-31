package guard

import "testing"

func TestTheVerifierToolsAreCoveredByTheTaintGuard(t *testing.T) {
	for _, name := range []string{"verify_graphql", "race_http"} {
		if !isTaintEscalatedTool(name) {
			t.Errorf("%s sends a request the agent wrote and is not held for the operator after tainted output", name)
		}
		if !isUntrustedOutputTool(name) {
			t.Errorf("%s returns text the target wrote and its output is not scanned", name)
		}
	}
	if isTaintEscalatedTool("verify_jwt") {
		t.Error("verify_jwt works offline and has nothing to hold")
	}
}
