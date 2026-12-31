package db

import "testing"

// An ask of the taint guard has no rule behind it and is not a model verdict.
// It used to be filed under "unknown".
func TestInterceptSourceNamesTheGuard(t *testing.T) {
	for reason, want := range map[string]string{
		"[Guard] Suspected prompt injection in tool output this agent read": "guard",
		"[Model] looks destructive":                                         "model",
		"":                                                                  "unknown",
	} {
		if got := interceptSource(0, reason); got != want {
			t.Errorf("%q: %s, want %s", reason, got, want)
		}
	}
	if got := interceptSource(5, "[Guard] x"); got != "rule" {
		t.Errorf("a rule decision: %s", got)
	}
}
