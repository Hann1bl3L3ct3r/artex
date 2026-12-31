package intercept

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCachedRuleExpiryTakesEffectWithoutInvalidate(t *testing.T) {
	past := time.Now().UTC().Add(-time.Second)
	future := time.Now().UTC().Add(time.Hour)

	ic := &Interceptor{
		cached: []compiledRule{
			{InterceptRule: db.InterceptRule{
				ID: 1, Name: "expired allow", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: "string", Pattern: "subfinder",
				Action: "allow", ExpiresAt: &past,
			}},
			{InterceptRule: db.InterceptRule{
				ID: 2, Name: "active ask", Enabled: true, Priority: 50,
				MatchTarget: "tool_input", MatchType: "string", Pattern: "subfinder",
				Action: "ask", ExpiresAt: &future,
			}},
		},
	}

	dec, matched := ic.Match("Bash", []byte(`{"command":"subfinder -d example.test"}`))
	if !matched {
		t.Fatal("expected fallback active ask rule to match")
	}
	if dec.RuleID != 2 || dec.Action != "ask" {
		t.Fatalf("expected expired allow rule to be skipped immediately, got rule=%d action=%s", dec.RuleID, dec.Action)
	}
}
