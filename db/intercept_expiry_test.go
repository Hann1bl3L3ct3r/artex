package db

import (
	"strings"
	"testing"
	"time"
)

func TestInterceptRuleActiveAt(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)

	if !(InterceptRule{Enabled: true, Action: "allow"}).ActiveAt(now) {
		t.Fatal("enabled rule without expiry should be active")
	}
	if (InterceptRule{Enabled: false, Action: "allow", ExpiresAt: &future}).ActiveAt(now) {
		t.Fatal("disabled rule should not be active")
	}
	if (InterceptRule{Enabled: true, Action: "allow", ExpiresAt: &past}).ActiveAt(now) {
		t.Fatal("expired allow rule should not be active")
	}
	if !(InterceptRule{Enabled: true, Action: "allow", ExpiresAt: &future}).ActiveAt(now) {
		t.Fatal("future-expiring rule should be active")
	}
}

// A rule that denies or asks is a guard. It does not take itself away at a set
// time, whatever a row says: the call it guarded would go through unseen.
func TestOnlyAnAllowRuleRunsOut(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-time.Minute)
	for _, action := range []string{"deny", "ask", ""} {
		if !(InterceptRule{Enabled: true, Action: action, ExpiresAt: &past}).ActiveAt(now) {
			t.Errorf("a %q rule stopped applying when its stored expiry passed", action)
		}
		if (InterceptRule{Enabled: false, Action: action, ExpiresAt: &past}).ActiveAt(now) {
			t.Errorf("a disabled %q rule is active", action)
		}
	}
	// Global asset rules have no action and block; task rules say block or allow.
	for _, action := range []string{"", "block"} {
		if !(AssetInterceptRule{Enabled: true, Action: action, ExpiresAt: &past}).ActiveAt(now) {
			t.Errorf("a %q asset rule stopped applying when its stored expiry passed", action)
		}
	}
	if (AssetInterceptRule{Enabled: true, Action: "allow", ExpiresAt: &past}).ActiveAt(now) {
		t.Error("an expired allow entry is still active")
	}
}

func TestAssetInterceptExpiryStopsMatchingImmediately(t *testing.T) {
	past := time.Now().UTC().Add(-time.Second)
	future := time.Now().UTC().Add(time.Hour)

	expiredAllow := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "expired.example.test", ExpiresAt: &past}
	activeAllow := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "allowed.example.test", ExpiresAt: &future}

	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{expiredAllow}, []string{"expired.example.test"}, nil, nil); ok {
		t.Fatal("expired allow rule should not match")
	}
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{activeAllow}, []string{"allowed.example.test"}, nil, nil); !ok {
		t.Fatal("active allow rule should match")
	}

	// A block rule with a stored expiry in the past keeps blocking.
	staleBlock := AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.test", ExpiresAt: &past}
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{staleBlock}, []string{"blocked.example.test"}, nil, nil); !ok {
		t.Fatal("a block rule stopped matching when its stored expiry passed")
	}
	if dec := EvaluateAssetGate([]AssetInterceptRule{staleBlock}, nil, []string{"blocked.example.test"}, nil, nil); dec.Allowed {
		t.Fatalf("the gate let a blocked host through: %+v", dec)
	}
}

// A time-boxed allow rule closes its own entry when it expires. It must not
// take the allow list away with it: a task whose only allow rule ran out would
// otherwise accept every host there is.
func TestAnExpiredAllowRuleDoesNotOpenTheScope(t *testing.T) {
	past := time.Now().UTC().Add(-time.Second)
	future := time.Now().UTC().Add(time.Hour)
	expired := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "app.example.test", ExpiresAt: &past}
	live := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "api.example.test", ExpiresAt: &future}
	disabled := AssetInterceptRule{Enabled: false, Action: "allow", Kind: "exact_domain", Pattern: "app.example.test"}

	for _, host := range []string{"other.example.org", "app.example.test"} {
		dec := EvaluateAssetGate(nil, []AssetInterceptRule{expired}, []string{host}, nil, nil)
		if dec.Allowed {
			t.Errorf("%s is allowed by a task whose only allow rule has expired", host)
		}
		if !strings.Contains(dec.Reason, "expired") {
			t.Errorf("the rejection of %s does not say the scope expired: %q", host, dec.Reason)
		}
	}
	both := []AssetInterceptRule{expired, live}
	if dec := EvaluateAssetGate(nil, both, []string{"api.example.test"}, nil, nil); !dec.Allowed {
		t.Errorf("the live entry stopped matching: %+v", dec)
	}
	if dec := EvaluateAssetGate(nil, both, []string{"app.example.test"}, nil, nil); dec.Allowed || strings.Contains(dec.Reason, "expired") {
		t.Errorf("the expired entry next to a live one: %+v", dec)
	}
	// A rule the operator switched off is no allow list, as before.
	if dec := EvaluateAssetGate(nil, []AssetInterceptRule{disabled}, []string{"other.example.org"}, nil, nil); !dec.Allowed {
		t.Errorf("a disabled allow rule closed the scope: %+v", dec)
	}
	if dec := EvaluateAssetGate(nil, nil, []string{"other.example.org"}, nil, nil); !dec.Allowed {
		t.Errorf("no allow rules closed the scope: %+v", dec)
	}
}

// The built-in ".int" and ".mil" rows are partial-domain rules. Matched as bare
// substrings they rejected every "*.internal" host of an internal engagement.
func TestAPartialDomainRuleEndsOnALabel(t *testing.T) {
	cases := []struct {
		pattern, domain string
		want            bool
	}{
		{".int", "nato.int", true},
		{".int", "NATO.INT.", true},
		{".int", "dc01.corp.internal", false},
		{".int", "host.docker.internal", false},
		{".int", "ip-10-0-1-5.ec2.internal", false},
		{".int", "api.integration.example.com", false},
		// "int", "mil", "gov" and "edu" are also labels people give their own
		// hosts. The registry patterns match where a registry puts the label.
		{".int", "host.int.example.org", false},
		{".int", "db.int.uk", false},
		{".int", "int", false},
		{".mil", "army.mil", true},
		{".mil", "army.mil.kr", true},
		{".mil", "www.mil.example", false},
		{".mil", "shop.milano.example", false},
		{".gov", "agency.gov", true},
		{".gov", "service.gov.uk", true},
		{".gov", "SERVICE.GOV.UK.", true},
		{".gov", "data.gov.example.com", false},
		{".gov", "data.governance.example", false},
		{".gov", "www.gov.x1", false},
		{".gov.cn", "www.beijing.gov.cn", true},
		{".edu", "cs.university.edu", true},
		{".edu", "cs.university.edu.au", true},
		{".edu", "cs.edu.example.org", false},
		{".edu", "cs.education.example", false},
		// Every other dot pattern still matches wherever its labels sit.
		{".corp", "db.corp.example.com", true},
		{".corp", "db.corp", true},
		{".corp", "db.corporate.example.com", false},
		{".internal.int", "a.internal.internal.int", true},
		// Patterns without a leading dot, or with their own trailing dot, stay substrings.
		{"gov", "data.governance.example", true},
		{".corp.", "db.corp.example.com", true},
		{".corp.", "db.corporate.example.com", false},
	}
	for _, c := range cases {
		rule := AssetInterceptRule{Enabled: true, Kind: "fuzzy_domain", Pattern: c.pattern}
		if _, _, got := MatchAssetInterceptRules([]AssetInterceptRule{rule}, []string{c.domain}, nil, nil); got != c.want {
			t.Errorf("pattern %q against %q: matched=%v, want %v", c.pattern, c.domain, got, c.want)
		}
	}
}
