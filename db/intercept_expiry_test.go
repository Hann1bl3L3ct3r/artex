package db

import (
	"testing"
	"time"
)

func TestInterceptRuleActiveAt(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)

	if !(InterceptRule{Enabled: true}).ActiveAt(now) {
		t.Fatal("enabled rule without expiry should be active")
	}
	if (InterceptRule{Enabled: false, ExpiresAt: &future}).ActiveAt(now) {
		t.Fatal("disabled rule should not be active")
	}
	if (InterceptRule{Enabled: true, ExpiresAt: &past}).ActiveAt(now) {
		t.Fatal("expired rule should not be active")
	}
	if !(InterceptRule{Enabled: true, ExpiresAt: &future}).ActiveAt(now) {
		t.Fatal("future-expiring rule should be active")
	}
}

func TestAssetInterceptExpiryStopsMatchingImmediately(t *testing.T) {
	past := time.Now().UTC().Add(-time.Second)
	future := time.Now().UTC().Add(time.Hour)

	expiredBlock := AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: "expired.example.test", ExpiresAt: &past}
	activeBlock := AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.test", ExpiresAt: &future}

	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{expiredBlock}, []string{"expired.example.test"}, nil, nil); ok {
		t.Fatal("expired block rule should not match")
	}
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{activeBlock}, []string{"blocked.example.test"}, nil, nil); !ok {
		t.Fatal("active block rule should match")
	}

	// An expired allow-list rule should no longer act as an active whitelist entry.
	expiredAllow := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "app.example.test", ExpiresAt: &past}
	dec := EvaluateAssetGate(nil, []AssetInterceptRule{expiredAllow}, []string{"other.example.test"}, nil, nil)
	if !dec.Allowed {
		t.Fatalf("expected expired-only allow rule set to be inactive, got %+v", dec)
	}
}
