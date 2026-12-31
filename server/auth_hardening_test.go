package server

import (
	"net/netip"
	"testing"
	"time"
)

func TestJWTPasswordVersionRevocation(t *testing.T) {
	key := []byte("test-signing-key-32-characters!!")
	tokV0, err := signJWTWithVersion(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	tokV1, err := signJWTWithVersion(key, 1)
	if err != nil {
		t.Fatal(err)
	}

	if !verifyJWTVersion(tokV0, key, 0) {
		t.Fatal("v0 token should be valid when minVersion is 0")
	}
	if verifyJWTVersion(tokV0, key, 1) {
		t.Fatal("v0 token must be rejected after password version bumps to 1")
	}
	if !verifyJWTVersion(tokV1, key, 1) {
		t.Fatal("v1 token should be valid when minVersion is 1")
	}
}

func TestLoginRateLimiterGroupsIPv6BySlash64(t *testing.T) {
	var lim loginRateLimiter
	now := time.Now()
	if got := lim.bucketKey("[2001:db8:abcd:1234::1]:44321"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("unexpected IPv6 bucket key: %q", got)
	}
	if got := lim.bucketKey("[2001:db8:abcd:1234::9999]:55555"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("second IPv6 host in same /64 should share bucket, got %q", got)
	}
	for i := 0; i < loginFailLimit; i++ {
		lim.recordFailure("[2001:db8:abcd:1234::1]:1234", now)
	}
	if lim.allowed("[2001:db8:abcd:1234::9999]:5678", now) {
		t.Fatal("expected /64 IPv6 sibling to be throttled after limit reached")
	}
	if !lim.allowed("[2001:db8:abcd:9999::1]:5678", now) {
		t.Fatal("different /64 IPv6 prefix should remain allowed")
	}
	lim.reset("[2001:db8:abcd:1234::2]:1111")
	if !lim.allowed("[2001:db8:abcd:1234::9999]:5678", now) {
		t.Fatal("reset should clear /64 bucket")
	}
}

func TestMCPAccessEmptyAllowlistDefaultsToLoopback(t *testing.T) {
	var access mcpAccess
	if !access.permits(netip.MustParseAddr("127.0.0.1"), true) {
		t.Fatal("empty allowlist must allow IPv4 loopback")
	}
	if !access.permits(netip.MustParseAddr("::1"), true) {
		t.Fatal("empty allowlist must allow IPv6 loopback")
	}
	if access.permits(netip.MustParseAddr("198.51.100.7"), true) {
		t.Fatal("empty allowlist must reject non-loopback caller")
	}
	if access.permits(netip.Addr{}, false) {
		t.Fatal("unknown peer must be rejected")
	}
}
