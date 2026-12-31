package oast

import (
	"testing"
)

func TestTokenFromDNSName(t *testing.T) {
	tok := "abcdef234567"
	if got := tokenFromDNSName(tok+".oast.example.com", "oast.example.com"); got != tok {
		t.Fatalf("expected %q, got %q", tok, got)
	}
	// Subdomain exfil prefix before token still extracts token cleanly.
	if got := tokenFromDNSName("secret-label."+tok+".oast.example.com.", "oast.example.com"); got != tok {
		t.Fatalf("expected %q from exfil prefix, got %q", tok, got)
	}
	// Wrong zone is ignored.
	if got := tokenFromDNSName(tok+".other.example.com", "oast.example.com"); got != "" {
		t.Fatalf("wrong zone should not extract token, got %q", got)
	}
	// Without zone configured, leftmost valid label matches.
	if got := tokenFromDNSName(tok+".local", ""); got != tok {
		t.Fatalf("expected %q without zone, got %q", tok, got)
	}
}

func TestValidateConfigRejectsNonLoopbackDNSBind(t *testing.T) {
	cfg := Config{Bind: "127.0.0.1:0", DNSBind: "0.0.0.0:5353"}
	if err := validateConfig(&cfg); err == nil {
		t.Fatal("expected non-loopback DNSBind to be rejected")
	}
	cfg2 := Config{Bind: "127.0.0.1:0", DNSBind: "127.0.0.1:5353"}
	if err := validateConfig(&cfg2); err != nil {
		t.Fatalf("expected loopback DNSBind to pass: %v", err)
	}
}
