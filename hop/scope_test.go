package hop

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseScope(t *testing.T) {
	s, err := ParseScope([]string{
		" 203.0.113.9/24 ", "203.0.113.0/24", "198.51.100.7", "::ffff:198.51.100.8",
		"Example.COM.", "*.Corp.Example.org", "2001:db8:1::/48", "", "example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.0/24", "198.51.100.7", "198.51.100.8", "example.com", "*.corp.example.org", "2001:db8:1::/48"}
	if got := s.Entries(); !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}

	for _, bad := range [][]string{
		nil,
		{"", "  "},
		{"0.0.0.0/0"},
		{"::/0"},
		{"203.0.113.0/33"},
		{"fe80::1%eth0"},
		{"*"},
		{"*.com"},
		{"exa mple.com"},
		{"https://example.com"},
		{"example.com:443"},
		{"b\u00fccher.example"},
	} {
		if _, err := ParseScope(bad); err == nil {
			t.Errorf("ParseScope(%q) gave no error", bad)
		}
	}
	if _, err := ParseScope(nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("an empty scope has to say it is empty, got %v", err)
	}
}

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, len(list))
	for i, a := range list {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

func TestDecide(t *testing.T) {
	scope, err := ParseScope([]string{"203.0.113.0/24", "10.20.0.0/16", "app.example.com", "*.corp.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string][]netip.Addr{
		"app.example.com":          addrs("198.51.100.10"),
		"internal.example.com":     addrs("10.20.3.3"),
		"evil.example.net":         addrs("198.51.100.99"),
		"rebind.corp.example.org":  addrs("127.0.0.1"),
		"meta.corp.example.org":    addrs("169.254.169.254"),
		"priv.corp.example.org":    addrs("192.168.1.10"),
		"inrange.corp.example.org": addrs("10.20.9.9"),
		"mixed.corp.example.org":   addrs("127.0.0.1", "198.51.100.20", "10.0.0.1", "198.51.100.20"),
		"self.corp.example.org":    addrs("10.20.0.5"),
		"corp.example.org":         addrs("198.51.100.30"),
		"mapped.corp.example.org":  addrs("::ffff:127.0.0.1"),
		"shared.corp.example.org":  addrs("100.64.1.1"),
		"nat64.corp.example.org":   addrs("64:ff9b::7f00:1"),
		"v6.corp.example.org":      addrs("2001:db8:5::1"),
		"ula.corp.example.org":     addrs("fd12:3456::1"),
		// What a resolver that reads numbers the old way makes of this name.
		"2130706433": addrs("127.0.0.1"),
	}
	g := &gate{
		scope: scope,
		own:   map[netip.Addr]struct{}{netip.MustParseAddr("10.20.0.5"): {}},
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			if a, ok := names[host]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		},
	}
	cases := []struct {
		host   string
		want   []string
		reason string
		fails  bool
	}{
		// Addresses.
		{host: "203.0.113.50", want: []string{"203.0.113.50"}},
		{host: "::ffff:203.0.113.9", want: []string{"203.0.113.9"}},
		{host: "10.20.7.7", want: []string{"10.20.7.7"}},
		{host: "203.0.114.1", reason: reasonAddrOutside},
		{host: "198.51.100.10", reason: reasonAddrOutside},
		{host: "127.0.0.1", reason: reasonNever},
		{host: "::1", reason: reasonNever},
		{host: "0.0.0.0", reason: reasonNever},
		{host: "169.254.169.254", reason: reasonNever},
		{host: "100.100.100.200", reason: reasonNever},
		{host: "224.0.0.1", reason: reasonNever},
		{host: "10.20.0.5", reason: reasonNever},
		// Names the scope lists reach public addresses only.
		{host: "app.example.com", want: []string{"198.51.100.10"}},
		{host: "APP.Example.com.", want: []string{"198.51.100.10"}},
		{host: "v6.corp.example.org", want: []string{"2001:db8:5::1"}},
		{host: "rebind.corp.example.org", reason: reasonNamePrivate},
		{host: "meta.corp.example.org", reason: reasonNamePrivate},
		{host: "priv.corp.example.org", reason: reasonNamePrivate},
		{host: "mapped.corp.example.org", reason: reasonNamePrivate},
		{host: "shared.corp.example.org", reason: reasonNamePrivate},
		{host: "nat64.corp.example.org", reason: reasonNamePrivate},
		{host: "ula.corp.example.org", reason: reasonNamePrivate},
		{host: "self.corp.example.org", reason: reasonNamePrivate},
		// Unless a range in the scope holds the address.
		{host: "inrange.corp.example.org", want: []string{"10.20.9.9"}},
		{host: "mixed.corp.example.org", want: []string{"198.51.100.20"}},
		// Names the scope does not list reach what the ranges hold.
		{host: "internal.example.com", want: []string{"10.20.3.3"}},
		{host: "evil.example.net", reason: reasonNameOutside},
		{host: "corp.example.org", reason: reasonNameOutside},
		{host: "2130706433", reason: reasonNameOutside},
		// Not names.
		{host: "bad host!", reason: reasonNotAHost},
		{host: "", reason: reasonNotAHost},
		{host: "fe80::1%eth0", reason: reasonNever},
		// A name that does not resolve is a failure, not a refusal.
		{host: "nx.corp.example.org", fails: true},
	}
	for _, c := range cases {
		got, reason, err := g.decide(context.Background(), c.host)
		if c.fails {
			if !errors.Is(err, errNoAddress) {
				t.Errorf("%q: err = %v, want errNoAddress", c.host, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: unexpected error %v", c.host, err)
			continue
		}
		var gotText []string
		for _, a := range got {
			gotText = append(gotText, a.String())
		}
		if !reflect.DeepEqual(gotText, c.want) || reason != c.reason {
			t.Errorf("%q: got %v, reason %q; want %v, reason %q", c.host, gotText, reason, c.want, c.reason)
		}
	}
}

// A scope of names only says at once that another name is outside it. The
// hop does not look the name up for the caller.
func TestDecideDoesNotResolveWhatCannotBeInScope(t *testing.T) {
	scope, err := ParseScope([]string{"app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	looked := 0
	g := &gate{scope: scope, lookup: func(context.Context, string) ([]netip.Addr, error) {
		looked++
		return addrs("198.51.100.10"), nil
	}}
	if _, reason, err := g.decide(context.Background(), "other.example.net"); err != nil || reason != reasonNameOutside {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	if looked != 0 {
		t.Fatalf("the name was looked up %d time(s)", looked)
	}
	if got, _, _ := g.decide(context.Background(), "app.example.com"); len(got) != 1 || looked != 1 {
		t.Fatalf("the name in scope: got %v after %d lookup(s)", got, looked)
	}
}
