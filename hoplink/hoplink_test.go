package hoplink

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

const hexPin = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func TestParse(t *testing.T) {
	good := "https://hop:tok-EN_123@hop.example.net:8443/?pin=sha256:" + hexPin
	link, err := ParseAddress("  " + good + " ")
	if err != nil {
		t.Fatal(err)
	}
	if link.Addr() != "hop.example.net:8443" || link.token != "tok-EN_123" || link.pin.String() != "sha256:"+hexPin {
		t.Fatalf("link = %+v", link)
	}
	// The address a hop prints is read back as the same hop.
	again, err := ParseAddress(Address("[2001:db8::7]:8443", "tok", link.pin))
	if err != nil || again.Addr() != "[2001:db8::7]:8443" || again.token != "tok" || again.pin != link.pin {
		t.Fatalf("round trip: %+v, %v", again, err)
	}
	if _, err := ParseAddress("https://hop:tok@hop.example.net:8443/?pin=SHA256:" + strings.ToUpper(hexPin)); err != nil {
		t.Fatalf("a pin in capitals: %v", err)
	}

	for name, bad := range map[string]string{
		"no pin":         "https://hop:tok@hop.example.net:8443/",
		"not https":      "http://hop:tok@hop.example.net:8443/?pin=sha256:" + hexPin,
		"socks":          "socks5://hop:tok@hop.example.net:8443/?pin=sha256:" + hexPin,
		"no port":        "https://hop:tok@hop.example.net/?pin=sha256:" + hexPin,
		"no token":       "https://hop.example.net:8443/?pin=sha256:" + hexPin,
		"user only":      "https://tok@hop.example.net:8443/?pin=sha256:" + hexPin,
		"empty token":    "https://hop:@hop.example.net:8443/?pin=sha256:" + hexPin,
		"short pin":      "https://hop:tok@hop.example.net:8443/?pin=sha256:0011",
		"not hex":        "https://hop:tok@hop.example.net:8443/?pin=sha256:" + strings.Repeat("zz", 32),
		"no algorithm":   "https://hop:tok@hop.example.net:8443/?pin=" + hexPin,
		"two pins":       "https://hop:tok@hop.example.net:8443/?pin=sha256:" + hexPin + "&pin=sha256:" + hexPin,
		"empty pin":      "https://hop:tok@hop.example.net:8443/?pin=",
		"not an address": "://",
	} {
		if _, err := ParseAddress(bad); err == nil {
			t.Errorf("%s: %q was read as a hop", name, bad)
		}
	}
}

// Whatever carries a pin is a hop's address to the rest of the program, a
// malformed one too: it must never be handed to a client that ignores the pin.
func TestSamePin(t *testing.T) {
	other := strings.Repeat("cd", 32)
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	whole := "https://hop:tok@hop.example.net:8443/?pin=sha256:" + hexPin
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{whole, whole, true},
		{whole, "https://***@other.example.net:9443/?pin=SHA256:" + strings.ToUpper(hexPin), true},
		{whole, "https://***@hop.example.net:8443/?pin=sha256:" + other, false},
		{whole, "https://***@hop.example.net:8443/", false},
		{whole, "https://***@hop.example.net:8443/?pin=sha256:" + hexPin + "&pin=sha256:" + other, false},
		{"https://hop.example.net:8443/?pin=", "https://hop.example.net:8443/?pin=", false},
		{"https://user:pass@proxy.example.net:8443", "https://user:pass@proxy.example.net:8443", false},
	} {
		if got := SamePin(parse(c.a), parse(c.b)); got != c.want {
			t.Errorf("SamePin(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
		if got := SamePin(parse(c.b), parse(c.a)); got != c.want {
			t.Errorf("SamePin(%q, %q) = %v, want %v", c.b, c.a, got, c.want)
		}
	}
	if SamePin(nil, parse(whole)) || SamePin(parse(whole), nil) {
		t.Error("SamePin with no address")
	}
}

func TestIsHop(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://hop:tok@hop.example.net:8443/?pin=sha256:" + hexPin: true,
		"http://hop.example.net:8443/?pin=sha256:" + hexPin:          true,
		"https://hop.example.net:8443/?pin=":                         true,
		"https://hop.example.net:8443/?x=1&pin=broken":               true,
		"https://user:pass@proxy.example.net:8443":                   false,
		"socks5://proxy.example.net:1080":                            false,
		"https://proxy.example.net:8443/?pinned=1":                   false,
		"": false,
	} {
		if got := IsHopAddress(raw); got != want {
			t.Errorf("IsHopAddress(%q) = %v, want %v", raw, got, want)
		}
	}
	if IsHop(nil) {
		t.Error("IsHop(nil)")
	}
	u, _ := url.Parse("https://hop:tok@hop.example.net:8443/?pin=sha256:" + hexPin)
	if !IsHop(u) {
		t.Error("IsHop of a whole address")
	}
}

func TestCheckTarget(t *testing.T) {
	for _, ok := range []string{"app.example.com:443", "203.0.113.7:22", "[2001:db8::1]:8080"} {
		if err := checkTarget(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "app.example.com", ":443", "app.example.com:",
		"app.example.com:443\r\nProxy-Authorization: x",
		"app.example.com:443 HTTP/1.1",
		"app example.com:443",
		"app.example.com:44\t3",
	} {
		if err := checkTarget(bad); err == nil {
			t.Errorf("%q was taken as a host and a port", bad)
		}
	}
}

func TestFailed(t *testing.T) {
	refused := &Refused{Target: "x:1", Reason: "outside"}
	unreachable := &Unreachable{Target: "x:1", Reason: "connection refused"}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{refused, false},
		{unreachable, false},
		{fmt.Errorf("wrapped: %w", refused), false},
		{errors.New("upstream proxy: no hop"), true},
	} {
		if got := Failed(c.err); got != c.want {
			t.Errorf("Failed(%v) = %v, want %v", c.err, got, c.want)
		}
	}
	if Failed(nil) {
		t.Error("Failed(nil)")
	}
	if !IsRefused(fmt.Errorf("wrapped: %w", refused)) || IsRefused(unreachable) || IsRefused(nil) {
		t.Error("IsRefused")
	}
}
