package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/hop"
	"github.com/Autumn-27/artex/hoplink"
	"github.com/Autumn-27/artex/traffic"
)

type hopRecord struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *hopRecord) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *hopRecord) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

// hopLab is a real hop on a loopback port. Its way out is a table, so that
// the scope is decided on documentation addresses, as it would be on real
// ones, while the connection ends at a listener of the test.
type hopLab struct {
	srv    *hop.Server
	addr   string
	token  string
	url    string
	record *hopRecord
	dials  atomic.Int64

	mu     sync.Mutex
	names  map[string][]netip.Addr
	routes map[string]string
}

func (l *hopLab) name(host, addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.names[host] = []netip.Addr{netip.MustParseAddr(addr)}
}

func (l *hopLab) route(addr, listener string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.routes[addr] = strings.TrimPrefix(strings.TrimPrefix(listener, "https://"), "http://")
}

func newHopLab(t *testing.T, scope ...string) *hopLab {
	t.Helper()
	id, token, err := hop.Create(filepath.Join(t.TempDir(), "hop"))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := hop.ParseScope(scope)
	if err != nil {
		t.Fatal(err)
	}
	l := &hopLab{token: token, record: &hopRecord{}, names: map[string][]netip.Addr{}, routes: map[string]string{}}
	l.srv, err = hop.New(hop.Config{
		Identity: id,
		Scope:    sc,
		Audit:    hop.NewAudit(l.record),
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			l.mu.Lock()
			defer l.mu.Unlock()
			if a, ok := l.names[host]; ok {
				return a, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
		Dial: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			l.dials.Add(1)
			l.mu.Lock()
			listener, ok := l.routes[to.String()]
			l.mu.Unlock()
			if !ok {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", listener)
		},
		Own: func() []netip.Addr { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.addr = ln.Addr().String()
	l.url = hoplink.Address(l.addr, token, id.Pin)
	go func() { _ = l.srv.Serve(ln) }()
	t.Cleanup(func() { _ = l.srv.Close() })
	return l
}

// twoTargets gives the lab a plain and a TLS target, both in its scope by name.
func twoTargets(t *testing.T, l *hopLab) {
	t.Helper()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "plain %s", r.Host)
	}))
	t.Cleanup(plain.Close)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "tls %s", r.Host)
	}))
	t.Cleanup(secure.Close)
	l.name("app.example.com", "198.51.100.10")
	l.name("secure.example.com", "198.51.100.11")
	l.name("other.example.net", "198.51.100.99")
	l.route("198.51.100.10:80", plain.URL)
	l.route("198.51.100.11:443", secure.URL)
}

func clientThrough(t *testing.T, proxyAddr string) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func fetch(t *testing.T, c *http.Client, target string) (int, string) {
	t.Helper()
	resp, err := c.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func forwarderTo(t *testing.T, upstream string) (*dynamicForwardProxy, *atomic.Int64, chan error) {
	t.Helper()
	fp, err := newDynamicForwardProxy(func() string { return upstream })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fp.Close() })
	fp.direct = func() bool { return false }
	var failures atomic.Int64
	said := make(chan error, 16)
	fp.setUpstreamFailed(func(err error) {
		failures.Add(1)
		said <- err
	})
	return fp, &failures, said
}

func TestForwarderReachesTargetsThroughAHop(t *testing.T) {
	l := newHopLab(t, "app.example.com", "secure.example.com")
	twoTargets(t, l)
	fp, failures, _ := forwarderTo(t, l.url)
	c := clientThrough(t, fp.Addr())

	if code, body := fetch(t, c, "http://app.example.com/"); code != 200 || body != "plain app.example.com" {
		t.Fatalf("plain target: %d %q", code, body)
	}
	if code, body := fetch(t, c, "https://secure.example.com/"); code != 200 || body != "tls secure.example.com" {
		t.Fatalf("TLS target: %d %q", code, body)
	}

	// Outside the scope: forbidden, and said to be the scope.
	code, body := fetch(t, c, "http://other.example.net/")
	if code != http.StatusForbidden || !strings.Contains(body, "outside the scope of the hop") {
		t.Fatalf("plain target outside the scope: %d %q", code, body)
	}
	if _, err := c.Get("https://other.example.net/"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("TLS target outside the scope: %v", err)
	}
	// An address the hop reaches for nobody, by any spelling.
	for _, target := range []string{"http://127.0.0.1:9/", "http://169.254.169.254/latest/meta-data/", "http://[::1]:9/"} {
		if code, _ := fetch(t, c, target); code != http.StatusForbidden {
			t.Fatalf("%s: %d, want 403", target, code)
		}
	}
	if n := l.dials.Load(); n != 2 {
		t.Fatalf("the hop made %d connection(s), want the two in scope", n)
	}
	// A refusal is the hop working. Nothing is told to the code that rotates
	// or pauses on a proxy that is gone.
	time.Sleep(100 * time.Millisecond)
	if n := failures.Load(); n != 0 {
		t.Fatalf("%d refusal(s) were reported as a failed proxy", n)
	}
	record := l.record.String()
	for _, want := range []string{`"event":"open"`, `"host":"app.example.com"`, `"addr":"198.51.100.11"`, `"event":"refused"`, `"host":"other.example.net"`} {
		if !strings.Contains(record, want) {
			t.Fatalf("the record of the hop lacks %s:\n%s", want, record)
		}
	}
}

func TestForwarderReportsAHopThatCannotBeUsed(t *testing.T) {
	l := newHopLab(t, "app.example.com", "203.0.113.0/24")
	twoTargets(t, l)

	// A target in scope that does not answer is not the hop's failure.
	fp, failures, _ := forwarderTo(t, l.url)
	c := clientThrough(t, fp.Addr())
	if code, _ := fetch(t, c, "http://203.0.113.9/"); code != http.StatusBadGateway {
		t.Fatalf("unreachable target: %d", code)
	}
	time.Sleep(100 * time.Millisecond)
	if n := failures.Load(); n != 0 {
		t.Fatalf("an unreachable target was reported as a failed proxy %d time(s)", n)
	}

	// A token the hop does not take is.
	wrongToken := strings.Replace(l.url, l.token, "another-token", 1)
	fp2, _, said := forwarderTo(t, wrongToken)
	if code, _ := fetch(t, clientThrough(t, fp2.Addr()), "http://app.example.com/"); code != http.StatusBadGateway {
		t.Fatalf("wrong token: %d", code)
	}
	select {
	case err := <-said:
		if !isGlobalProxyDialFailure(err) || strings.Contains(err.Error(), "another-token") {
			t.Fatalf("the report of a wrong token: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a wrong token was not reported")
	}

	// And so is a hop that is gone.
	_ = l.srv.Close()
	fp3, _, said3 := forwarderTo(t, l.url)
	if _, err := clientThrough(t, fp3.Addr()).Get("https://secure.example.com/"); err == nil {
		t.Fatal("a tunnel through a hop that is gone")
	}
	select {
	case err := <-said3:
		if !isGlobalProxyDialFailure(err) || strings.Contains(err.Error(), l.token) {
			t.Fatalf("the report of a hop that is gone: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a hop that is gone was not reported")
	}
}

// The recorder's own proxy client checks no certificate and knows no pin, so
// it is never given a hop's address: it is pointed at the local forwarder.
func TestRecorderIsNeverGivenAHopAddress(t *testing.T) {
	l := newHopLab(t, "app.example.com")
	var recorder traffic.Traffic
	if err := recorder.SetUpstreamProxy(l.url); err == nil || !strings.Contains(err.Error(), "forwarder") {
		t.Fatalf("the recorder took a hop's address: %v", err)
	}
	if _, err := traffic.ValidateProxyURL(l.url); err != nil {
		t.Fatalf("a whole address of a hop was not accepted: %v", err)
	}
	pin := strings.Repeat("ab", 32)
	for _, bad := range []string{
		"https://hop:tok@hop.example.net:8443/?pin=sha256:beef",
		"http://hop:tok@hop.example.net:8443/?pin=sha256:" + pin,
		"socks5://hop:tok@hop.example.net:8443/?pin=sha256:" + pin,
		"https://hop.example.net:8443/?pin=sha256:" + pin,
		"https://hop:tok@hop.example.net/?pin=sha256:" + pin,
	} {
		if _, err := traffic.ValidateProxyURL(bad); err == nil {
			t.Errorf("%q was accepted as a proxy", bad)
		}
	}

	fp, _, _ := forwarderTo(t, l.url)
	m := &Manager{forwardProxy: fp}
	if got := m.dialableProxy(l.url); got != fp.Addr() {
		t.Fatalf("dialableProxy(hop) = %q, want the forwarder %q", got, fp.Addr())
	}
	for _, plain := range []string{"", "socks5://user:pass@10.0.0.1:1080", "https://user:pass@proxy.example.net:8443"} {
		if got := m.dialableProxy(plain); got != plain {
			t.Fatalf("dialableProxy(%q) = %q", plain, got)
		}
	}
	// With no forwarder nothing can reach the hop. The recorder is then given
	// an upstream that fails, not none: none would be a direct connection.
	bare := &Manager{}
	got := bare.dialableProxy(l.url)
	if got != noForwarder || hoplink.IsHopAddress(got) {
		t.Fatalf("dialableProxy(hop) without a forwarder = %q", got)
	}
	if err := recorder.SetUpstreamProxy(got); err != nil {
		t.Fatalf("the recorder did not take the stand-in upstream: %v", err)
	}
	standIn, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := net.DialTimeout("tcp", standIn.Host, 2*time.Second); err == nil {
		_ = conn.Close()
		t.Fatalf("something answers at the stand-in upstream %s", standIn.Host)
	}
	if u := (&Server{m: &Manager{globalProxy: l.url}}).upstreamProxy(); u == nil || u.String() != noForwarder {
		t.Fatalf("upstreamProxy without a forwarder = %v", u)
	}
	if u := (&Server{m: &Manager{globalProxy: l.url}}).verifierProxy(); u == nil || u.String() != noForwarder {
		t.Fatalf("verifierProxy without a forwarder = %v", u)
	}

	// The verifier leaves through the forwarder too.
	s := &Server{m: &Manager{forwardProxy: fp, globalProxy: l.url}}
	if u := s.verifierProxy(); u == nil || u.String() != fp.Addr() {
		t.Fatalf("verifierProxy = %v, want the forwarder", u)
	}
	if masked := maskSecrets(l.url); strings.Contains(masked, l.token) || !strings.Contains(masked, "pin=sha256:") {
		t.Fatalf("the masked address: %s", masked)
	}
}

// What the recorder records leaves through the hop, and stays recorded.
func TestRecordedTrafficLeavesThroughTheHop(t *testing.T) {
	l := newHopLab(t, "app.example.com", "secure.example.com")
	twoTargets(t, l)
	fp, failures, _ := forwarderTo(t, l.url)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	recording, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = recording.Close() })
	go func() { _ = recording.Start() }()
	deadline := time.Now().Add(15 * time.Second)
	for {
		conn, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the recording proxy did not start on %s: %v", addr, derr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	m := &Manager{forwardProxy: fp}
	if err := recording.SetUpstreamProxy(m.dialableProxy(l.url)); err != nil {
		t.Fatal(err)
	}

	c := clientThrough(t, recording.ProxyAddr())
	if code, body := fetch(t, c, "http://app.example.com/"); code != 200 || body != "plain app.example.com" {
		t.Fatalf("plain target through the recorder: %d %q", code, body)
	}
	if code, body := fetch(t, c, "https://secure.example.com/"); code != 200 || body != "tls secure.example.com" {
		t.Fatalf("TLS target through the recorder: %d %q", code, body)
	}
	if n := l.dials.Load(); n != 2 {
		t.Fatalf("the hop made %d connection(s), want 2", n)
	}
	_, total, err := recording.Page(traffic.PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 2 {
		t.Fatalf("the recorder holds %d exchange(s), want 2 (%v)", total, err)
	}

	// Outside the scope nothing leaves, from the hop or from this host.
	resp, err := c.Get("http://other.example.net/")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Fatalf("a target outside the scope answered %d through the recorder", resp.StatusCode)
		}
	}
	if n := l.dials.Load(); n != 2 {
		t.Fatalf("the hop connected to a target outside its scope")
	}
	time.Sleep(100 * time.Millisecond)
	if n := failures.Load(); n != 0 {
		t.Fatalf("a refusal seen through the recorder was reported as a failed proxy %d time(s)", n)
	}
}

func TestProbeOfAHopAsksTheHopAndNoTarget(t *testing.T) {
	l := newHopLab(t, "203.0.113.0/24", "*.example.com")
	// The addresses a probe of any other proxy would ask are given, and unused.
	res := probeEgress(context.Background(), l.url, "", []string{"http://203.0.113.200/ip"}, 5*time.Second)
	if !res.OK || res.Via != "hop" || res.ExitIP != "127.0.0.1" || !reflect.DeepEqual(res.Scope, []string{"203.0.113.0/24", "*.example.com"}) {
		t.Fatalf("probe = %+v", res)
	}
	if len(res.Probes) != 1 || !res.Probes[0].OK || strings.Contains(res.Probes[0].URL, l.token) {
		t.Fatalf("probe details = %+v", res.Probes)
	}
	if n := l.dials.Load(); n != 0 {
		t.Fatalf("the probe made the hop connect %d time(s)", n)
	}
	// With capture on, the probe still asks the hop and not an outside service.
	if addr, ca, viaMITM := egressTarget(l.url, true, false, "http://127.0.0.1:8788", "/ca.pem"); addr != l.url || ca != "" || viaMITM {
		t.Fatalf("egressTarget = %q, %q, %v", addr, ca, viaMITM)
	}

	wrong := probeEgress(context.Background(), strings.Replace(l.url, l.token, "another-token", 1), "", nil, 5*time.Second)
	if wrong.OK || !strings.Contains(wrong.Error, "did not take the token") || strings.Contains(wrong.Error, "another-token") {
		t.Fatalf("probe with a wrong token = %+v", wrong)
	}
	_ = l.srv.Close()
	gone := probeEgress(context.Background(), l.url, "", nil, 5*time.Second)
	if gone.OK || gone.Error == "" || strings.Contains(gone.Error, l.token) || gone.Probes == nil {
		t.Fatalf("probe of a hop that is gone = %+v", gone)
	}
}

func TestToolTransportDialsAHopItself(t *testing.T) {
	l := newHopLab(t, "app.example.com")
	twoTargets(t, l)
	var s *Server
	tr := s.httpProxyTransport(httpExec{Proxy: l.url})
	if tr == nil || tr.Proxy != nil {
		t.Fatal("a hop was handed to the transport as an ordinary proxy")
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("http://app.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plain app.example.com" || l.dials.Load() != 1 {
		t.Fatalf("body %q after %d connection(s) of the hop", body, l.dials.Load())
	}

	// An address meant for a hop and not readable as one must not end as a
	// direct connection.
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer direct.Close()
	broken := s.httpProxyTransport(httpExec{Proxy: "https://hop:tok@127.0.0.1:1/?pin=sha256:beef"})
	if broken == nil {
		t.Fatal("a broken hop address gave no transport, which means a direct connection")
	}
	if resp, err := (&http.Client{Transport: broken, Timeout: 5 * time.Second}).Get(direct.URL); err == nil {
		resp.Body.Close()
		t.Fatal("a broken hop address ended as a direct connection")
	}
}

// The console shows a pool entry with its credentials masked and sends that
// back when the entry is edited. The stored token is put back only where it
// still goes to the key it was made for.
func TestMaskedHopAddressKeepsItsTokenOnlyForTheSameKey(t *testing.T) {
	pin := "sha256:" + strings.Repeat("ab", 32)
	other := "sha256:" + strings.Repeat("cd", 32)
	const token = "c3RvcmVkLXRva2Vu"
	stored := "https://hop:" + token + "@hop.example.net:8443/?pin=" + pin

	for name, c := range map[string]struct{ sent, want string }{
		"nothing was edited":           {maskSecrets(stored), stored},
		"moved, same key":              {"https://***@other.example.net:9443/?pin=" + pin, "https://hop:" + token + "@other.example.net:9443/?pin=" + pin},
		"a new address typed in whole": {"https://hop:bmV3@hop.example.net:8443/?pin=" + other, "https://hop:bmV3@hop.example.net:8443/?pin=" + other},
		"replaced by a proxy":          {"socks5://user:pass@proxy.example.net:1080", "socks5://user:pass@proxy.example.net:1080"},
	} {
		got, err := mergeMaskedProxyURL(c.sent, stored)
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v", name, maskSecrets(got), err)
		}
	}

	for name, sent := range map[string]string{
		"another pin":                 "https://***@hop.example.net:8443/?pin=" + other,
		"the pin taken off":           "https://***@hop.example.net:8443/",
		"the pin taken off, in clear": "http://***@hop.example.net:8443/",
		"two pins":                    "https://***@hop.example.net:8443/?pin=" + pin + "&pin=" + other,
		"only the token masked":       "https://hop:***@hop.example.net:8443/?pin=" + other,
	} {
		got, err := mergeMaskedProxyURL(sent, stored)
		if err == nil {
			t.Errorf("%s: the stored token was put into %q", name, maskSecrets(got))
			continue
		}
		if strings.Contains(err.Error(), token) || strings.Contains(got, token) {
			t.Errorf("%s: the token is in the answer", name)
		}
	}

	// The password of a proxy is not the token of a hop.
	if got, err := mergeMaskedProxyURL("https://***@hop.example.net:8443/?pin="+pin, "http://user:secret@proxy.example.net:8080"); err == nil {
		t.Errorf("a proxy's password was given to a hop: %q", maskSecrets(got))
	}
	// A masked address of a hop with nothing stored is not a whole address.
	if got, err := mergeMaskedProxyURL("https://***@hop.example.net:8443/?pin="+pin, ""); err == nil {
		t.Errorf("a hop's address without a token was taken: %q", got)
	}
	// What held for a proxy before still holds.
	if got, err := mergeMaskedProxyURL("http://***@new.example.net:9090", "http://old:secret@old.example.net:8080"); err != nil || got != "http://old:secret@new.example.net:9090" {
		t.Errorf("a proxy's masked address: %q, %v", maskSecrets(got), err)
	}
}
