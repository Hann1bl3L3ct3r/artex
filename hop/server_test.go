package hop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/hoplink"
)

// lines is a record kept in memory.
type lines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lines) events(t *testing.T) []Event {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Event
	for _, line := range strings.Split(strings.TrimSpace(l.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("the record holds a line that is not an event: %q", line)
		}
		out = append(out, e)
	}
	return out
}

// waitFor returns the first event of a kind, which a tunnel writes after the
// caller has its answer.
func (l *lines) waitFor(t *testing.T, kind string) Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, e := range l.events(t) {
			if e.Event == kind {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q event in the record: %+v", kind, l.events(t))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// lab is a hop on a loopback port whose way out is a table: the addresses a
// real hop would connect to stand for listeners of the test. The scope is
// decided on the documentation addresses, as it would be on real ones.
type lab struct {
	srv    *Server
	link   *hoplink.Link
	addr   string
	token  string
	id     *Identity
	record *lines

	mu     sync.Mutex
	names  map[string][]netip.Addr
	routes map[string]string
	dials  atomic.Int64
}

func (l *lab) name(host string, list ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.names[host] = addrs(list...)
}

// route makes the hop's connection to addr arrive at a listener of the test.
func (l *lab) route(addr, listener string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.routes[addr] = strings.TrimPrefix(listener, "http://")
}

func newLab(t *testing.T, scope []string, change func(*Config)) *lab {
	t.Helper()
	id, token, err := Create(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseScope(scope)
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{id: id, token: token, record: &lines{}, names: map[string][]netip.Addr{}, routes: map[string]string{}}
	cfg := Config{
		Identity: id,
		Scope:    sc,
		Audit:    NewAudit(l.record),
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
		Own: func() []netip.Addr { return addrs("10.20.0.5") },
	}
	if change != nil {
		change(&cfg)
	}
	l.srv, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.addr = ln.Addr().String()
	go func() { _ = l.srv.Serve(ln) }()
	t.Cleanup(func() { _ = l.srv.Close() })
	l.link, err = hoplink.ParseAddress(hoplink.Address(l.addr, token, id.Pin))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func getThrough(t *testing.T, conn net.Conn, host string) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

func TestTunnel(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "reached as %s", r.Host)
	}))
	defer target.Close()
	l := newLab(t, []string{"app.example.com", "203.0.113.0/24"}, nil)
	l.name("app.example.com", "198.51.100.10")
	l.route("198.51.100.10:80", target.URL)
	l.route("203.0.113.7:8080", target.URL)

	for _, dest := range []string{"app.example.com:80", "203.0.113.7:8080"} {
		conn, err := l.link.Dial(context.Background(), dest)
		if err != nil {
			t.Fatalf("%s: %v", dest, err)
		}
		if got := getThrough(t, conn, "app.example.com"); got != "reached as app.example.com" {
			t.Fatalf("%s: body %q", dest, got)
		}
		conn.Close()
	}

	closed := l.record.waitFor(t, EventClose)
	if closed.Host != "app.example.com" || closed.Port != "80" || closed.Addr != "198.51.100.10" || closed.Client != "127.0.0.1" {
		t.Fatalf("close event = %+v", closed)
	}
	if closed.Up == 0 || closed.Down == 0 {
		t.Fatalf("the close event counts no bytes: %+v", closed)
	}
	// The line that says a connection is about to be made comes first.
	events := l.record.events(t)
	if events[0].Event != EventOpen || events[0].Addr != "198.51.100.10" || events[0].ID != closed.ID {
		t.Fatalf("first event = %+v", events[0])
	}
}

func TestRefusedAndUnreachable(t *testing.T) {
	l := newLab(t, []string{"*.example.com", "203.0.113.0/24"}, nil)
	l.name("rebind.example.com", "127.0.0.1")
	l.name("meta.example.com", "169.254.169.254")
	l.name("down.example.com", "198.51.100.44")
	l.name("other.example.net", "198.51.100.77")

	for dest, want := range map[string]string{
		"rebind.example.com:80":  reasonNamePrivate,
		"meta.example.com:80":    reasonNamePrivate,
		"other.example.net:443":  reasonNameOutside,
		"198.51.100.1:443":       reasonAddrOutside,
		"127.0.0.1:22":           reasonNever,
		"[::1]:22":               reasonNever,
		"169.254.169.254:80":     reasonNever,
		"10.20.0.5:22":           reasonNever,
		"[::ffff:127.0.0.1]:443": reasonNever,
	} {
		_, err := l.link.Dial(context.Background(), dest)
		var refused *hoplink.Refused
		if !errors.As(err, &refused) || refused.Reason != want {
			t.Errorf("%s: err = %v, want a refusal with %q", dest, err, want)
		}
		if hoplink.Failed(err) {
			t.Errorf("%s: a refusal counts as a failed hop", dest)
		}
	}
	if n := l.dials.Load(); n != 0 {
		t.Fatalf("the hop made %d connection(s) for destinations it refused", n)
	}

	// In scope, and nothing answers there.
	for _, dest := range []string{"down.example.com:80", "203.0.113.9:80", "nowhere.example.com:80"} {
		_, err := l.link.Dial(context.Background(), dest)
		var unreachable *hoplink.Unreachable
		if !errors.As(err, &unreachable) {
			t.Errorf("%s: err = %v, want unreachable", dest, err)
		}
		if hoplink.Failed(err) {
			t.Errorf("%s: an unreachable target counts as a failed hop", dest)
		}
	}

	refused, failed := 0, 0
	for _, e := range l.record.events(t) {
		switch e.Event {
		case EventRefused:
			refused++
			if e.Reason == "" || e.Addr != "" {
				t.Errorf("refused event = %+v", e)
			}
		case EventFailed:
			failed++
		case EventClose:
			t.Errorf("a tunnel was opened: %+v", e)
		}
	}
	if refused != 9 || failed != 3 {
		t.Fatalf("the record has %d refusals and %d failures, want 9 and 3", refused, failed)
	}
}

// raw sends a request the way a scanner would: over TLS, with no pin and
// whatever header it likes.
func raw(t *testing.T, addr, request string) (*http.Response, string, *tls.ConnectionState) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	state := conn.ConnectionState()
	return resp, string(body), &state
}

func TestNothingAnswersWithoutTheToken(t *testing.T) {
	l := newLab(t, []string{"app.example.com"}, nil)
	l.name("app.example.com", "198.51.100.10")
	wrong := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("hop:not-the-token")) + "\r\n"
	right := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("hop:"+l.token)) + "\r\n"

	requests := []string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /status HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /health HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT app.example.com:80 HTTP/1.1\r\nHost: app.example.com:80\r\n\r\n",
		"GET /status HTTP/1.1\r\nHost: x\r\n" + wrong + "\r\n",
		"CONNECT app.example.com:80 HTTP/1.1\r\nHost: app.example.com:80\r\n" + wrong + "\r\n",
		"GET /status HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Bearer " + l.token + "\r\n\r\n",
		"GET /status HTTP/1.1\r\nHost: x\r\nAuthorization: Basic " + base64.StdEncoding.EncodeToString([]byte("hop:"+l.token)) + "\r\n\r\n",
		// With the token, a page the hop does not have gets the same answer.
		"GET / HTTP/1.1\r\nHost: x\r\n" + right + "\r\n",
		"POST /status HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n" + right + "\r\n",
	}
	var first string
	for i, request := range requests {
		resp, body, state := raw(t, l.addr, request)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("request %d: status %d, want 404", i, resp.StatusCode)
		}
		// Everything but the date has to be the same from one answer to the next.
		resp.Header.Del("Date")
		shape := fmt.Sprintf("%v|%s", resp.Header, body)
		if i == 0 {
			first = shape
		} else if shape != first {
			t.Fatalf("request %d is answered differently:\n%s\n%s", i, shape, first)
		}
		for _, mark := range []string{"artex", "hop", "proxy", "tunnel"} {
			if strings.Contains(strings.ToLower(shape), mark) {
				t.Fatalf("request %d: the answer says %q: %s", i, mark, shape)
			}
		}
		if resp.Header.Get("Server") != "" || resp.Header.Get("Proxy-Authenticate") != "" {
			t.Fatalf("request %d: the answer names a server or asks for a token: %v", i, resp.Header)
		}
		cert := state.PeerCertificates[0]
		text := strings.ToLower(cert.Subject.String() + cert.Issuer.String() + strings.Join(cert.DNSNames, ""))
		if strings.Contains(text, "artex") || strings.Contains(text, "hop") {
			t.Fatalf("the certificate names the program: %s", text)
		}
		if state.Version != tls.VersionTLS13 {
			t.Fatalf("the connection is not TLS 1.3")
		}
	}
	if n := l.dials.Load(); n != 0 {
		t.Fatalf("%d connection(s) were made for callers without the token", n)
	}
	if events := l.record.events(t); len(events) != 0 {
		t.Fatalf("the record has events for callers without the token: %+v", events)
	}

	// The same requests with the token are served.
	resp, body, _ := raw(t, l.addr, "GET /status HTTP/1.1\r\nHost: x\r\n"+right+"\r\n")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "app.example.com") {
		t.Fatalf("status with the token: %d %q", resp.StatusCode, body)
	}
}

func TestOlderTLSIsRefused(t *testing.T) {
	l := newLab(t, []string{"app.example.com"}, nil)
	_, err := tls.Dial("tcp", l.addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	if err == nil {
		t.Fatal("a TLS 1.2 handshake succeeded")
	}
}

// A caller that pinned another key ends the handshake and sends nothing: the
// token does not reach whoever holds the key it was not pinned to.
func TestAnotherKeyGetsNoToken(t *testing.T) {
	pinned, token, err := Create(filepath.Join(t.TempDir(), "pinned"))
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := Create(filepath.Join(t.TempDir(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{other.Cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan int, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			conn.Close()
			got <- n
		}
	}()
	link, err := hoplink.ParseAddress(hoplink.Address(ln.Addr().String(), token, pinned.Pin))
	if err != nil {
		t.Fatal(err)
	}
	_, err = link.Dial(context.Background(), "app.example.com:80")
	if err == nil || !strings.Contains(err.Error(), "not the pinned one") {
		t.Fatalf("err = %v", err)
	}
	if !hoplink.Failed(err) || !strings.Contains(err.Error(), "upstream proxy") {
		t.Fatalf("a wrong key has to count as a failed hop: %v", err)
	}
	if n := <-got; n > 0 {
		t.Fatalf("the far end read %d byte(s) of a request", n)
	}
	if _, err := link.Status(context.Background()); err == nil {
		t.Fatal("the status request went through to another key")
	}
	if n := <-got; n > 0 {
		t.Fatalf("the far end read %d byte(s) of a status request", n)
	}
}

func TestStatus(t *testing.T) {
	l := newLab(t, []string{"203.0.113.0/24", "*.example.com"}, nil)
	st, err := l.link.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(st.Scope, " ") != "203.0.113.0/24 *.example.com" || st.Client != "127.0.0.1" || st.Addr != "127.0.0.1" || st.Tunnels != 0 || st.Since.IsZero() {
		t.Fatalf("status = %+v", st)
	}
	if n := l.dials.Load(); n != 0 {
		t.Fatalf("the status request made %d connection(s)", n)
	}

	wrong, err := hoplink.ParseAddress(hoplink.Address(l.addr, "another-token", l.id.Pin))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Status(context.Background()); err == nil || !strings.Contains(err.Error(), "did not take the token") {
		t.Fatalf("status with a wrong token: %v", err)
	}
	if _, err := wrong.Dial(context.Background(), "203.0.113.7:80"); err == nil || !hoplink.Failed(err) {
		t.Fatalf("a tunnel with a wrong token: %v", err)
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestNoRecordNoTunnel(t *testing.T) {
	l := newLab(t, []string{"203.0.113.0/24"}, func(c *Config) { c.Audit = NewAudit(failing{}) })
	_, err := l.link.Dial(context.Background(), "203.0.113.7:80")
	if err == nil || !strings.Contains(err.Error(), "cannot write its record") {
		t.Fatalf("err = %v", err)
	}
	if n := l.dials.Load(); n != 0 {
		t.Fatalf("the hop made %d connection(s) it could not record", n)
	}
}

func TestMaxTunnels(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()
	l := newLab(t, []string{"203.0.113.0/24"}, func(c *Config) { c.MaxTunnels = 1 })
	l.route("203.0.113.7:80", target.URL)
	first, err := l.link.Dial(context.Background(), "203.0.113.7:80")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := l.link.Dial(context.Background(), "203.0.113.7:80"); err == nil || !strings.Contains(err.Error(), "as many tunnels") {
		t.Fatalf("second tunnel: %v", err)
	}
	if st, err := l.link.Status(context.Background()); err != nil || st.Tunnels != 1 {
		t.Fatalf("status = %+v, %v", st, err)
	}
}

func TestIdleTunnelIsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// The target says nothing and does not hang up.
		<-done
	}()
	l := newLab(t, []string{"203.0.113.0/24"}, func(c *Config) { c.Idle = 150 * time.Millisecond })
	l.route("203.0.113.7:80", ln.Addr().String())
	conn, err := l.link.Dial(context.Background(), "203.0.113.7:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the idle tunnel delivered data")
	}
	if waited := time.Since(start); waited > 3*time.Second {
		t.Fatalf("the idle tunnel stayed open for %s", waited)
	}
	l.record.waitFor(t, EventClose)
}

// A side that has sent everything may end its direction and still read the
// answer.
func TestHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		data, _ := io.ReadAll(c)
		fmt.Fprintf(c, "got %d", len(data))
	}()
	l := newLab(t, []string{"203.0.113.0/24"}, nil)
	l.route("203.0.113.7:9000", ln.Addr().String())
	conn, err := l.link.Dial(context.Background(), "203.0.113.7:9000")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "hello"); err != nil {
		t.Fatal(err)
	}
	half, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T cannot end its direction", conn)
	}
	if err := half.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != "got 5" {
		t.Fatalf("reply = %q, %v", reply, err)
	}
	closed := l.record.waitFor(t, EventClose)
	if closed.Up != 5 || closed.Down != 5 {
		t.Fatalf("close event = %+v", closed)
	}
}

// A target that speaks first, as SSH and FTP do, is heard: what arrives with
// the hop's answer is not lost.
func TestTargetSpeaksFirst(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "220 ready\r\n")
		_, _ = io.Copy(io.Discard, c)
	}()
	l := newLab(t, []string{"203.0.113.0/24"}, nil)
	l.route("203.0.113.7:21", ln.Addr().String())
	conn, err := l.link.Dial(context.Background(), "203.0.113.7:21")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || line != "220 ready\r\n" {
		t.Fatalf("banner = %q, %v", line, err)
	}
}

// The check at the moment of connecting refuses what the gate refuses, so a
// change above it cannot connect to an address nobody looked at.
func TestControlRefusesWhatIsNeverReached(t *testing.T) {
	l := newLab(t, []string{"203.0.113.0/24"}, nil)
	for address, refused := range map[string]bool{
		"127.0.0.1:80":          true,
		"[::1]:80":              true,
		"169.254.169.254:80":    true,
		"10.20.0.5:80":          true,
		"[::ffff:127.0.0.1]:80": true,
		"203.0.113.7:80":        false,
	} {
		err := l.srv.control("tcp", address, nil)
		if (err != nil) != refused {
			t.Errorf("control(%s) = %v, refused should be %v", address, err, refused)
		}
	}
	if err := l.srv.control("tcp", "app.example.com:80", nil); err == nil {
		t.Error("control let a name through")
	}
}

func TestIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Load(dir); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("Load of an empty directory: %v", err)
	}
	id, token, err := Create(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !id.Accepts(token) || id.Accepts("") || id.Accepts(token+"x") {
		t.Fatal("the identity does not take exactly its token")
	}
	if _, _, err := Create(dir); err == nil {
		t.Fatal("Create replaced an identity that was there")
	}
	// The token is nowhere in the state directory.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if bytes.Contains(data, []byte(token)) {
			t.Fatalf("%s holds the token", e.Name())
		}
		if info, _ := e.Info(); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %o", e.Name(), info.Mode().Perm())
		}
	}

	again, err := Load(dir)
	if err != nil || again.Pin != id.Pin || !again.Accepts(token) {
		t.Fatalf("Load: %v", err)
	}
	fresh, err := NewToken(dir)
	if err != nil || fresh == token {
		t.Fatalf("NewToken: %q, %v", fresh, err)
	}
	after, err := Load(dir)
	if err != nil || after.Pin != id.Pin || after.Accepts(token) || !after.Accepts(fresh) {
		t.Fatalf("after a new token: pin kept %v, old taken %v, new taken %v, %v", after.Pin == id.Pin, after.Accepts(token), after.Accepts(fresh), err)
	}

	// Two hops share nothing.
	other, otherToken, err := Create(filepath.Join(t.TempDir(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	if other.Pin == id.Pin || otherToken == fresh || other.Accepts(fresh) || after.Accepts(otherToken) {
		t.Fatal("two identities have something in common")
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(dir, keyFile), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "no longer private") {
			t.Fatalf("a key others can read was loaded: %v", err)
		}
	}
}
