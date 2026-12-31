package verify

import (
	"bufio"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
	"golang.org/x/crypto/ssh"
)

// ---- auth_check ----

func tcpDial(ctx context.Context, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", address)
}

// serve runs handle for every connection to a loopback listener and returns
// the listener's address.
func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	return ln.Addr().String()
}

type login struct{ user, pass string }

// loginLog records the credentials a fake service was offered.
type loginLog struct {
	mu   sync.Mutex
	seen []login
}

func (l *loginLog) add(user, pass string) {
	l.mu.Lock()
	l.seen = append(l.seen, login{user, pass})
	l.mu.Unlock()
}

func (l *loginLog) all() []login {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]login(nil), l.seen...)
}

func ftpServer(t *testing.T, log *loginLog, accept func(user, pass string) bool) string {
	return serve(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		fmt.Fprint(c, "220-test server\r\n220 ready\r\n")
		var user string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			cmd, arg, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
			switch strings.ToUpper(cmd) {
			case "USER":
				user = arg
				fmt.Fprint(c, "331 password required\r\n")
			case "PASS":
				log.add(user, arg)
				if accept(user, arg) {
					fmt.Fprint(c, "230 logged in\r\n")
				} else {
					fmt.Fprint(c, "530 login incorrect\r\n")
				}
			case "QUIT":
				fmt.Fprint(c, "221 bye\r\n")
				return
			}
		}
	})
}

func redisServer(t *testing.T, log *loginLog, reply func(args []string) string) string {
	return serve(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		header, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(header, "*") {
			return
		}
		n, _ := strconv.Atoi(strings.TrimSpace(header[1:]))
		args := make([]string, 0, n)
		for i := 0; i < n; i++ {
			if _, err := br.ReadString('\n'); err != nil { // $len
				return
			}
			value, err := br.ReadString('\n')
			if err != nil {
				return
			}
			args = append(args, strings.TrimRight(value, "\r\n"))
		}
		if len(args) == 3 {
			log.add(args[1], args[2])
		} else if len(args) == 2 {
			log.add("", args[1])
		}
		fmt.Fprint(c, reply(args)+"\r\n")
	})
}

// ldapServer runs a fake LDAP server that answers a simple bind the way an
// Active Directory domain controller does: success, or invalid-credentials
// with an AD "data 52e" diagnostic.
func ldapServer(t *testing.T, log *loginLog, accept func(user, pass string) bool) string {
	return ldapServerAnswering(t, log, func(user, pass string) (byte, string) {
		if accept(user, pass) {
			return ldapResultSuccess, ""
		}
		return ldapResultInvalidCredentials, ldapDiagnostic("52e")
	})
}

// ldapDiagnostic is the message an Active Directory server puts in a failed
// bind, with the given sub-code.
func ldapDiagnostic(subcode string) string {
	return "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data " + subcode + ", v4563"
}

// ldapServerAnswering runs a fake LDAP server that answers each simple bind
// with the result code and the diagnostic that answer returns.
func ldapServerAnswering(t *testing.T, log *loginLog, answer func(user, pass string) (code byte, diag string)) string {
	return serve(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			tag, content, err := readBERElement(br)
			if err != nil || tag != berTagSequence {
				return
			}
			_, _, rest, err := nextBER(content) // messageID
			if err != nil {
				return
			}
			op, body, _, err := nextBER(rest) // BindRequest
			if err != nil || op != berTagBindReq {
				return
			}
			_, _, afterVer, err := nextBER(body) // version
			if err != nil {
				return
			}
			_, nameB, afterName, err := nextBER(afterVer) // name
			if err != nil {
				return
			}
			_, passB, _, err := nextBER(afterName) // simple-auth password
			if err != nil {
				return
			}
			name, pass := string(nameB), string(passB)
			log.add(name, pass)
			code, diag := answer(name, pass)
			respBody := berTLV(berTagEnumerated, []byte{code})
			respBody = append(respBody, berTLV(berTagOctet, nil)...)          // matchedDN
			respBody = append(respBody, berTLV(berTagOctet, []byte(diag))...) // errorMessage
			msg := berTLV(berTagInteger, []byte{0x01})
			msg = append(msg, berTLV(berTagBindResp, respBody)...)
			if _, err := c.Write(berTLV(berTagSequence, msg)); err != nil {
				return
			}
		}
	})
}

func sshServer(t *testing.T, log *loginLog, accept func(user, pass string) bool) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		log.add(meta.User(), string(pass))
		if accept(meta.User(), string(pass)) {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(signer)
	return serve(t, func(c net.Conn) {
		conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				_ = ch.Reject(ssh.Prohibited, "")
			}
		}()
		_ = conn.Wait()
	})
}

// postgresServer asks for a clear-text password and answers with the SQLSTATE
// verdict returns, "" meaning the login is accepted.
func postgresServer(t *testing.T, log *loginLog, verdict func(user, pass, database string) string) string {
	return serve(t, func(c net.Conn) {
		backend := pgproto3.NewBackend(c, c)
		for {
			msg, err := backend.ReceiveStartupMessage()
			if err != nil {
				return
			}
			startup, ok := msg.(*pgproto3.StartupMessage)
			if !ok {
				// SSLRequest or GSSEncRequest: not offered.
				if _, err := c.Write([]byte("N")); err != nil {
					return
				}
				continue
			}
			backend.Send(&pgproto3.AuthenticationCleartextPassword{})
			if backend.Flush() != nil {
				return
			}
			if backend.SetAuthType(pgproto3.AuthTypeCleartextPassword) != nil {
				return
			}
			reply, err := backend.Receive()
			if err != nil {
				return
			}
			pw, ok := reply.(*pgproto3.PasswordMessage)
			if !ok {
				return
			}
			user, database := startup.Parameters["user"], startup.Parameters["database"]
			log.add(user, pw.Password)
			if code := verdict(user, pw.Password, database); code != "" {
				backend.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: code, Message: "login refused by the test server"})
				_ = backend.Flush()
				return
			}
			backend.Send(&pgproto3.AuthenticationOk{})
			backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			if backend.Flush() != nil {
				return
			}
			_, _ = backend.Receive() // Terminate
			return
		}
	})
}

func authClaim(service, target, user, pass string) Claim {
	return Claim{Class: "default_credentials", Oracle: OracleAuthCheck, Service: service, Target: target, Username: user, Password: pass}
}

func authDeps() Deps {
	f := newFixture()
	f.deps.Dial = tcpDial
	return f.deps
}

func TestAuthCheckServices(t *testing.T) {
	only := func(user, pass string) func(string, string) bool {
		return func(u, p string) bool { return u == user && p == pass }
	}
	anything := func(string, string) bool { return true }

	type service struct {
		name  string
		start func(t *testing.T, log *loginLog, accept func(user, pass string) bool) string
	}
	services := []service{
		{AuthServiceSSH, sshServer},
		{AuthServiceFTP, ftpServer},
		{AuthServiceLDAP, ldapServer},
		{AuthServicePostgres, func(t *testing.T, log *loginLog, accept func(string, string) bool) string {
			return postgresServer(t, log, func(user, pass, _ string) string {
				if accept(user, pass) {
					return ""
				}
				return "28P01"
			})
		}},
		{AuthServiceRedis, func(t *testing.T, log *loginLog, accept func(string, string) bool) string {
			return redisServer(t, log, func(args []string) string {
				if len(args) == 3 && accept(args[1], args[2]) {
					return "+OK"
				}
				return "-WRONGPASS invalid username-password pair or user is disabled."
			})
		}},
	}
	for _, svc := range services {
		t.Run(svc.name+"/real credential", func(t *testing.T) {
			log := &loginLog{}
			addr := svc.start(t, log, only("admin", "s3cret"))
			got := Run(context.Background(), authClaim(svc.name, addr, "admin", "s3cret"), authDeps())
			expect(t, got, Proven, ReasonAuthAccepted)
			if got.Level != LevelReplayed {
				t.Fatalf("level %d, want %d", got.Level, LevelReplayed)
			}
			seen := log.all()
			if len(seen) != 3 || seen[0].pass != "s3cret" || seen[2].pass != "s3cret" {
				t.Fatalf("expected login, control, login; the service saw %+v", seen)
			}
			if seen[1].user != "admin" || seen[1].pass == "s3cret" || len(seen[1].pass) < 16 {
				t.Fatalf("the control must be the same account with a random password, was %+v", seen[1])
			}
			for _, trial := range got.Trials {
				if strings.Contains(fmt.Sprint(trial.Values), "s3cret") || strings.Contains(trial.Note, "s3cret") {
					t.Fatalf("a trial carries the password: %+v", trial)
				}
			}
			if len(got.Assumptions) != 1 {
				t.Fatalf("the wrong-password attempt must be named as an assumption: %v", got.Assumptions)
			}
		})
		t.Run(svc.name+"/wrong credential", func(t *testing.T) {
			log := &loginLog{}
			addr := svc.start(t, log, only("admin", "s3cret"))
			got := Run(context.Background(), authClaim(svc.name, addr, "admin", "guess"), authDeps())
			expect(t, got, Refuted, ReasonAuthRejected)
			if n := len(log.all()); n != 1 {
				t.Fatalf("a rejected credential must end the run after one login, the service saw %d", n)
			}
		})
		t.Run(svc.name+"/service that accepts anything", func(t *testing.T) {
			addr := svc.start(t, &loginLog{}, anything)
			got := Run(context.Background(), authClaim(svc.name, addr, "admin", "s3cret"), authDeps())
			expect(t, got, Refuted, ReasonAuthAnyPassword)
		})
	}
}

func TestAuthCheckPostgresMissingDatabaseStillAuthenticates(t *testing.T) {
	addr := postgresServer(t, &loginLog{}, func(user, pass, database string) string {
		if user != "app" || pass != "s3cret" {
			return "28P01"
		}
		if database != "postgres" {
			t.Errorf("default database not used: %q", database)
		}
		return "3D000" // the server only says this after the password was right
	})
	expect(t, Run(context.Background(), authClaim(AuthServicePostgres, addr, "app", "s3cret"), authDeps()), Proven, ReasonAuthAccepted)
}

func TestAuthCheckRedisWithoutPassword(t *testing.T) {
	addr := redisServer(t, &loginLog{}, func([]string) string {
		return "-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?"
	})
	claim := authClaim(AuthServiceRedis, addr, "", "foobared")
	got := Run(context.Background(), claim, authDeps())
	expect(t, got, Refuted, ReasonAuthRejected)
	if !strings.Contains(got.Detail, "no password configured") {
		t.Fatalf("the detail should say why: %s", got.Detail)
	}
}

func TestAuthCheckScopeAndReachability(t *testing.T) {
	log := &loginLog{}
	addr := ftpServer(t, log, func(string, string) bool { return true })
	deps := authDeps()
	var asked atomic.Int32
	deps.GateAddr = func(_ context.Context, host string, port int) error {
		asked.Add(1)
		if host != "127.0.0.1" || port == 0 {
			t.Errorf("gate saw %s:%d", host, port)
		}
		return errors.New("blocked by a scope rule")
	}
	got := Run(context.Background(), authClaim(AuthServiceFTP, addr, "admin", "admin"), deps)
	expect(t, got, Unverifiable, ReasonOutOfScope)
	if asked.Load() != 1 || len(log.all()) != 0 {
		t.Fatalf("a refused target was contacted: gate calls %d, logins %d", asked.Load(), len(log.all()))
	}

	// No dialer: the build cannot reach TCP services at all.
	deps = authDeps()
	deps.Dial = nil
	expect(t, Run(context.Background(), authClaim(AuthServiceFTP, addr, "admin", "admin"), deps), Unverifiable, ReasonAuthNoDialer)

	// A port nobody listens on decides nothing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	expect(t, Run(context.Background(), authClaim(AuthServiceSSH, closed, "admin", "admin"), authDeps()), Unverifiable, ReasonTargetUnreachable)

	// A service that is not what the claim says decides nothing either.
	notFTP := serve(t, func(c net.Conn) { fmt.Fprint(c, "HTTP/1.1 400 Bad Request\r\n\r\n") })
	expect(t, Run(context.Background(), authClaim(AuthServiceFTP, notFTP, "admin", "admin"), authDeps()), Unverifiable, ReasonTargetUnreachable)
}

func TestAuthCheckDefaultPort(t *testing.T) {
	for service, want := range authPorts {
		host, port, cerr := parseAuthTarget(service, "db.example.com")
		if cerr != nil || host != "db.example.com" || port != want {
			t.Fatalf("%s: got %s:%d (%v), want port %d", service, host, port, cerr, want)
		}
	}
	if host, port, cerr := parseAuthTarget(AuthServiceSSH, "[2001:db8::1]:2222"); cerr != nil || host != "2001:db8::1" || port != 2222 {
		t.Fatalf("IPv6 target: %s %d %v", host, port, cerr)
	}
}

func basicServer(check func(user, pass string, ok bool) int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		status := check(user, pass, ok)
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, "status %d", status)
	}))
}

func basicHeader(user, pass string) []HeaderField {
	return []HeaderField{{Name: "Authorization", Value: "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))}}
}

func TestAuthCheckHTTPBasic(t *testing.T) {
	claim := func(id string) Claim {
		return Claim{Class: "default_credentials", Oracle: OracleAuthCheck, Service: AuthServiceHTTPBasic, ProofTrafficID: id}
	}
	strict := func(user, pass string, ok bool) int {
		if ok && user == "admin" && pass == "admin" {
			return http.StatusOK
		}
		return http.StatusUnauthorized
	}

	t.Run("real credential", func(t *testing.T) {
		srv := basicServer(strict)
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "b-1", "GET", "/manager/html", basicHeader("admin", "admin"), ""))
		got := Run(context.Background(), claim("b-1"), f.deps)
		expect(t, got, Proven, ReasonAuthAccepted)
		if f.sender.count() != 3 {
			t.Fatalf("expected login, control, login; sent %d", f.sender.count())
		}
		control := f.sender.sent[1].Get("Authorization")
		user, pass, ok := basicCredentials(control)
		if !ok || user != "admin" || pass == "admin" {
			t.Fatalf("the control must keep the account and change the password: %q", control)
		}
	})
	t.Run("page that never checks the header", func(t *testing.T) {
		srv := basicServer(func(string, string, bool) int { return http.StatusOK })
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "b-2", "GET", "/", basicHeader("admin", "admin"), ""))
		expect(t, Run(context.Background(), claim("b-2"), f.deps), Refuted, ReasonAuthAnyPassword)
	})
	t.Run("credential the server rejects", func(t *testing.T) {
		srv := basicServer(strict)
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "b-3", "GET", "/", basicHeader("admin", "letmein"), ""))
		expect(t, Run(context.Background(), claim("b-3"), f.deps), Refuted, ReasonAuthRejected)
	})
	t.Run("request without Basic credentials", func(t *testing.T) {
		srv := basicServer(strict)
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "b-4", "GET", "/", []HeaderField{{Name: "Authorization", Value: "Bearer abc"}}, ""))
		before := f.sender.count()
		expect(t, Run(context.Background(), claim("b-4"), f.deps), Unverifiable, ReasonAuthNoBasic)
		if f.sender.count() != before {
			t.Fatal("a request was sent for a claim with no Basic credentials")
		}
	})
}

// ---- browser_exec ----

var scriptCall = regexp.MustCompile(`<script>(\w+)\(\)</script>`)

// fakeBrowser stands in for the headless browser. It fetches the page with a
// plain HTTP client and "runs" every <script>name()</script> it finds in the
// body, or in the fragment when the page reads location.hash into the DOM.
type fakeBrowser struct {
	frame   string // frame URL reported for a call; the page's own URL when ""
	err     error
	refused string // the gate's reason for not requesting the page
	visits  []Visit
}

func (b *fakeBrowser) Visit(ctx context.Context, v Visit) (VisitResult, error) {
	b.visits = append(b.visits, v)
	if b.err != nil {
		return VisitResult{}, b.err
	}
	if b.refused != "" {
		return VisitResult{Refused: b.refused, NavError: b.refused}, nil
	}
	resp, err := (&HTTPSender{}).Send(ctx, v.Request)
	if err != nil {
		return VisitResult{NavError: err.Error()}, nil
	}
	out := VisitResult{Status: resp.Status, Header: resp.Header, Body: resp.Body, FinalURL: v.Request.URL(), Latency: resp.Latency}
	frame := b.frame
	if frame == "" {
		frame = v.Request.URL()
	}
	source := string(resp.Body)
	if strings.Contains(source, "innerHTML = location.hash") {
		source += v.Fragment
	}
	for _, m := range scriptCall.FindAllStringSubmatch(source, -1) {
		if m[1] == v.Function {
			out.Calls = append(out.Calls, ScriptCall{FrameURL: frame})
		}
	}
	return out, nil
}

// board is a page that echoes a query parameter and keeps posted comments.
type board struct {
	escape bool
	mu     sync.Mutex
	posts  []string
}

func (b *board) setEscape(on bool) {
	b.mu.Lock()
	b.escape = on
	b.mu.Unlock()
}

func (b *board) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	escape := b.escape
	b.mu.Unlock()
	show := func(s string) string {
		if escape {
			return html.EscapeString(s)
		}
		return s
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	switch {
	case r.URL.Path == "/search":
		fmt.Fprintf(w, "<html><body>Results for %s</body></html>", show(r.URL.Query().Get("q")))
	case r.URL.Path == "/comment" && r.Method == http.MethodPost:
		_ = r.ParseForm()
		b.mu.Lock()
		b.posts = append(b.posts, r.PostForm.Get("text"))
		b.mu.Unlock()
		fmt.Fprint(w, "saved")
	case r.URL.Path == "/comments":
		b.mu.Lock()
		defer b.mu.Unlock()
		fmt.Fprint(w, "<html><body>")
		for _, p := range b.posts {
			fmt.Fprintf(w, "<p>%s</p>", show(p))
		}
		fmt.Fprint(w, "</body></html>")
	case r.URL.Path == "/app":
		fmt.Fprint(w, "<html><body><div id=out></div><script>out.innerHTML = location.hash.slice(1)</script></body></html>")
	default:
		http.NotFound(w, r)
	}
}

func reflectedClaim(id string) Claim {
	return Claim{Class: "xss_reflected", Oracle: OracleBrowserExec, ProofTrafficID: id,
		Inject: &Inject{Find: "%3Cscript%3Ealert(1)%3C/script%3E", Template: "%3Cscript%3E${XSS_FN}()%3C/script%3E"}}
}

func TestBrowserExecReflected(t *testing.T) {
	const target = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

	t.Run("a page that leads off the target is not judged", func(t *testing.T) {
		srv := httptest.NewServer(&board{})
		defer srv.Close()
		f := newFixture()
		f.deps.Browser = &fakeBrowser{refused: "the page redirected to another host"}
		f.add(capture(t, srv, "x-0", "GET", target, nil, ""))
		expect(t, Run(context.Background(), reflectedClaim("x-0"), f.deps), Unverifiable, ReasonOutOfScope)
	})

	t.Run("script runs in the target's origin", func(t *testing.T) {
		srv := httptest.NewServer(&board{})
		defer srv.Close()
		f := newFixture()
		browser := &fakeBrowser{}
		f.deps.Browser = browser
		f.add(capture(t, srv, "x-1", "GET", target, nil, ""))
		before := f.sender.count()
		got := Run(context.Background(), reflectedClaim("x-1"), f.deps)
		expect(t, got, Proven, ReasonScriptExecuted)
		if got.Level != LevelReplayed {
			t.Fatalf("level %d", got.Level)
		}
		if len(browser.visits) != 1 || f.sender.count() != before {
			t.Fatalf("a reflected claim is one page load and no other request: visits %d, sent %d", len(browser.visits), f.sender.count()-before)
		}
		fn := browser.visits[0].Function
		if len(fn) < 16 || strings.Contains(browser.visits[0].Request.Target, "alert") || !strings.Contains(browser.visits[0].Request.Target, fn) {
			t.Fatalf("the page was not loaded with a fresh function name: %s %s", fn, browser.visits[0].Request.Target)
		}
		// The page the browser saw is kept for the evidence store.
		if len(got.Sent) != 1 || got.Sent[0].Response == nil || !strings.Contains(string(got.Sent[0].Response.Body), fn) {
			t.Fatalf("the visited page was not kept: %+v", got.Sent)
		}
		// Two runs never share a name.
		again := Run(context.Background(), reflectedClaim("x-1"), f.deps)
		expect(t, again, Proven, ReasonScriptExecuted)
		if browser.visits[1].Function == fn {
			t.Fatal("the function name was reused")
		}
	})
	t.Run("payload comes back as text", func(t *testing.T) {
		srv := httptest.NewServer(&board{escape: true})
		defer srv.Close()
		f := newFixture()
		f.deps.Browser = &fakeBrowser{}
		f.add(capture(t, srv, "x-2", "GET", target, nil, ""))
		expect(t, Run(context.Background(), reflectedClaim("x-2"), f.deps), Refuted, ReasonScriptNotExecuted)
	})
	t.Run("script runs in a frame of another origin", func(t *testing.T) {
		srv := httptest.NewServer(&board{})
		defer srv.Close()
		f := newFixture()
		f.deps.Browser = &fakeBrowser{frame: "https://usercontent.example.org/render"}
		f.add(capture(t, srv, "x-3", "GET", target, nil, ""))
		got := Run(context.Background(), reflectedClaim("x-3"), f.deps)
		expect(t, got, Refuted, ReasonScriptOtherOrigin)
		if !strings.Contains(got.Detail, "usercontent.example.org") {
			t.Fatalf("the detail should name the origin: %s", got.Detail)
		}
	})
	t.Run("sandboxed frame without an origin", func(t *testing.T) {
		srv := httptest.NewServer(&board{})
		defer srv.Close()
		f := newFixture()
		f.deps.Browser = &fakeBrowser{frame: "about:srcdoc"}
		f.add(capture(t, srv, "x-4", "GET", target, nil, ""))
		expect(t, Run(context.Background(), reflectedClaim("x-4"), f.deps), Refuted, ReasonScriptOtherOrigin)
	})
	t.Run("no browser", func(t *testing.T) {
		srv := httptest.NewServer(&board{})
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "x-5", "GET", target, nil, ""))
		expect(t, Run(context.Background(), reflectedClaim("x-5"), f.deps), Unverifiable, ReasonBrowserMissing)
		f.deps.Browser = &fakeBrowser{err: fmt.Errorf("node is not installed: %w", ErrBrowserUnavailable)}
		expect(t, Run(context.Background(), reflectedClaim("x-5"), f.deps), Unverifiable, ReasonBrowserMissing)
		f.deps.Browser = &fakeBrowser{err: errors.New("the browser crashed")}
		expect(t, Run(context.Background(), reflectedClaim("x-5"), f.deps), Unverifiable, ReasonBrowserFailed)
	})
	t.Run("page out of scope is not loaded", func(t *testing.T) {
		srv := httptest.NewServer(&board{})
		defer srv.Close()
		f := newFixture()
		browser := &fakeBrowser{}
		f.deps.Browser = browser
		f.deps.Gate = func(context.Context, *Request) error { return errors.New("blocked by a scope rule") }
		f.add(capture(t, srv, "x-6", "GET", target, nil, ""))
		expect(t, Run(context.Background(), reflectedClaim("x-6"), f.deps), Unverifiable, ReasonOutOfScope)
		if len(browser.visits) != 0 {
			t.Fatal("the browser loaded a page the gate refused")
		}
	})
}

func TestBrowserExecStored(t *testing.T) {
	form := []HeaderField{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
	claim := Claim{Class: "xss_stored", Oracle: OracleBrowserExec, ProofTrafficID: "s-post", ViewTrafficID: "s-view",
		Inject: &Inject{Find: "%3Cscript%3Ealert(1)%3C/script%3E", Template: "%3Cscript%3E${XSS_FN}()%3C/script%3E"}}

	site := &board{}
	srv := httptest.NewServer(site)
	defer srv.Close()
	f := newFixture()
	browser := &fakeBrowser{}
	f.deps.Browser = browser
	f.add(capture(t, srv, "s-post", "POST", "/comment", form, "text=%3Cscript%3Ealert(1)%3C/script%3E"))
	f.add(capture(t, srv, "s-view", "GET", "/comments", nil, ""))

	// Storing changes the target, so the claim has to say it may be repeated.
	before := f.sender.count()
	expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonNotReplaySafe)
	if f.sender.count() != before || len(browser.visits) != 0 {
		t.Fatal("a POST was replayed without replay_safe")
	}

	claim.ReplaySafe = true
	got := Run(context.Background(), claim, f.deps)
	expect(t, got, Proven, ReasonScriptExecuted)
	if f.sender.count()-before != 1 || len(browser.visits) != 1 {
		t.Fatalf("expected one store request and one page load: sent %d, visits %d", f.sender.count()-before, len(browser.visits))
	}
	if browser.visits[0].Request.Target != "/comments" {
		t.Fatalf("the browser must load the page that shows the payload, loaded %s", browser.visits[0].Request.Target)
	}
	site.mu.Lock()
	stored := site.posts[len(site.posts)-1]
	site.mu.Unlock()
	if !strings.Contains(stored, browser.visits[0].Function) {
		t.Fatalf("the stored payload does not carry this run's function: %s", stored)
	}

	// A page that shows the comment as text refutes the claim.
	site.setEscape(true)
	expect(t, Run(context.Background(), claim, f.deps), Refuted, ReasonScriptNotExecuted)

	// The page a victim opens is a GET.
	claim.ViewTrafficID = "s-post-2"
	f.add(capture(t, srv, "s-post-2", "POST", "/comment", form, "text=x"))
	expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonViewNotGET)
}

func TestBrowserExecFragment(t *testing.T) {
	srv := httptest.NewServer(&board{})
	defer srv.Close()
	f := newFixture()
	browser := &fakeBrowser{}
	f.deps.Browser = browser
	f.add(capture(t, srv, "d-1", "GET", "/app", nil, ""))
	claim := Claim{Class: "xss_dom", Oracle: OracleBrowserExec, ProofTrafficID: "d-1", Fragment: "<script>${XSS_FN}()</script>"}
	got := Run(context.Background(), claim, f.deps)
	expect(t, got, Proven, ReasonScriptExecuted)
	visit := browser.visits[0]
	if visit.Request.Target != "/app" || !strings.Contains(visit.Fragment, visit.Function) || strings.Contains(visit.Fragment, "${") {
		t.Fatalf("the fragment was not rendered for the browser only: target %s fragment %s", visit.Request.Target, visit.Fragment)
	}
	// A page with no such sink does not run it.
	f.add(capture(t, srv, "d-2", "GET", "/search?q=x", nil, ""))
	claim.ProofTrafficID = "d-2"
	expect(t, Run(context.Background(), claim, f.deps), Refuted, ReasonScriptNotExecuted)
}

func TestOriginOf(t *testing.T) {
	cases := [][2]string{
		{"http://Example.com:80/a?b#c", "http://example.com"},
		{"https://example.com:443/", "https://example.com"},
		{"https://example.com:8443/x", "https://example.com:8443"},
		{"http://[2001:db8::1]:8080/", "http://[2001:db8::1]:8080"},
		{"about:blank", ""},
		{"data:text/html,<script></script>", ""},
		{"blob:https://example.com/uuid", ""},
		{"javascript:void(0)", ""},
	}
	for _, tc := range cases {
		if got := originOf(tc[0]); got != tc[1] {
			t.Errorf("originOf(%q) = %q, want %q", tc[0], got, tc[1])
		}
	}
}

func TestCallbackCapable(t *testing.T) {
	for class, want := range map[string]bool{"rce": true, "sqli": true, "ssrf": true, "xss_reflected": false, "idor": false, "default_credentials": false, "unknown": false} {
		if got := CallbackCapable(class); got != want {
			t.Errorf("CallbackCapable(%s) = %v, want %v", class, got, want)
		}
	}
}
