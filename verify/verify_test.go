package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- harness ----

type memExchanges map[string]Recorded

func (m memExchanges) Recorded(_ context.Context, id string) (Recorded, error) {
	rec, ok := m[id]
	if !ok {
		return Recorded{}, ErrExchangeNotFound
	}
	return rec, nil
}

// countingSender wraps a Sender and keeps what went through it.
type countingSender struct {
	inner Sender
	mu    sync.Mutex
	sent  []*Request
}

func (c *countingSender) Send(ctx context.Context, r *Request) (*Response, error) {
	c.mu.Lock()
	c.sent = append(c.sent, r)
	c.mu.Unlock()
	return c.inner.Send(ctx, r)
}

func (c *countingSender) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sent)
}

func seeded(seed byte) io.Reader {
	var key [32]byte
	key[0] = seed
	return rand.NewChaCha8(key)
}

// capture builds a recorded exchange in the traffic store's form by sending
// the request to the test server once, the way an agent's tool would have.
func capture(t *testing.T, srv *httptest.Server, id, method, target string, headers []HeaderField, body string) Recorded {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var head strings.Builder
	fmt.Fprintf(&head, "%s %s HTTP/1.1\nHost: %s\n", method, target, u.Host)
	for _, h := range headers {
		fmt.Fprintf(&head, "%s: %s\n", h.Name, h.Value)
	}
	rec := Recorded{ID: id, URL: srv.URL + target, Method: method, ReqHead: head.String(), ReqBody: []byte(body)}
	req, err := ParseRecorded(rec)
	if err != nil {
		t.Fatalf("parse recorded: %v", err)
	}
	resp, err := (&HTTPSender{}).Send(context.Background(), req)
	if err != nil {
		t.Fatalf("capture %s %s: %v", method, target, err)
	}
	rec.Status = resp.Status
	rec.RespHead = fmt.Sprintf("HTTP %d\n", resp.Status)
	rec.RespBody = resp.Body
	return rec
}

type fixture struct {
	store  memExchanges
	sender *countingSender
	deps   Deps
}

func newFixture() *fixture {
	f := &fixture{store: memExchanges{}, sender: &countingSender{inner: &HTTPSender{}}}
	f.deps = Deps{Exchanges: f.store, Sender: f.sender, Rand: seeded(7), OASTWait: 250 * time.Millisecond, OASTPoll: 10 * time.Millisecond}
	return f
}

func (f *fixture) add(rec Recorded) { f.store[rec.ID] = rec }

func expect(t *testing.T, got Result, verdict Verdict, reason string) {
	t.Helper()
	if got.Verdict != verdict || got.Reason != reason {
		t.Fatalf("got %s/%s (%s), want %s/%s\ntrials: %s", got.Verdict, got.Reason, got.Detail, verdict, reason, trialDump(got))
	}
}

func trialDump(r Result) string {
	b, _ := json.MarshalIndent(r.Trials, "", " ")
	return string(b)
}

var mulExpr = regexp.MustCompile(`(\d+)\*(\d+)`)

// evaluate replaces every {{a*b}} in s with the product, as a template engine
// would.
func evaluate(s string) string {
	return regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`).ReplaceAllStringFunc(s, func(m string) string {
		parts := mulExpr.FindStringSubmatch(m)
		a, _ := strconv.Atoi(parts[1])
		b, _ := strconv.Atoi(parts[2])
		return strconv.Itoa(a * b)
	})
}

func markerClaim(id string) Claim {
	return Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: id,
		Inject: &Inject{Find: "%7B%7B7*7%7D%7D", Template: "%7B%7B${A}*${B}%7D%7D"}}
}

func sstiServer(render func(string) string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>Hello %s</body></html>", render(r.URL.Query().Get("name")))
	}))
}

// ---- claim parsing and policy ----

func TestParseClaimRejectsUnknownFieldsAndAcceptsDoubleEncoding(t *testing.T) {
	if _, err := ParseClaim(json.RawMessage(`{"class":"ssti","oracle":"computed_marker","regex":".*"}`)); err == nil {
		t.Fatal("a claim with an unknown field was accepted")
	}
	inner := `{"class":"SSTI","oracle":" Computed_Marker ","proof_traffic_id":"1-0001","inject":{"find":"x","template":"${A}*${B}"}}`
	quoted, _ := json.Marshal(inner)
	c, err := ParseClaim(quoted)
	if err != nil {
		t.Fatalf("double-encoded claim: %v", err)
	}
	if c.Class != "ssti" || c.Oracle != OracleComputedMarker {
		t.Fatalf("names were not normalized: %+v", c)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid claim rejected: %v", err)
	}
	if _, err := ParseClaim(nil); err == nil {
		t.Fatal("an empty claim was accepted")
	}
}

func TestClassPolicy(t *testing.T) {
	cases := []struct {
		name  string
		claim Claim
		code  string
	}{
		{"class without an oracle", Claim{Class: "clickjacking", Oracle: OracleComputedMarker}, ReasonNoOracleForClass},
		{"weak oracle for a serious class", Claim{Class: "ssti", Oracle: OracleContentMatch}, ReasonOracleNotAccepted},
		{"script payload that calls no verifier function", Claim{Class: "xss_reflected", Oracle: OracleBrowserExec, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "<script>alert(1)</script>"}}, ReasonInvalidClaim},
		{"stored script without the page that shows it", Claim{Class: "xss_stored", Oracle: OracleBrowserExec, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "<script>${XSS_FN}()</script>"}}, ReasonInvalidClaim},
		{"fragment outside the DOM class", Claim{Class: "xss_reflected", Oracle: OracleBrowserExec, ProofTrafficID: "1", Fragment: "<img src=x onerror=${XSS_FN}()>"}, ReasonInvalidClaim},
		{"login to a service the oracle cannot speak", Claim{Class: "default_credentials", Oracle: OracleAuthCheck, Service: "mysql", Target: "192.0.2.10", Username: "admin", Password: "admin"}, ReasonInvalidClaim},
		{"login target with a scheme", Claim{Class: "default_credentials", Oracle: OracleAuthCheck, Service: "ssh", Target: "ssh://192.0.2.10", Username: "admin", Password: "admin"}, ReasonInvalidClaim},
		{"login without a password", Claim{Class: "weak_credentials", Oracle: OracleAuthCheck, Service: "ftp", Target: "192.0.2.10:21", Username: "admin"}, ReasonInvalidClaim},
		{"line break in a user name", Claim{Class: "weak_credentials", Oracle: OracleAuthCheck, Service: "ftp", Target: "192.0.2.10", Username: "a\r\nDELE x", Password: "p"}, ReasonInvalidClaim},
		{"login fields on another oracle", Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "${A}*${B}"}, Username: "admin"}, ReasonInvalidClaim},
		{"missing class", Claim{Oracle: OracleComputedMarker}, ReasonInvalidClaim},
		{"missing oracle", Claim{Class: "sqli"}, ReasonInvalidClaim},
		{"marker without both factors", Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "{{${A}}}"}}, ReasonInvalidClaim},
		{"placeholder the oracle does not render", Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "${A}*${B}${DELAY}"}}, ReasonInvalidClaim},
		{"unknown placeholder", Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "${A}*${B}${SECRET}"}}, ReasonInvalidClaim},
		{"boolean variants that are two different values", Claim{Class: "sqli", Oracle: OracleBooleanDifferential, ProofTrafficID: "1", Inject: &Inject{Find: "1"}, TrueTemplate: "1", FalseTemplate: "2"}, ReasonInvalidClaim},
		{"boolean variants that differ elsewhere", Claim{Class: "sqli", Oracle: OracleBooleanDifferential, ProofTrafficID: "1", Inject: &Inject{Find: "1"}, TrueTemplate: "1 AND ${N}=${N}", FalseTemplate: "2 AND ${N}=${M}"}, ReasonInvalidClaim},
		{"execution class with a bare callback", Claim{Class: "rce", Oracle: OracleOASTCallback, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "curl ${OAST_URL}"}}, ReasonInvalidClaim},
		{"content control equal to the payload", Claim{Class: "lfi", Oracle: OracleContentMatch, ProofTrafficID: "1", Inject: &Inject{Find: "x"}, Resource: "etc_passwd", ControlTemplate: "x"}, ReasonInvalidClaim},
		{"content resource outside the list", Claim{Class: "lfi", Oracle: OracleContentMatch, ProofTrafficID: "1", Inject: &Inject{Find: "x"}, Resource: "root:.*", ControlTemplate: "y"}, ReasonInvalidClaim},
		{"identity with one exchange twice", Claim{Class: "idor", Oracle: OracleIdentityDiff, OwnerTrafficID: "1", OtherTrafficID: "1"}, ReasonInvalidClaim},
		{"placeholder in find", Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "1", Inject: &Inject{Find: "${A}", Template: "${A}*${B}"}}, ReasonInvalidClaim},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.claim.Validate()
			var ce *ClaimError
			if !errors.As(err, &ce) {
				t.Fatalf("expected a claim error, got %v", err)
			}
			if ce.Code != tc.code {
				t.Fatalf("code %s (%s), want %s", ce.Code, ce.Detail, tc.code)
			}
			// Run must report the same thing without sending anything.
			f := newFixture()
			got := Run(context.Background(), tc.claim, f.deps)
			expect(t, got, Unverifiable, tc.code)
			if f.sender.count() != 0 {
				t.Fatalf("an invalid claim caused %d requests", f.sender.count())
			}
		})
	}
	for _, class := range Classes() {
		if len(OraclesFor(class)) == 0 {
			t.Errorf("class %s has no oracle", class)
		}
	}
	if CWE("sqli") != "CWE-89" {
		t.Errorf("sqli maps to %q", CWE("sqli"))
	}
}

func TestSchemaListsOnlyBuiltOracles(t *testing.T) {
	raw, err := json.Marshal(Schema())
	if err != nil {
		t.Fatal(err)
	}
	for _, oracle := range []string{OracleBrowserExec, OracleAuthCheck} {
		if !slices.Contains(BuiltOracles(), oracle) {
			t.Errorf("%s is not listed as built", oracle)
		}
	}
	for _, oracle := range BuiltOracles() {
		if !bytes.Contains(raw, []byte(oracle)) {
			t.Errorf("the schema does not offer %s", oracle)
		}
	}
}

// ---- mutation ----

func TestFindMustOccurExactlyOnce(t *testing.T) {
	srv := sstiServer(evaluate)
	defer srv.Close()

	t.Run("zero matches", func(t *testing.T) {
		f := newFixture()
		f.add(capture(t, srv, "1-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
		claim := markerClaim("1-0001")
		claim.Inject.Find = "{{7*7}}" // decoded form; the wire carries the encoded one
		before := f.sender.count()
		expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonFindNotFound)
		if f.sender.count() != before {
			t.Fatal("a request was sent although the payload was not found")
		}
	})

	t.Run("two matches", func(t *testing.T) {
		f := newFixture()
		f.add(capture(t, srv, "1-0002", "POST", "/hello?name=%7B%7B7*7%7D%7D", []HeaderField{{"Content-Type", "application/x-www-form-urlencoded"}}, "other=%7B%7B7*7%7D%7D"))
		claim := markerClaim("1-0002")
		claim.ReplaySafe = true
		got := Run(context.Background(), claim, f.deps)
		expect(t, got, Unverifiable, ReasonFindAmbiguous)
		if !strings.Contains(got.Detail, "request target") || !strings.Contains(got.Detail, "body") {
			t.Fatalf("the detail does not say where the matches are: %s", got.Detail)
		}
	})

	t.Run("host header is not a payload location", func(t *testing.T) {
		f := newFixture()
		rec := capture(t, srv, "1-0003", "GET", "/hello?name=plain", nil, "")
		u, _ := url.Parse(srv.URL)
		claim := markerClaim("1-0003")
		claim.Inject.Find = u.Host
		f.add(rec)
		expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonFindNotFound)
	})
}

func TestPayloadInHeaderIsReplaced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "greeting for %s", evaluate(r.Header.Get("X-Display-Name")))
	}))
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "2-0001", "GET", "/profile", []HeaderField{{"X-Display-Name", "{{7*7}}"}, {"Accept", "text/html"}}, ""))
	claim := Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "2-0001", Inject: &Inject{Find: "{{7*7}}", Template: "{{${A}*${B}}}"}}
	got := Run(context.Background(), claim, f.deps)
	expect(t, got, Proven, ReasonMarkerComputed)
	if got.Level != LevelReplayed {
		t.Fatalf("level %d", got.Level)
	}
	for _, req := range f.sender.sent[1:] {
		if req.Get("Accept") != "text/html" {
			t.Fatal("an unrelated header changed during replay")
		}
	}

	t.Run("a template cannot add a header line", func(t *testing.T) {
		claim := claim
		claim.Inject = &Inject{Find: "{{7*7}}", Template: "{{${A}*${B}}}\r\nX-Injected: 1"}
		expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonInvalidClaim)
	})
}

func TestPayloadInMultipartBodyKeepsFraming(t *testing.T) {
	var lengthMismatch bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.ContentLength != int64(len(raw)) {
			lengthMismatch = true
		}
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, "bad content type", http.StatusBadRequest)
			return
		}
		form, err := multipart.NewReader(bytes.NewReader(raw), params["boundary"]).ReadForm(1 << 20)
		if err != nil {
			http.Error(w, "bad multipart: "+err.Error(), http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "bio saved: %s", evaluate(strings.Join(form.Value["bio"], "")))
	}))
	defer srv.Close()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("user", "tester")
	_ = mw.WriteField("bio", "I am {{7*7}} years old")
	_ = mw.Close()

	f := newFixture()
	f.add(capture(t, srv, "3-0001", "POST", "/profile/bio", []HeaderField{{"Content-Type", mw.FormDataContentType()}, {"Content-Length", strconv.Itoa(body.Len())}}, body.String()))
	claim := Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "3-0001", ReplaySafe: true,
		Inject: &Inject{Find: "{{7*7}}", Template: "{{${A}*${B}}}"}}
	got := Run(context.Background(), claim, f.deps)
	expect(t, got, Proven, ReasonMarkerComputed)
	if lengthMismatch {
		t.Fatal("Content-Length did not match the replayed body")
	}
	if n := len(got.Trials); n != 2 {
		t.Fatalf("a POST should get the minimum of 2 trials, got %d", n)
	}
}

func TestRequestTargetIsSentByteForByte(t *testing.T) {
	var seen []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.RequestURI)
		mu.Unlock()
		parts := mulExpr.FindStringSubmatch(r.RequestURI)
		if parts == nil {
			fmt.Fprint(w, "no expression")
			return
		}
		a, _ := strconv.Atoi(parts[1])
		b, _ := strconv.Atoi(parts[2])
		fmt.Fprintf(w, "result=%d", a*b)
	}))
	defer srv.Close()

	// %2F must stay encoded and the braces must stay raw: both would be
	// rewritten by a round trip through net/url.
	f := newFixture()
	f.add(capture(t, srv, "4-0001", "GET", "/files/a%2Fb/{raw}/calc/7*7?x=%41&y=", nil, ""))
	claim := Claim{Class: "code_injection", Oracle: OracleComputedMarker, ProofTrafficID: "4-0001", Inject: &Inject{Find: "7*7", Template: "${A}*${B}"}}
	expect(t, Run(context.Background(), claim, f.deps), Proven, ReasonMarkerComputed)
	mu.Lock()
	defer mu.Unlock()
	for _, uri := range seen {
		if !strings.HasPrefix(uri, "/files/a%2Fb/{raw}/calc/") || !strings.HasSuffix(uri, "?x=%41&y=") {
			t.Fatalf("the request target changed on the wire: %s", uri)
		}
	}

	t.Run("a template cannot put a space into the request line", func(t *testing.T) {
		claim := claim
		claim.Inject = &Inject{Find: "7*7", Template: "${A} * ${B}"}
		expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonInvalidClaim)
	})
}

func TestSubstitutionCannotChangeTheDestination(t *testing.T) {
	rec := Recorded{ID: "5-0001", URL: "http://app.example.com/go?to=x", Method: "GET", ReqHead: "GET /go?to=x HTTP/1.1\nHost: app.example.com\n"}
	req, err := ParseRecorded(rec)
	if err != nil {
		t.Fatal(err)
	}
	out, cerr := req.Substitute("to=x", "to=http://other.example.org/")
	if cerr != nil {
		t.Fatal(cerr)
	}
	if out.Authority != "app.example.com" || out.Scheme != "http" || out.HostLine != "app.example.com" {
		t.Fatalf("destination changed: %+v", out)
	}
	if _, cerr := req.Substitute("/go", "http://other.example.org/go"); cerr == nil {
		t.Fatal("a substitution replaced the leading slash of the request target")
	}
	if _, cerr := req.Substitute("app.example.com", "other.example.org"); cerr == nil || cerr.Code != ReasonFindNotFound {
		t.Fatalf("the Host header was treated as a payload location: %v", cerr)
	}

	absolute := Recorded{ID: "5-0002", URL: "http://app.example.com/a?b=1", Method: "GET", ReqHead: "GET http://elsewhere.example.org/a?b=1 HTTP/1.1\nHost: app.example.com\n"}
	req, err = ParseRecorded(absolute)
	if err != nil {
		t.Fatal(err)
	}
	if req.Target != "/a?b=1" || req.Authority != "app.example.com" {
		t.Fatalf("absolute-form target was not reduced: %+v", req)
	}
	if _, err := ParseRecorded(Recorded{URL: "ftp://app.example.com/x", ReqHead: "GET /x HTTP/1.1\n"}); err == nil {
		t.Fatal("a non-HTTP scheme was accepted")
	}
	if _, err := ParseRecorded(Recorded{URL: "http://app.example.com/x", ReqHead: "POST /x HTTP/1.1\n", ReqTruncated: true}); err == nil {
		t.Fatal("a truncated request body was accepted for replay")
	}
}

// ---- engine: safety rules ----

func TestGateStopsBeforeAnyRequest(t *testing.T) {
	srv := sstiServer(evaluate)
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "6-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
	before := f.sender.count()
	f.deps.Gate = func(_ context.Context, r *Request) error {
		return fmt.Errorf("%s is outside the task scope", r.Authority)
	}
	got := Run(context.Background(), markerClaim("6-0001"), f.deps)
	expect(t, got, Unverifiable, ReasonOutOfScope)
	if f.sender.count() != before {
		t.Fatal("a request left although the gate refused it")
	}
	if len(got.Sent) != 0 {
		t.Fatal("a refused request was reported as sent")
	}
}

func TestMethodPolicy(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		raw, _ := io.ReadAll(r.Body)
		fmt.Fprint(w, evaluate(string(raw)+r.URL.RawQuery))
	}))
	defer srv.Close()
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return hits
	}

	f := newFixture()
	f.add(capture(t, srv, "7-post", "POST", "/render", nil, "tpl={{7*7}}"))
	f.add(capture(t, srv, "7-delete", "DELETE", "/render?tpl={{7*7}}", nil, ""))
	claim := Claim{Class: "ssti", Oracle: OracleComputedMarker, ProofTrafficID: "7-post", Inject: &Inject{Find: "{{7*7}}", Template: "{{${A}*${B}}}"}}

	before := count()
	expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonNotReplaySafe)
	if count() != before {
		t.Fatal("a POST was replayed without replay_safe")
	}

	claim.ReplaySafe = true
	expect(t, Run(context.Background(), claim, f.deps), Proven, ReasonMarkerComputed)
	if got := count() - before; got != 2 {
		t.Fatalf("a POST should be replayed the minimum of 2 times, was %d", got)
	}

	claim.ProofTrafficID = "7-delete"
	before = count()
	expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonDeleteNotReplayed)
	if count() != before {
		t.Fatal("a DELETE was replayed")
	}
	// The operator's permit alone is not enough: the claim must still say the
	// request can be repeated.
	f.deps.AllowDelete = true
	expect(t, Run(context.Background(), claim, f.deps), Proven, ReasonMarkerComputed)
	claim.ReplaySafe = false
	before = count()
	expect(t, Run(context.Background(), claim, f.deps), Unverifiable, ReasonNotReplaySafe)
	if count() != before {
		t.Fatal("a DELETE was replayed without replay_safe")
	}
}

func TestRequestBudget(t *testing.T) {
	srv := sstiServer(evaluate)
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "8-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
	before := f.sender.count()
	f.deps.MaxRequests = 2
	got := Run(context.Background(), markerClaim("8-0001"), f.deps)
	expect(t, got, Unverifiable, ReasonBudgetExhausted)
	if sent := f.sender.count() - before; sent != 2 {
		t.Fatalf("budget of 2 allowed %d requests", sent)
	}
}

func TestMissingAndDeadExchanges(t *testing.T) {
	f := newFixture()
	expect(t, Run(context.Background(), markerClaim("nope"), f.deps), Unverifiable, ReasonExchangeNotFound)

	srv := sstiServer(evaluate)
	f.add(capture(t, srv, "9-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
	srv.Close()
	got := Run(context.Background(), markerClaim("9-0001"), f.deps)
	expect(t, got, Unverifiable, ReasonTargetUnreachable)
	if got.Level != LevelEvidenceBound {
		t.Fatalf("a claim bound to a recorded exchange should stay at level 1, got %d", got.Level)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	live := sstiServer(evaluate)
	defer live.Close()
	f.add(capture(t, live, "9-0002", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
	expect(t, Run(ctx, markerClaim("9-0002"), f.deps), Unverifiable, ReasonTimeout)
}

func TestExpiredSessionIsNotARefutation(t *testing.T) {
	var loggedOut bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loggedOut {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "Hello %s", evaluate(r.URL.Query().Get("name")))
	}))
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "10-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", []HeaderField{{"Cookie", "sid=abc"}}, ""))
	loggedOut = true
	expect(t, Run(context.Background(), markerClaim("10-0001"), f.deps), Unverifiable, ReasonAccessDenied)
}
