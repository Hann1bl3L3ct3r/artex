package verify

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// ---- cors_grant ----

func corsClaim(id, find, template string) Claim {
	return Claim{Class: "cors_misconfiguration", Oracle: OracleCORSGrant, ProofTrafficID: id, Inject: &Inject{Find: find, Template: template}}
}

func corsServer(policy func(origin string) (allow string, credentials bool)) (*httptest.Server, *[]string) {
	var mu sync.Mutex
	seen := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		mu.Lock()
		*seen = append(*seen, origin)
		mu.Unlock()
		allow, credentials := policy(origin)
		if allow != "" {
			w.Header().Set("Access-Control-Allow-Origin", allow)
		}
		if credentials {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, `{"account":"7"}`)
	}))
	return srv, seen
}

func TestCORSGrant(t *testing.T) {
	const sent = "https://probe.example.org"
	origin := []HeaderField{{Name: "Origin", Value: sent}}

	t.Run("an origin reflected with credentials is proven", func(t *testing.T) {
		srv, seen := corsServer(func(o string) (string, bool) { return o, true })
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "c-1", "GET", "/api/me", origin, ""))
		got := Run(context.Background(), corsClaim("c-1", sent, "https://${ORIGIN_HOST}"), f.deps)
		expect(t, got, Proven, ReasonCORSGrants)
		if got.Level != LevelReplayed || len(got.Sent) != 2 {
			t.Fatalf("level %d, sent %d", got.Level, len(got.Sent))
		}
		asked := (*seen)[1:]
		if asked[0] == asked[1] || asked[0] == sent {
			t.Errorf("the trials did not use fresh origins: %v", asked)
		}
		for _, o := range asked {
			if !strings.HasPrefix(o, "https://") || !strings.HasSuffix(o, ".example.org") {
				t.Errorf("origin %q is not a random name under the reserved domain", o)
			}
		}
		// The recorded request carried no session, and the result says so.
		if len(got.Assumptions) != 1 || !strings.Contains(got.Assumptions[0], "no cookie") {
			t.Errorf("assumptions = %q", got.Assumptions)
		}
	})

	t.Run("a request with a session carries no assumption", func(t *testing.T) {
		srv, _ := corsServer(func(o string) (string, bool) { return o, true })
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "c-2", "GET", "/api/me", append([]HeaderField{{Name: "Cookie", Value: "sid=abc"}}, origin...), ""))
		got := Run(context.Background(), corsClaim("c-2", sent, "https://${ORIGIN_HOST}"), f.deps)
		expect(t, got, Proven, ReasonCORSGrants)
		if len(got.Assumptions) != 0 {
			t.Errorf("assumptions = %q", got.Assumptions)
		}
	})

	refuted := map[string]func(string) (string, bool){
		"a reflected origin without credentials": func(o string) (string, bool) { return o, false },
		"a wildcard":                             func(string) (string, bool) { return "*", true },
		"a fixed allow list":                     func(string) (string, bool) { return "https://app.example.com", true },
		"no CORS headers at all":                 func(string) (string, bool) { return "", false },
		"only the origin that was recorded": func(o string) (string, bool) {
			if o == sent {
				return o, true
			}
			return "", false
		},
	}
	for name, policy := range refuted {
		t.Run(name+" is refuted", func(t *testing.T) {
			srv, _ := corsServer(policy)
			defer srv.Close()
			f := newFixture()
			f.add(capture(t, srv, "c-3", "GET", "/api/me", origin, ""))
			expect(t, Run(context.Background(), corsClaim("c-3", sent, "https://${ORIGIN_HOST}"), f.deps), Refuted, ReasonCORSNoGrant)
		})
	}

	t.Run("a check of the end of the origin is shown with the random part in front", func(t *testing.T) {
		srv, seen := corsServer(func(o string) (string, bool) { return o, strings.HasSuffix(o, "app.example.com") })
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "c-4", "GET", "/api/me", []HeaderField{{Name: "Origin", Value: "https://evilapp.example.com"}}, ""))
		// A plain foreign origin is not allowed by this target.
		expect(t, Run(context.Background(), corsClaim("c-4", "https://evilapp.example.com", "https://${ORIGIN_HOST}"), f.deps), Refuted, ReasonCORSNoGrant)
		got := Run(context.Background(), corsClaim("c-4", "evilapp.example.com", "${NONCE}app.example.com"), f.deps)
		expect(t, got, Proven, ReasonCORSGrants)
		if last := (*seen)[len(*seen)-1]; !regexp.MustCompile(`^https://[a-z][a-z0-9]{11}app\.example\.com$`).MatchString(last) {
			t.Errorf("origin sent = %q", last)
		}
	})

	t.Run("the null origin", func(t *testing.T) {
		null := []HeaderField{{Name: "Origin", Value: "null"}}
		srv, seen := corsServer(func(o string) (string, bool) { return o, o == "null" })
		defer srv.Close()
		f := newFixture()
		// "null" elsewhere in the request does not make the claim ambiguous.
		f.add(capture(t, srv, "c-5", "GET", "/api/me?callback=null", null, ""))
		got := Run(context.Background(), corsClaim("c-5", "null", "null"), f.deps)
		expect(t, got, Proven, ReasonCORSGrants)
		if len(got.Sent) != 1 || (*seen)[1] != "null" || !strings.Contains(got.Detail, "sandboxed") {
			t.Errorf("sent %d, origin %q, detail %q", len(got.Sent), (*seen)[1], got.Detail)
		}

		closed, _ := corsServer(func(o string) (string, bool) { return "", false })
		defer closed.Close()
		f = newFixture()
		f.add(capture(t, closed, "c-6", "GET", "/api/me", null, ""))
		expect(t, Run(context.Background(), corsClaim("c-6", "null", "null"), f.deps), Refuted, ReasonCORSNoGrant)

		f = newFixture()
		f.add(capture(t, srv, "c-9", "GET", "/api/me", []HeaderField{{Name: "Origin", Value: "https://probe.example.org"}}, ""))
		expect(t, Run(context.Background(), corsClaim("c-9", "null", "null"), f.deps), Unverifiable, ReasonInvalidClaim)
	})

	t.Run("a payload outside the Origin header is not a CORS claim", func(t *testing.T) {
		srv, _ := corsServer(func(o string) (string, bool) { return o, true })
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "c-7", "GET", "/api/me?next=https://other.example.org", origin, ""))
		got := Run(context.Background(), corsClaim("c-7", "https://other.example.org", "https://${ORIGIN_HOST}"), f.deps)
		expect(t, got, Unverifiable, ReasonInvalidClaim)
		if f.sender.count() != 0 {
			t.Errorf("sent %d requests", f.sender.count())
		}
	})

	t.Run("a session that expired is not a refutation", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls++; calls > 1 {
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "c-8", "GET", "/api/me", origin, ""))
		expect(t, Run(context.Background(), corsClaim("c-8", sent, "https://${ORIGIN_HOST}"), f.deps), Unverifiable, ReasonAccessDenied)
	})
}

func TestOwnSite(t *testing.T) {
	cases := []struct {
		origin, authority string
		own               bool
	}{
		{"https://app.example.com", "app.example.com:443", true},
		{"https://x7.app.example.com", "app.example.com", true},
		{"https://x7.example.com", "app.example.com", true},
		{"https://x7example.com", "app.example.com", false},
		{"https://app.example.com.x7.example.org", "app.example.com", false},
		{"https://x7.example.org", "app.example.com", false},
		{"null", "app.example.com", false},
		{"https://x7.corp.internal", "portal.corp.internal", true},
		{"https://x7.internal", "portal.corp.internal", false},
		{"https://x7.example.org", "192.0.2.10:8443", false},
		{"https://192.0.2.10", "192.0.2.10:8443", true},
		{"https://x7.example.co.uk", "shop.example.co.uk", true},
		{"https://x7.co.uk", "shop.example.co.uk", false},
		{"not a url at all", "app.example.com", false},
	}
	for _, tc := range cases {
		if _, own := ownSite(tc.origin, tc.authority); own != tc.own {
			t.Errorf("ownSite(%q, %q) = %v, want %v", tc.origin, tc.authority, own, tc.own)
		}
	}
	// A template that keeps the random part inside the target's own domain
	// is stopped before anything is sent. The fixture's target is a loopback
	// address, so the function is asked directly for a named one.
	if site, own := ownSite("https://x7.app.example.com", "app.example.com"); !own || site != "example.com" {
		t.Errorf("site = %q, own = %v", site, own)
	}
}

// ---- schema_introspection ----

var schemaAlias = regexp.MustCompile(`(\w+)\s*:\s*__schema`)

func graphqlServer(answer func(alias string) string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query().Get("query")
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			query = string(body)
		}
		alias := ""
		if m := schemaAlias.FindStringSubmatch(query); m != nil {
			alias = m[1]
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, answer(alias))
	}))
}

func openSchema(alias string) string {
	return `{"data":{"` + alias + `":{"types":[{"name":"Query"},{"name":"User"},{"name":"String"},{"name":"__Schema"},{"name":"__Type"}]}}}`
}

func TestSchemaIntrospection(t *testing.T) {
	const body = `{"query":"query { probe1: __schema { types { name } } }"}`
	claim := func(id string) Claim {
		return Claim{Class: "graphql_introspection", Oracle: OracleSchemaIntrospection, ProofTrafficID: id, ReplaySafe: true,
			Inject: &Inject{Find: "probe1", Template: "${NONCE}"}}
	}
	json := []HeaderField{{Name: "Content-Type", Value: "application/json"}}

	t.Run("a schema returned under a fresh alias is proven", func(t *testing.T) {
		srv := graphqlServer(openSchema)
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "g-1", "POST", "/graphql", json, body))
		got := Run(context.Background(), claim("g-1"), f.deps)
		expect(t, got, Proven, ReasonIntrospectionOpen)
		// A POST is sent once.
		if len(got.Sent) != 1 || !strings.Contains(got.Detail, "5 types") {
			t.Errorf("sent %d, detail %q", len(got.Sent), got.Detail)
		}
		if strings.Contains(string(got.Sent[0].Request.Body), "probe1") {
			t.Errorf("the recorded alias was sent again: %s", got.Sent[0].Request.Body)
		}
	})

	t.Run("a query in the URL is tried twice", func(t *testing.T) {
		srv := graphqlServer(openSchema)
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "g-2", "GET", "/graphql?query=%7Bprobe1:__schema%7Btypes%7Bname%7D%7D%7D", nil, ""))
		c := claim("g-2")
		c.ReplaySafe = false
		got := Run(context.Background(), c, f.deps)
		expect(t, got, Proven, ReasonIntrospectionOpen)
		if len(got.Sent) != 2 {
			t.Errorf("sent %d", len(got.Sent))
		}
	})

	refuted := map[string]func(string) string{
		"introspection switched off": func(string) string {
			return `{"errors":[{"message":"GraphQL introspection is not allowed"}]}`
		},
		"a schema file that is served as it is": func(string) string { return openSchema("probe1") },
		"a type list without the introspection types": func(alias string) string {
			return `{"data":{"` + alias + `":{"types":[{"name":"Query"},{"name":"User"}]}}}`
		},
		"an answer that is not JSON": func(alias string) string { return "<html>" + alias + " __Schema</html>" },
	}
	for name, answer := range refuted {
		t.Run(name+" is refuted", func(t *testing.T) {
			srv := graphqlServer(answer)
			defer srv.Close()
			f := newFixture()
			f.add(capture(t, srv, "g-3", "POST", "/graphql", json, body))
			expect(t, Run(context.Background(), claim("g-3"), f.deps), Refuted, ReasonIntrospectionOff)
		})
	}

	if names, ok := introspectedTypes([]byte(`[`+openSchema("a1")+`]`), "a1"); !ok || len(names) != 5 {
		t.Errorf("a batched answer: %v %v", names, ok)
	}
	if _, ok := introspectedTypes([]byte(`[]`), "a1"); ok {
		t.Error("an empty batch was accepted")
	}
}

// ---- bucket_listing ----

func TestBucketListing(t *testing.T) {
	claim := func(id string) Claim {
		return Claim{Class: "public_bucket_listing", Oracle: OracleBucketListing, ProofTrafficID: id, Inject: &Inject{Find: "probe1", Template: "${NONCE}"}}
	}
	const target = "/?list-type=2&prefix=probe1"
	s3 := func(prefix string) string {
		return `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>assets</Name><Prefix>` + prefix + `</Prefix><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>`
	}
	denied := `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`

	bucket := func(answer func(r *http.Request) (int, string)) (*httptest.Server, *[]*http.Request) {
		seen := &[]*http.Request{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*seen = append(*seen, r)
			status, body := answer(r)
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		return srv, seen
	}

	t.Run("a listing without credentials is proven", func(t *testing.T) {
		srv, seen := bucket(func(r *http.Request) (int, string) { return 200, s3(r.URL.Query().Get("prefix")) })
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "b-1", "GET", target, []HeaderField{{Name: "Authorization", Value: "AWS4-HMAC-SHA256 Credential=x"}, {Name: "Cookie", Value: "sid=1"}}, ""))
		got := Run(context.Background(), claim("b-1"), f.deps)
		expect(t, got, Proven, ReasonListingOpen)
		if len(got.Sent) != 2 || !strings.Contains(got.Detail, "ListBucketResult") {
			t.Fatalf("sent %d, detail %q", len(got.Sent), got.Detail)
		}
		for _, r := range (*seen)[1:] {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Errorf("the verifier sent credentials: %v", r.Header)
			}
			if p := r.URL.Query().Get("prefix"); p == "probe1" || len(p) != 12 {
				t.Errorf("prefix = %q", p)
			}
		}
		if len(got.Assumptions) != 1 || !strings.Contains(got.Assumptions[0], "without them") {
			t.Errorf("assumptions = %q", got.Assumptions)
		}
	})

	t.Run("an Azure container listing is proven", func(t *testing.T) {
		srv, _ := bucket(func(r *http.Request) (int, string) {
			return 200, `<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint="https://store.example.com/" ContainerName="public"><Prefix>` + r.URL.Query().Get("prefix") + `</Prefix><Blobs /><NextMarker /></EnumerationResults>`
		})
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "b-2", "GET", "/public?restype=container&comp=list&prefix=probe1", nil, ""))
		got := Run(context.Background(), claim("b-2"), f.deps)
		expect(t, got, Proven, ReasonListingOpen)
		if !strings.Contains(got.Detail, "EnumerationResults") {
			t.Errorf("detail = %q", got.Detail)
		}
	})

	refuted := map[string]func(r *http.Request) (int, string){
		"a bucket that refuses": func(*http.Request) (int, string) { return 403, denied },
		"a bucket that lists only for its owner": func(r *http.Request) (int, string) {
			if r.Header.Get("Authorization") == "" {
				return 403, denied
			}
			return 200, s3(r.URL.Query().Get("prefix"))
		},
		"a file that looks like a listing":        func(*http.Request) (int, string) { return 200, s3("probe1") },
		"a listing document with an error status": func(r *http.Request) (int, string) { return 404, s3(r.URL.Query().Get("prefix")) },
		"a page that repeats the prefix": func(r *http.Request) (int, string) {
			return 200, "<html><Prefix>" + r.URL.Query().Get("prefix") + "</Prefix></html>"
		},
		"a prefix repeated deeper in the document": func(r *http.Request) (int, string) {
			return 200, `<ListBucketResult><Contents><Prefix>` + r.URL.Query().Get("prefix") + `</Prefix></Contents></ListBucketResult>`
		},
	}
	for name, answer := range refuted {
		t.Run(name+" is refuted", func(t *testing.T) {
			srv, _ := bucket(answer)
			defer srv.Close()
			f := newFixture()
			f.add(capture(t, srv, "b-3", "GET", target, []HeaderField{{Name: "Authorization", Value: "AWS4-HMAC-SHA256 Credential=x"}}, ""))
			expect(t, Run(context.Background(), claim("b-3"), f.deps), Refuted, ReasonListingClosed)
		})
	}
}

// ---- zone_transfer ----

// zoneServer is a name server that speaks only what a transfer needs.
type zoneServer struct {
	answer func(zone string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool)
	mu     sync.Mutex
	asked  []string
}

func (z *zoneServer) handle(conn net.Conn) {
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return
	}
	raw := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, raw); err != nil {
		return
	}
	var query dnsmessage.Message
	if query.Unpack(raw) != nil || len(query.Questions) != 1 || query.Questions[0].Type != dnsmessage.TypeAXFR {
		return
	}
	zone := strings.TrimSuffix(query.Questions[0].Name.String(), ".")
	z.mu.Lock()
	z.asked = append(z.asked, zone)
	z.mu.Unlock()
	code, messages, hangUp := z.answer(zone)
	if hangUp {
		return
	}
	if len(messages) == 0 {
		messages = [][]dnsmessage.Resource{nil}
	}
	for _, answers := range messages {
		reply := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: query.ID, Response: true, Authoritative: true, RCode: code},
			Questions: query.Questions,
			Answers:   answers,
		}
		packed, err := reply.Pack()
		if err != nil {
			return
		}
		frame := make([]byte, 2, 2+len(packed))
		binary.BigEndian.PutUint16(frame, uint16(len(packed)))
		if _, err := conn.Write(append(frame, packed...)); err != nil {
			return
		}
	}
}

func (z *zoneServer) questions() []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	return append([]string(nil), z.asked...)
}

// zoneRecords builds a small zone, split over two messages the way a server
// splits a large one.
func zoneRecords(zone string) [][]dnsmessage.Resource {
	name := func(owner string) dnsmessage.Name { return dnsmessage.MustNewName(owner + ".") }
	head := func(owner string) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name(owner), Class: dnsmessage.ClassINET, TTL: 300}
	}
	soa := dnsmessage.Resource{Header: head(zone), Body: &dnsmessage.SOAResource{NS: name("ns1." + zone), MBox: name("hostmaster." + zone), Serial: 2026010101, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: 300}}
	return [][]dnsmessage.Resource{
		{
			soa,
			{Header: head(zone), Body: &dnsmessage.NSResource{NS: name("ns1." + zone)}},
			{Header: head("vpn." + zone), Body: &dnsmessage.AResource{A: [4]byte{10, 20, 0, 5}}},
			{Header: head("intranet." + zone), Body: &dnsmessage.AResource{A: [4]byte{10, 20, 0, 9}}},
		},
		{
			{Header: head("www." + zone), Body: &dnsmessage.CNAMEResource{CNAME: name("intranet." + zone)}},
			{Header: head(zone), Body: &dnsmessage.MXResource{Pref: 10, MX: name("mail." + zone)}},
			{Header: head("note." + zone), Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all", "line\nbreak\x07"}}},
			{Header: head("_ldap._tcp." + zone), Body: &dnsmessage.SRVResource{Priority: 0, Weight: 100, Port: 389, Target: name("dc1." + zone)}},
			{Header: head("v6." + zone), Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}}},
			soa,
		},
	}
}

func zoneClaim(zone, target string) Claim {
	return Claim{Class: "dns_zone_transfer", Oracle: OracleZoneTransfer, Zone: zone, Target: target}
}

func TestZoneTransfer(t *testing.T) {
	const zone = "corp.example.com"
	open := func(asked string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool) {
		if asked == zone {
			return dnsmessage.RCodeSuccess, zoneRecords(zone), false
		}
		return dnsmessage.RCodeRefused, nil, false
	}

	t.Run("a zone handed to the verifier is proven", func(t *testing.T) {
		ns := &zoneServer{answer: open}
		addr := serve(t, ns.handle)
		got := Run(context.Background(), zoneClaim(zone, addr), authDeps())
		expect(t, got, Proven, ReasonZoneTransferred)
		if got.Level != LevelReplayed || len(got.Trials) != 2 || len(got.Sent) != 0 {
			t.Fatalf("level %d, trials %d, sent %d", got.Level, len(got.Trials), len(got.Sent))
		}
		if !strings.Contains(got.Trials[0].Note, "10 records, read to the end: A 2, AAAA 1, CNAME 1, MX 1, NS 1, SOA 2, SRV 1, TXT 1") {
			t.Errorf("transfer note = %q", got.Trials[0].Note)
		}
		asked := ns.questions()
		if len(asked) != 2 || asked[0] != zone || !strings.HasSuffix(asked[1], ".invalid") {
			t.Errorf("questions = %v", asked)
		}
		if got.Trials[1].Note != "refused: REFUSED" {
			t.Errorf("control note = %q", got.Trials[1].Note)
		}
	})

	refuted := map[string]struct {
		answer func(string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool)
		reason string
	}{
		"a server that refuses": {func(string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool) {
			return dnsmessage.RCodeRefused, nil, false
		}, ReasonZoneRefused},
		"a server that hangs up": {func(string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool) {
			return 0, nil, true
		}, ReasonZoneRefused},
		"a server that answers with the SOA record alone": {func(string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool) {
			return dnsmessage.RCodeSuccess, [][]dnsmessage.Resource{zoneRecords(zone)[0][:1]}, false
		}, ReasonZoneRefused},
		"a server that says yes with nothing in it": {func(string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool) {
			return dnsmessage.RCodeSuccess, nil, false
		}, ReasonZoneRefused},
		"a server that hands out any name": {func(asked string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool) {
			return dnsmessage.RCodeSuccess, zoneRecords(asked), false
		}, ReasonZoneAnyName},
	}
	for name, tc := range refuted {
		t.Run(name+" is refuted", func(t *testing.T) {
			addr := serve(t, (&zoneServer{answer: tc.answer}).handle)
			expect(t, Run(context.Background(), zoneClaim(zone, addr), authDeps()), Refuted, tc.reason)
		})
	}

	t.Run("a control that the server drops still counts as a refusal", func(t *testing.T) {
		addr := serve(t, (&zoneServer{answer: func(asked string) (dnsmessage.RCode, [][]dnsmessage.Resource, bool) {
			if asked == zone {
				return dnsmessage.RCodeSuccess, zoneRecords(zone), false
			}
			return 0, nil, true
		}}).handle)
		got := Run(context.Background(), zoneClaim(zone, addr), authDeps())
		expect(t, got, Proven, ReasonZoneTransferred)
		if got.Trials[1].Note != "refused: "+ZoneCodeClosed {
			t.Errorf("control note = %q", got.Trials[1].Note)
		}
	})

	t.Run("scope and reachability", func(t *testing.T) {
		ns := &zoneServer{answer: open}
		addr := serve(t, ns.handle)
		deps := authDeps()
		var gated []string
		deps.GateZone = func(_ context.Context, zone, host string, port int) error {
			gated = append(gated, fmt.Sprintf("%s@%s:%d", zone, host, port))
			return errors.New("corp.example.com: not in the task's scope")
		}
		got := Run(context.Background(), zoneClaim(zone, addr), deps)
		expect(t, got, Unverifiable, ReasonOutOfScope)
		if len(ns.questions()) != 0 || len(gated) != 1 || !strings.HasPrefix(gated[0], zone+"@127.0.0.1:") {
			t.Errorf("questions %v, gate calls %v", ns.questions(), gated)
		}

		// Without a zone gate the address gate decides.
		deps = authDeps()
		deps.GateAddr = func(context.Context, string, int) error { return errors.New("blocked") }
		expect(t, Run(context.Background(), zoneClaim(zone, addr), deps), Unverifiable, ReasonOutOfScope)

		deps = authDeps()
		deps.Dial = nil
		expect(t, Run(context.Background(), zoneClaim(zone, addr), deps), Unverifiable, ReasonAuthNoDialer)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		dead := ln.Addr().String()
		ln.Close()
		expect(t, Run(context.Background(), zoneClaim(zone, dead), authDeps()), Unverifiable, ReasonTargetUnreachable)
	})

	t.Run("records are shown as plain text", func(t *testing.T) {
		addr := serve(t, (&zoneServer{answer: open}).handle)
		conn, err := tcpDial(context.Background(), addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		got, err := TransferZone(context.Background(), conn, zone+".", 4711)
		if err != nil || !got.Transferred() || !got.Complete || got.Truncated {
			t.Fatalf("transfer = %+v, %v", got, err)
		}
		want := map[string]string{
			"SOA":   "ns1.corp.example.com. hostmaster.corp.example.com. 2026010101",
			"NS":    "ns1.corp.example.com.",
			"CNAME": "intranet.corp.example.com.",
			"MX":    "10 mail.corp.example.com.",
			"TXT":   "v=spf1 -all line?break?",
			"SRV":   "0 100 389 dc1.corp.example.com.",
			"AAAA":  "2001:db8::1",
		}
		for _, rec := range got.Records {
			if data, ok := want[rec.Type]; ok && rec.Data != data {
				t.Errorf("%s data = %q, want %q", rec.Type, rec.Data, data)
			}
		}
		if got.Records[2].Name != "vpn.corp.example.com." || got.Records[2].Data != "10.20.0.5" || got.Records[2].TTL != 300 {
			t.Errorf("record = %+v", got.Records[2])
		}
	})

	invalid := map[string]Claim{
		"no zone":                    zoneClaim("", "192.0.2.53"),
		"no name server":             zoneClaim(zone, ""),
		"a zone that is not a name":  zoneClaim("corp example.com", "192.0.2.53"),
		"a zone with an empty label": zoneClaim("corp..example.com", "192.0.2.53"),
		"a name server with a path":  zoneClaim(zone, "192.0.2.53/x"),
		"a recorded request as well": {Class: "dns_zone_transfer", Oracle: OracleZoneTransfer, Zone: zone, Target: "192.0.2.53", ProofTrafficID: "1"},
		"a zone on another oracle":   {Class: "open_redirect", Oracle: OracleRedirectTarget, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "${REDIRECT_URL}"}, Zone: zone},
		"login fields":               {Class: "dns_zone_transfer", Oracle: OracleZoneTransfer, Zone: zone, Target: "192.0.2.53", Username: "admin"},
		"a target on another oracle": {Class: "open_redirect", Oracle: OracleRedirectTarget, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: "${REDIRECT_URL}"}, Target: "192.0.2.53"},
	}
	for name, claim := range invalid {
		var ce *ClaimError
		if err := claim.Validate(); !errors.As(err, &ce) || ce.Code != ReasonInvalidClaim {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := zoneClaim(zone, "ns1.example.com:5353").Validate(); err != nil {
		t.Errorf("a valid claim was rejected: %v", err)
	}
}

// ---- tls_handshake ----

func tlsService(t *testing.T, min, max uint16) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: min, MaxVersion: max}
	srv.Config.ErrorLog = nil
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://")
}

func tlsClaim(protocol, target string) Claim {
	return Claim{Class: "deprecated_tls", Oracle: OracleTLSHandshake, Protocol: protocol, Target: target}
}

func TestTLSHandshake(t *testing.T) {
	t.Run("a retired version that is accepted is proven", func(t *testing.T) {
		addr := tlsService(t, tls.VersionTLS10, tls.VersionTLS13)
		for _, protocol := range []string{"tls1.0", "tls1.1"} {
			got := Run(context.Background(), tlsClaim(protocol, addr), authDeps())
			expect(t, got, Proven, ReasonTLSAccepted)
			if got.Level != LevelReplayed || len(got.Trials) != 1 || !strings.Contains(got.Detail, "TLS 1."+protocol[len(protocol)-1:]) {
				t.Errorf("%s: level %d, trials %d, detail %q", protocol, got.Level, len(got.Trials), got.Detail)
			}
		}
	})

	t.Run("a service that refuses the version is refuted", func(t *testing.T) {
		addr := tlsService(t, tls.VersionTLS12, tls.VersionTLS13)
		got := Run(context.Background(), tlsClaim("tls1.0", addr), authDeps())
		expect(t, got, Refuted, ReasonTLSRefused)
		if len(got.Trials) != 2 || got.Trials[1].Role != "baseline" || !strings.Contains(got.Detail, "TLS 1.3") {
			t.Errorf("trials %s, detail %q", trialDump(got), got.Detail)
		}
		// TLS 1.1 is refused where only 1.0 is left on.
		only10 := tlsService(t, tls.VersionTLS10, tls.VersionTLS10)
		expect(t, Run(context.Background(), tlsClaim("tls1.1", only10), authDeps()), Refuted, ReasonTLSRefused)
		expect(t, Run(context.Background(), tlsClaim("tls1.0", only10), authDeps()), Proven, ReasonTLSAccepted)
	})

	t.Run("a service that does not speak TLS decides nothing", func(t *testing.T) {
		addr := serve(t, func(conn net.Conn) { fmt.Fprint(conn, "220 mail.example.com ESMTP\r\n") })
		expect(t, Run(context.Background(), tlsClaim("tls1.0", addr), authDeps()), Unverifiable, ReasonTargetUnreachable)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		dead := ln.Addr().String()
		ln.Close()
		expect(t, Run(context.Background(), tlsClaim("tls1.0", dead), authDeps()), Unverifiable, ReasonTargetUnreachable)

		deps := authDeps()
		deps.GateAddr = func(context.Context, string, int) error { return errors.New("blocked") }
		expect(t, Run(context.Background(), tlsClaim("tls1.0", addr), deps), Unverifiable, ReasonOutOfScope)
		deps = authDeps()
		deps.Dial = nil
		expect(t, Run(context.Background(), tlsClaim("tls1.0", addr), deps), Unverifiable, ReasonAuthNoDialer)
	})

	for name, claim := range map[string]Claim{
		"a current version":   tlsClaim("tls1.2", "192.0.2.10"),
		"an unknown version":  tlsClaim("ssl3", "192.0.2.10"),
		"no version":          tlsClaim("", "192.0.2.10"),
		"no target":           tlsClaim("tls1.0", ""),
		"an injected payload": {Class: "deprecated_tls", Oracle: OracleTLSHandshake, Protocol: "tls1.0", Target: "192.0.2.10", Inject: &Inject{Find: "x"}},
		"a version elsewhere": {Class: "dns_zone_transfer", Oracle: OracleZoneTransfer, Zone: "example.com", Target: "192.0.2.53", Protocol: "tls1.0"},
	} {
		var ce *ClaimError
		if err := claim.Validate(); !errors.As(err, &ce) || ce.Code != ReasonInvalidClaim {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if TLSProtocolName(tls.VersionTLS11) != "tls1.1" || TLSProtocolName(tls.VersionTLS12) != "" {
		t.Error("protocol names")
	}
}

func TestSurfaceClaimTemplates(t *testing.T) {
	inject := func(class, oracle, template string) Claim {
		return Claim{Class: class, Oracle: oracle, ProofTrafficID: "1", Inject: &Inject{Find: "x", Template: template}}
	}
	invalid := map[string]Claim{
		"a fixed origin":                  inject("cors_misconfiguration", OracleCORSGrant, "https://attacker.example.org"),
		"an origin with another value":    inject("cors_misconfiguration", OracleCORSGrant, "https://${REDIRECT_HOST}"),
		"an alias with text around it":    inject("graphql_introspection", OracleSchemaIntrospection, "a${NONCE}"),
		"a prefix with text around it":    inject("public_bucket_listing", OracleBucketListing, "logs/${NONCE}"),
		"a prefix without a placeholder":  inject("public_bucket_listing", OracleBucketListing, "logs"),
		"a zone transfer for a CORS flaw": {Class: "cors_misconfiguration", Oracle: OracleZoneTransfer, Zone: "example.com", Target: "192.0.2.53"},
	}
	for name, claim := range invalid {
		var ce *ClaimError
		if err := claim.Validate(); !errors.As(err, &ce) {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, claim := range map[string]Claim{
		"a random host":   inject("cors_misconfiguration", OracleCORSGrant, "https://${ORIGIN_HOST}"),
		"a random label":  inject("cors_misconfiguration", OracleCORSGrant, "https://${NONCE}app.example.com"),
		"the null origin": inject("cors_misconfiguration", OracleCORSGrant, "null"),
		"an alias":        inject("graphql_introspection", OracleSchemaIntrospection, "${NONCE}"),
		"a prefix":        inject("public_bucket_listing", OracleBucketListing, "${NONCE}"),
	} {
		if err := claim.Validate(); err != nil {
			t.Errorf("%s was rejected: %v", name, err)
		}
	}
	for class, cwe := range map[string]string{
		"cors_misconfiguration": "CWE-942", "graphql_introspection": "CWE-200", "public_bucket_listing": "CWE-548",
		"dns_zone_transfer": "CWE-200", "deprecated_tls": "CWE-326",
	} {
		if CWE(class) != cwe || len(OraclesFor(class)) != 1 || CallbackCapable(class) {
			t.Errorf("class %s: CWE %q, oracles %v", class, CWE(class), OraclesFor(class))
		}
	}
}
