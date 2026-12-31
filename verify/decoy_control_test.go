package verify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/decoy"
)

// emulator answers like a honeypot that imitates a vulnerable application:
// it does not look at which parameter a payload is in. It evaluates an
// expression and hands out the password file wherever in the query the
// payload sits.
func emulator() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := url.QueryUnescape(r.URL.RawQuery)
		if strings.Contains(query, "etc/passwd") {
			fmt.Fprint(w, passwdFile)
			return
		}
		fmt.Fprintf(w, "<html><body>Hello %s</body></html>", evaluate(query))
	}))
}

func controlTrial(r Result) *Trial {
	for i := range r.Trials {
		if r.Trials[i].Role == roleDecoyControl {
			return &r.Trials[i]
		}
	}
	return nil
}

func withControl(f *fixture) Deps {
	deps := f.deps
	deps.DecoyControl = true
	return deps
}

func TestDecoyControlLeavesARealApplicationAlone(t *testing.T) {
	srv := sstiServer(evaluate)
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "10-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D&lang=en", nil, ""))

	got := Run(context.Background(), markerClaim("10-0001"), withControl(f))
	expect(t, got, Proven, ReasonMarkerComputed)
	trial := controlTrial(got)
	if got.Decoy == nil || got.Decoy.Fired || trial == nil || trial.Outcome != TrialPass {
		t.Fatalf("the control did not pass on a real application: %+v\n%s", got.Decoy, trialDump(got))
	}
	if len(got.Sent) != 4 {
		t.Fatalf("%d requests sent, want the 3 trials and 1 control", len(got.Sent))
	}
	if got.Decoy.Kind != decoy.ControlComputed || got.Decoy.Parameter == "" || got.Decoy.Host != "127.0.0.1" || got.Decoy.Port == 0 {
		t.Fatalf("the control is not described: %+v", got.Decoy)
	}
	if len(got.Decoy.Signals("ssti")) != 0 || len(got.Assumptions) != 0 {
		t.Fatalf("a control that passed left a signal or an assumption: %v / %v", got.Decoy.Signals("ssti"), got.Assumptions)
	}
	// The request moved the payload: the old place holds a harmless value and
	// the payload is the value of the new parameter.
	sent := got.Sent[len(got.Sent)-1].Request.Target
	if !strings.Contains(sent, "&"+got.Decoy.Parameter+"=%7B%7B") || strings.Contains(sent, "name=%7B%7B") || !strings.Contains(sent, "&lang=en&") {
		t.Fatalf("the control request is not the payload moved to a new parameter: %s", sent)
	}
}

func TestDecoyControlFiresOnAnEmulator(t *testing.T) {
	srv := emulator()
	defer srv.Close()

	t.Run("computed marker", func(t *testing.T) {
		f := newFixture()
		f.add(capture(t, srv, "10-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
		got := Run(context.Background(), markerClaim("10-0001"), withControl(f))
		// The proof stands: the verifier cannot tell an emulator from an
		// application that evaluates its whole request. It says what it saw.
		expect(t, got, Proven, ReasonMarkerComputed)
		trial := controlTrial(got)
		if got.Decoy == nil || !got.Decoy.Fired || trial == nil || trial.Outcome != TrialInfo {
			t.Fatalf("the control did not fire on an emulator: %+v\n%s", got.Decoy, trialDump(got))
		}
		if len(got.Assumptions) != 1 || !strings.Contains(got.Assumptions[0], "emulation") {
			t.Fatalf("the assumption the proof now rests on is missing: %v", got.Assumptions)
		}
		signals := got.Decoy.Signals("ssti")
		if len(signals) != 1 || signals[0].ID != "control.computed" || signals[0].Family != decoy.FamilyControl {
			t.Fatalf("signals %+v", signals)
		}
	})

	t.Run("returned resource", func(t *testing.T) {
		f := newFixture()
		f.add(capture(t, srv, "c-1", "GET", "/download?file=..%2F..%2F..%2Fetc%2Fpasswd", nil, ""))
		got := Run(context.Background(), contentClaim("c-1"), withControl(f))
		expect(t, got, Proven, ReasonResourceReturned)
		if got.Decoy == nil || !got.Decoy.Fired || got.Decoy.Kind != decoy.ControlResource {
			t.Fatalf("the control did not fire: %+v\n%s", got.Decoy, trialDump(got))
		}
		if len(got.Assumptions) != 2 {
			t.Fatalf("assumptions %v, want the oracle's own and the control's", got.Assumptions)
		}
		if signals := got.Decoy.Signals("path_traversal"); len(signals) != 1 || signals[0].ID != "control.resource" {
			t.Fatalf("signals %+v", signals)
		}
	})
}

func TestDecoyControlOnARealFileRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Query().Get("file"), "etc/passwd") {
			fmt.Fprint(w, passwdFile)
			return
		}
		http.Error(w, "file not found", http.StatusNotFound)
	}))
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "c-1", "GET", "/download?file=..%2F..%2F..%2Fetc%2Fpasswd", nil, ""))
	got := Run(context.Background(), contentClaim("c-1"), withControl(f))
	expect(t, got, Proven, ReasonResourceReturned)
	if got.Decoy == nil || got.Decoy.Fired || len(got.Assumptions) != 1 {
		t.Fatalf("a real file read tripped the control: %+v %v\n%s", got.Decoy, got.Assumptions, trialDump(got))
	}
}

func TestDecoyControlIsOffUnlessAsked(t *testing.T) {
	srv := emulator()
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "10-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
	got := Run(context.Background(), markerClaim("10-0001"), f.deps)
	expect(t, got, Proven, ReasonMarkerComputed)
	if got.Decoy != nil || controlTrial(got) != nil || len(got.Sent) != 3 {
		t.Fatalf("a control ran without being asked for: %+v\n%s", got.Decoy, trialDump(got))
	}
}

func TestDecoyControlIsSkippedWhereItCannotBeSentSafely(t *testing.T) {
	t.Run("the payload is not in the query string", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "Hello %s", evaluate(r.Header.Get("X-Name")))
		}))
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "10-0001", "GET", "/hello?lang=en", []HeaderField{{Name: "X-Name", Value: "{{7*7}}"}}, ""))
		claim := markerClaim("10-0001")
		claim.Inject = &Inject{Find: "{{7*7}}", Template: "{{${A}*${B}}}"}
		got := Run(context.Background(), claim, withControl(f))
		expect(t, got, Proven, ReasonMarkerComputed)
		if got.Decoy != nil || controlTrial(got) != nil {
			t.Fatalf("a control ran for a payload in a header: %s", trialDump(got))
		}
	})

	t.Run("the request changes state", func(t *testing.T) {
		srv := emulator()
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "10-0001", "POST", "/hello?name=%7B%7B7*7%7D%7D", nil, "x=1"))
		claim := markerClaim("10-0001")
		claim.ReplaySafe = true
		got := Run(context.Background(), claim, withControl(f))
		expect(t, got, Proven, ReasonMarkerComputed)
		if got.Decoy != nil || controlTrial(got) != nil {
			t.Fatalf("a control repeated a POST: %s", trialDump(got))
		}
	})

	t.Run("the request budget is spent", func(t *testing.T) {
		srv := emulator()
		defer srv.Close()
		f := newFixture()
		f.add(capture(t, srv, "10-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
		deps := withControl(f)
		deps.MaxRequests = 3
		got := Run(context.Background(), markerClaim("10-0001"), deps)
		expect(t, got, Proven, ReasonMarkerComputed)
		if got.Decoy != nil || len(got.Sent) != 3 {
			t.Fatalf("the control took a request the budget did not have: %s", trialDump(got))
		}
	})
}

func TestDecoyControlAnsweredByAFirewallSaysNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Query().Get("name"), "{{") {
			// The firewall lets the known parameter through and blocks the
			// payload in an unknown one.
			w.WriteHeader(http.StatusNotAcceptable)
			fmt.Fprint(w, modSecurityPage)
			return
		}
		fmt.Fprintf(w, "Hello %s", evaluate(r.URL.Query().Get("name")))
	}))
	defer srv.Close()
	f := newFixture()
	f.add(capture(t, srv, "10-0001", "GET", "/hello?name=%7B%7B7*7%7D%7D", nil, ""))
	got := Run(context.Background(), markerClaim("10-0001"), withControl(f))
	// A computed marker is not something a firewall produces, so the proof
	// stays; the control it answered is not counted either way.
	expect(t, got, Proven, ReasonMarkerComputed)
	trial := controlTrial(got)
	if got.Decoy != nil || trial == nil || trial.Firewall == "" || !strings.Contains(trial.Note, "firewall") {
		t.Fatalf("a firewall's answer to the control was read as the application's: %+v\n%s", got.Decoy, trialDump(got))
	}
}

func TestDisplace(t *testing.T) {
	base := &Request{Method: "GET", Scheme: "http", Authority: "shop.example.com", Target: "/search?q=PAYLOAD&page=2"}
	moved, ok := base.Displace("PAYLOAD", "harmless", "zz9", "PAYLOAD")
	if !ok || moved.Target != "/search?q=harmless&page=2&zz9=PAYLOAD" {
		t.Fatalf("Displace = %v, %v", moved, ok)
	}
	if base.Target != "/search?q=PAYLOAD&page=2" {
		t.Fatalf("the original request changed: %s", base.Target)
	}
	if moved.Authority != base.Authority || moved.Scheme != base.Scheme {
		t.Fatalf("the destination changed: %s://%s", moved.Scheme, moved.Authority)
	}
	for _, c := range []struct {
		name string
		req  *Request
	}{
		{"payload in the path", &Request{Method: "GET", Target: "/files/PAYLOAD?x=1"}},
		{"no query string", &Request{Method: "GET", Target: "/files/PAYLOAD"}},
		{"payload in the body", &Request{Method: "POST", Target: "/search?x=1", Body: []byte("q=PAYLOAD")}},
		{"payload in a header", &Request{Method: "GET", Target: "/search?x=1", Header: []HeaderField{{Name: "X-Q", Value: "PAYLOAD"}}}},
		{"payload twice", &Request{Method: "GET", Target: "/search?q=PAYLOAD&r=PAYLOAD"}},
		{"payload absent", &Request{Method: "GET", Target: "/search?q=other"}},
	} {
		if moved, ok := c.req.Displace("PAYLOAD", "harmless", "zz9", "PAYLOAD"); ok {
			t.Errorf("%s: moved to %s", c.name, moved.Target)
		}
	}
	// A payload that would break the request line is not moved.
	for _, payload := range []string{"a b", "a\r\nX: y", "a#b"} {
		if moved, ok := base.Displace("PAYLOAD", "harmless", "zz9", payload); ok {
			t.Errorf("payload %q was moved: %s", payload, moved.Target)
		}
	}
	if _, ok := base.Displace("PAYLOAD", "harmless", "", "PAYLOAD"); ok {
		t.Error("a control with no parameter name was built")
	}
}
