package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/artex/probe"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/verify"
)

// startRecordingProxy gives the fixture a recording proxy that listens, and
// switches capture on, so a request of the server leaves the way it does in
// a running installation.
func startRecordingProxy(t *testing.T, s *Server) {
	t.Helper()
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
	go func() { _ = recording.Start() }()
	deadline := time.Now().Add(15 * time.Second)
	for {
		conn, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the recording proxy did not start listening on %s: %v", addr, derr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The manager closes the store it holds; the one it held is closed here.
	previous := s.m.traffic
	t.Cleanup(func() { _ = previous.Close() })
	s.m.mu.Lock()
	s.m.traffic = recording
	s.m.trafficOn = true
	s.m.mu.Unlock()
}

func claimInput(t *testing.T, claim verify.Claim) db.FindingClaimInput {
	t.Helper()
	spec, err := json.Marshal(claim)
	if err != nil {
		t.Fatal(err)
	}
	return db.FindingClaimInput{Class: claim.Class, Oracle: claim.Oracle, Spec: spec, Origin: db.ProofOriginSubmitProof}
}

func trafficTotal(t *testing.T, s *Server) int {
	t.Helper()
	_, total, err := s.m.traffic.Page(traffic.PageQuery{RespMin: -1, RespMax: -1}, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	return total
}

func TestSurfaceCheckLeavesThroughTheRecordingProxyAndItsClaimIsProven(t *testing.T) {
	// Without the setting each check picks one of several browser identities.
	t.Setenv("ARTEX_HTTP_USER_AGENT", "Mozilla/5.0 (fixture identity)")
	s, taskID, findingID, _ := proofServer(t)
	startRecordingProxy(t, s)

	hits := &atomic.Int64{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, `{"account":7}`)
	}))
	t.Cleanup(target.Close)

	res, err := s.surfaceProbes().Run(t.Context(), taskID, probe.Input{Check: probe.CheckCORS, URL: target.URL + "/api/me"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != probe.VerdictFinding || len(res.Claims) != 2 || len(res.Steps) != 2 {
		b, _ := json.Marshal(res)
		t.Fatalf("result = %s", b)
	}
	// Each request is in the traffic store under the ID the check reports,
	// with this installation's identity.
	for _, step := range res.Steps {
		if step.TrafficID == "" {
			t.Fatalf("step %q has no traffic ID", step.What)
		}
		rec, rerr := (trafficExchanges{store: s.m.traffic}).Recorded(t.Context(), step.TrafficID)
		if rerr != nil {
			t.Fatalf("exchange %s: %v", step.TrafficID, rerr)
		}
		if !strings.Contains(rec.ReqHead, "Origin: ") || !strings.Contains(rec.ReqHead, httpidentity.UserAgent()) || rec.Status != 200 {
			t.Errorf("recorded request of %q: status %d, head %q", step.What, rec.Status, rec.ReqHead)
		}
	}
	if res.Steps[0].TrafficID == res.Steps[1].TrafficID || res.Claims[0].Claim.ProofTrafficID != res.Steps[0].TrafficID {
		t.Errorf("traffic IDs: steps %q %q, claim %q", res.Steps[0].TrafficID, res.Steps[1].TrafficID, res.Claims[0].Claim.ProofTrafficID)
	}

	// The claim goes to the verifier as an agent would pass it on, and the
	// verifier proves it with origins of its own.
	before := hits.Load()
	out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, claimInput(t, res.Claims[0].Claim))
	if err != nil {
		t.Fatal(err)
	}
	if out.State != db.ProofProven || out.Reason != verify.ReasonCORSGrants {
		t.Fatalf("outcome = %+v", out)
	}
	if sent := hits.Load() - before; sent != 2 {
		t.Errorf("the verifier sent %d requests", sent)
	}

	t.Run("a marker nothing carried finds no exchange", func(t *testing.T) {
		probes := s.surfaceProbes()
		if id := probes.trafficID(t.Context(), "zzzzzzzzzzzzzzzz"); id != "" {
			t.Errorf("an unknown marker found %q", id)
		}
		if id := probes.trafficID(t.Context(), "abc"); id != "" {
			t.Errorf("a short marker found %q", id)
		}
		s.m.mu.Lock()
		s.m.trafficOn = false
		s.m.mu.Unlock()
		defer func() {
			s.m.mu.Lock()
			s.m.trafficOn = true
			s.m.mu.Unlock()
		}()
		// With capture off a check still runs; it has no exchange to name,
		// so it has no claim to offer.
		off, err := probes.Run(t.Context(), taskID, probe.Input{Check: probe.CheckCORS, URL: target.URL + "/api/me"})
		if err != nil {
			t.Fatal(err)
		}
		if off.Verdict != probe.VerdictFinding || len(off.Claims) != 0 || off.Steps[0].TrafficID != "" {
			b, _ := json.Marshal(off)
			t.Errorf("capture off: %s", b)
		}
	})

	t.Run("the task's scope rules hold", func(t *testing.T) {
		rule, err := s.m.assets.CreateTaskInterceptRule(taskID, "allow", "exact_domain", "app.example.com", "fixture", true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM task_intercept_rules WHERE id=$1`, rule.ID) })
		before, recorded := hits.Load(), trafficTotal(t, s)
		for _, in := range []probe.Input{
			{Check: probe.CheckCORS, URL: target.URL + "/api/me"},
			{Check: probe.CheckTLS, Host: strings.TrimPrefix(target.URL, "http://")},
			{Check: probe.CheckZoneTransfer, Host: "corp.example.net", NameServer: strings.TrimPrefix(target.URL, "http://")},
		} {
			got, err := s.surfaceProbes().Run(t.Context(), taskID, in)
			if err != nil {
				t.Fatalf("%s: %v", in.Check, err)
			}
			if got.Verdict != probe.VerdictOutOfScope {
				t.Errorf("%s: verdict %s, %s", in.Check, got.Verdict, got.Summary)
			}
		}
		if hits.Load() != before || trafficTotal(t, s) != recorded {
			t.Errorf("%d requests reached the target, %d exchanges were recorded", hits.Load()-before, trafficTotal(t, s)-recorded)
		}
		_, _ = s.m.pg.Exec(`DELETE FROM task_intercept_rules WHERE id=$1`, rule.ID)
	})

	t.Run("outside a task nothing is sent", func(t *testing.T) {
		before := hits.Load()
		var bad *probe.InputError
		if _, err := s.surfaceProbes().Run(t.Context(), 0, probe.Input{Check: probe.CheckCORS, URL: target.URL}); !errors.As(err, &bad) || hits.Load() != before {
			t.Errorf("err = %v, %d requests", err, hits.Load()-before)
		}
	})
}

func TestSurfaceCheckOfTLSGoesAroundTheRecordingProxy(t *testing.T) {
	s, taskID, findingID, _ := proofServer(t)
	startRecordingProxy(t, s)

	service := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13}
	service.Config.ErrorLog = nil
	service.StartTLS()
	t.Cleanup(service.Close)
	addr := strings.TrimPrefix(service.URL, "https://")

	recorded := trafficTotal(t, s)
	res, err := s.surfaceProbes().Run(t.Context(), taskID, probe.Input{Check: probe.CheckTLS, Host: addr})
	if err != nil {
		t.Fatal(err)
	}
	// Through the recording proxy the check would see the proxy's own TLS
	// stack: its certificate and none of the retired versions.
	if res.Verdict != probe.VerdictFinding || len(res.Claims) != 2 || !strings.Contains(res.Summary, "self-signed") {
		b, _ := json.Marshal(res)
		t.Fatalf("result = %s", b)
	}
	if got := trafficTotal(t, s); got != recorded {
		t.Errorf("%d exchanges were recorded for a TLS check", got-recorded)
	}
	out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, claimInput(t, res.Claims[0].Claim))
	if err != nil {
		t.Fatal(err)
	}
	if out.State != db.ProofProven || out.Reason != verify.ReasonTLSAccepted {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestUpstreamProxyIsTheEgressWithoutTheRecording(t *testing.T) {
	s, _, _, _ := proofServer(t)
	startRecordingProxy(t, s)
	if u := s.upstreamProxy(); u != nil {
		t.Fatalf("no proxy is configured, got %s", u)
	}
	if u := s.verifierProxy(); u == nil || u.String() != s.m.traffic.ProxyAddr() {
		t.Fatalf("the verifier's proxy is %v, want the recording proxy", u)
	}
	s.m.mu.Lock()
	s.m.globalProxy = "socks5://127.0.0.1:1080"
	s.m.mu.Unlock()
	u := s.upstreamProxy()
	if u == nil {
		t.Fatal("a configured global proxy was ignored")
	}
	want := "socks5://127.0.0.1:1080"
	if s.m.forwardProxy != nil {
		// The local forwarder follows the global proxy and the proxy pool.
		want = s.m.forwardProxy.Addr()
	}
	if u.String() != want || u.String() == s.m.traffic.ProxyAddr() {
		t.Errorf("upstream proxy = %s, want %s", u, want)
	}
}

func TestSystemResolverDoesNotHideAFailedLookup(t *testing.T) {
	// A resolver that reaches no server fails every lookup; the checks must
	// see that as an error, not as "the name does not exist".
	dead := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("no route to the name server")
	}}
	d := systemResolver{r: dead}
	if _, err := d.Alias(t.Context(), "www.example.com"); err == nil {
		t.Error("Alias hid a failed lookup")
	}
	if ok, err := d.Exists(t.Context(), "www.example.com"); err == nil || ok {
		t.Errorf("Exists = %v, %v", ok, err)
	}
	if _, err := d.NameServers(t.Context(), "example.com"); err == nil {
		t.Error("NameServers hid a failed lookup")
	}
}
