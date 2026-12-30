package server

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verify"
)

// browserTestEnv gates the tests that start a real browser. They need node,
// the playwright module (NODE_PATH) and a Chromium binary, which the runtime
// image has and a bare test host usually does not.
const browserTestEnv = "ARTEX_TEST_BROWSER"

func needBrowser(t *testing.T) {
	t.Helper()
	if os.Getenv(browserTestEnv) != "1" {
		t.Skipf("set %s=1 on a host with node, the playwright module and Chromium to run this", browserTestEnv)
	}
	t.Setenv(repeaterAllowLocalEnv, "1")
}

// browserSite is a small site with the behaviours the oracle has to tell
// apart. It is addressed as localhost, so that a second server on 127.0.0.1
// is another host to the gate.
func browserSite(t *testing.T) (base string, hits *atomic.Int64) {
	t.Helper()
	hits = &atomic.Int64{}
	page := func(w http.ResponseWriter, inner string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><body><h1>Search</h1><div>%s</div></body></html>", inner)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) { page(w, r.URL.Query().Get("q")) })
	mux.HandleFunc("/escaped", func(w http.ResponseWriter, r *http.Request) { page(w, html.EscapeString(r.URL.Query().Get("q"))) })
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			page(w, "send a POST")
			return
		}
		page(w, r.PostFormValue("q"))
	})
	mux.HandleFunc("/private", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value != "s3ss10n" {
			http.Error(w, "sign in first", http.StatusForbidden)
			return
		}
		page(w, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/hash", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<div id="out"></div><script>document.getElementById("out").innerHTML = decodeURIComponent(location.hash.slice(1));</script>`)
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), hits
}

func browserRequest(t *testing.T, method, rawURL, body string, header ...verify.HeaderField) *verify.Request {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return &verify.Request{Method: method, Scheme: u.Scheme, Authority: u.Host, HostLine: u.Host, Target: u.RequestURI(), Header: header, Body: []byte(body)}
}

func calledFrom(res verify.VisitResult) []string {
	var origins []string
	for _, call := range res.Calls {
		u, err := url.Parse(call.FrameURL)
		if err != nil {
			origins = append(origins, call.FrameURL)
			continue
		}
		origins = append(origins, u.Scheme+"://"+u.Host)
	}
	return origins
}

func TestHeadlessBrowserObservesScriptExecution(t *testing.T) {
	needBrowser(t)
	base, _ := browserSite(t)
	const fn = "vq7h2k9m4x1c8b5n3"
	browser := &headlessBrowser{live: func() bool { return true }}
	visit := func(req *verify.Request, fragment string) verify.VisitResult {
		t.Helper()
		res, err := browser.Visit(t.Context(), verify.Visit{Request: req, Fragment: fragment, Function: fn})
		if err != nil {
			t.Fatalf("visit %s: %v", req.URL(), err)
		}
		return res
	}
	payload := url.QueryEscape("<img src=x onerror=" + fn + "()>")

	// A payload the page puts into its markup runs, in the page's origin.
	res := visit(browserRequest(t, "GET", base+"/reflect?q="+payload, ""), "")
	if got := calledFrom(res); len(got) == 0 || got[0] != base || res.Status != 200 || !strings.Contains(string(res.Body), "onerror="+fn) {
		t.Fatalf("reflected payload: calls %v, status %d, nav error %q", got, res.Status, res.NavError)
	}
	// The same payload, escaped by the page, is text.
	res = visit(browserRequest(t, "GET", base+"/escaped?q="+payload, ""), "")
	if len(res.Calls) != 0 || res.Status != 200 {
		t.Fatalf("escaped payload: calls %v, status %d", calledFrom(res), res.Status)
	}
	// The recorded method and body are what the browser sends.
	res = visit(browserRequest(t, "POST", base+"/post", "q="+payload,
		verify.HeaderField{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}), "")
	if got := calledFrom(res); len(got) == 0 || got[0] != base {
		t.Fatalf("payload in a POST body: calls %v, status %d, body %q", got, res.Status, res.Body)
	}
	// The recorded session goes with the request.
	res = visit(browserRequest(t, "GET", base+"/private?q="+payload, "", verify.HeaderField{Name: "Cookie", Value: "sid=s3ss10n; theme=dark"}), "")
	if got := calledFrom(res); len(got) == 0 || got[0] != base || res.Status != 200 {
		t.Fatalf("payload behind a session: calls %v, status %d", got, res.Status)
	}
	// A payload that only the page's own script reads, from the fragment.
	res = visit(browserRequest(t, "GET", base+"/hash", ""), url.PathEscape("<img src=x onerror="+fn+"()>"))
	if got := calledFrom(res); len(got) == 0 || got[0] != base {
		t.Fatalf("payload in the fragment: calls %v, status %d", got, res.Status)
	}
}

// What the page loads from other hosts is not sent, and a frame from another
// origin that runs the script is reported as that origin.
func TestHeadlessBrowserStaysOnTheTarget(t *testing.T) {
	needBrowser(t)
	base, _ := browserSite(t)
	const fn = "vq7h2k9m4x1c8b5n3"
	var foreignHits atomic.Int64
	// Reached as 127.0.0.1: another host than "localhost" to the gate.
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		foreignHits.Add(1)
		_, _ = io.WriteString(w, "<script>"+fn+"()</script>")
	}))
	defer foreign.Close()
	// Same host as the target, other port: admitted by the gate, but another origin.
	sibling := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<!doctype html><script>"+fn+"()</script>")
	}))
	defer sibling.Close()
	siblingBase := strings.Replace(sibling.URL, "127.0.0.1", "localhost", 1)

	live := atomic.Bool{}
	live.Store(true)
	browser := &headlessBrowser{live: live.Load}
	visit := func(q string) verify.VisitResult {
		t.Helper()
		res, err := browser.Visit(t.Context(), verify.Visit{Request: browserRequest(t, "GET", base+"/reflect?q="+url.QueryEscape(q), ""), Function: fn})
		if err != nil {
			t.Fatalf("visit: %v", err)
		}
		return res
	}

	res := visit(`<img src="` + foreign.URL + `/beacon"><iframe src="` + foreign.URL + `/frame"></iframe><script src="` + foreign.URL + `/x.js"></script>`)
	if foreignHits.Load() != 0 || res.Blocked == 0 {
		t.Fatalf("the browser reached another host: %d hits, %d refusals", foreignHits.Load(), res.Blocked)
	}
	if len(res.Calls) != 0 {
		t.Fatalf("a script from another host ran: %v", calledFrom(res))
	}

	res = visit(`<iframe src="` + siblingBase + `/frame"></iframe>`)
	if got := calledFrom(res); len(got) == 0 || got[0] != siblingBase {
		t.Fatalf("a call from a frame in another origin: %v (want %s)", got, siblingBase)
	}

	// A paused task: the visit sends nothing.
	live.Store(false)
	site, hits := browserSite(t)
	paused, err := browser.Visit(t.Context(), verify.Visit{Request: browserRequest(t, "GET", site+"/reflect?q=x", ""), Function: fn})
	if err != nil {
		t.Fatalf("visit of a paused task: %v", err)
	}
	if hits.Load() != 0 || paused.Status != 0 || paused.NavError == "" {
		t.Fatalf("a paused task's visit reached the target: %d hits, status %d, nav error %q", hits.Load(), paused.Status, paused.NavError)
	}
}

// seedBrowserExchange stores one recorded GET of the browser test site.
func seedBrowserExchange(t *testing.T, s *Server, id, base, target string) {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("<html>recorded</html>")
	if _, err = s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,?,'GET','/',?,200,'text/html',0,?,'')`,
		id, u.Hostname(), base+target, len(body)); err != nil {
		t.Fatal(err)
	}
	reqHead := "GET " + target + " HTTP/1.1\nHost: " + u.Host + "\nUser-Agent: fixture\n"
	if _, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`,
		id, reqHead, "HTTP 200\nContent-Type: text/html\n", []byte{}, body); err != nil {
		t.Fatal(err)
	}
}

func browserClaim(trafficID string) db.FindingClaimInput {
	spec, _ := json.Marshal(map[string]any{
		"class": "xss_reflected", "oracle": verify.OracleBrowserExec, "proof_traffic_id": trafficID,
		"inject": map[string]string{"find": "alert(1)", "template": "${XSS_FN}()"},
	})
	return db.FindingClaimInput{Class: "xss_reflected", Oracle: verify.OracleBrowserExec, Spec: spec, Origin: db.ProofOriginSubmitProof}
}

// The whole path with a real browser: a claim, the stored request, a verdict.
func TestBrowserExecClaimEndToEnd(t *testing.T) {
	needBrowser(t)
	s, taskID, findingID, _ := proofServer(t)
	base, _ := browserSite(t)
	const recorded = "%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"

	seedBrowserExchange(t, s, "bx-1", base, "/escaped?q="+recorded)
	out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, browserClaim("bx-1"))
	if err != nil {
		t.Fatal(err)
	}
	if out.State != db.ProofRefuted || out.Reason != verify.ReasonScriptNotExecuted {
		t.Fatalf("an escaped payload: %+v", out)
	}

	seedBrowserExchange(t, s, "bx-2", base, "/reflect?q="+recorded)
	out, err = s.findingProofs().Submit(t.Context(), taskID, findingID, browserClaim("bx-2"))
	if err != nil {
		t.Fatal(err)
	}
	if out.State != db.ProofProven || out.Level != verify.LevelReplayed || out.Reason != verify.ReasonScriptExecuted {
		t.Fatalf("a payload that runs: %+v", out)
	}
}
