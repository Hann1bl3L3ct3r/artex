package verify

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSenderReadsGzipWhenTheRecordedRequestAskedForCompression(t *testing.T) {
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		fmt.Fprint(zw, "the marker is 1234567890")
		_ = zw.Close()
	}))
	defer srv.Close()

	req, err := ParseRecorded(Recorded{URL: srv.URL + "/", ReqHead: "GET / HTTP/1.1\nAccept-Encoding: gzip, deflate, br, zstd\n"})
	if err != nil {
		t.Fatal(err)
	}
	// Compression disabled on the transport is how the server-side sender runs.
	resp, err := (&HTTPSender{Transport: &http.Transport{DisableCompression: true}}).Send(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if asked != "gzip" {
		t.Fatalf("the replay asked for %q; it must only ask for a coding the verifier can read", asked)
	}
	if string(resp.Body) != "the marker is 1234567890" {
		t.Fatalf("body was not decoded: %q", resp.Body)
	}
}

func TestSenderDoesNotFollowRedirectsOrAddHeaders(t *testing.T) {
	var followed bool
	var userAgent, host string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			followed = true
			return
		}
		userAgent, host = r.Header.Get("User-Agent"), r.Host
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer srv.Close()

	req, err := ParseRecorded(Recorded{URL: srv.URL + "/start", ReqHead: "GET /start HTTP/1.1\nHost: virtual.example.com\nConnection: keep-alive\nContent-Length: 99\n"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&HTTPSender{}).Send(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusFound || followed {
		t.Fatalf("status %d, followed %t", resp.Status, followed)
	}
	if userAgent != "" {
		t.Fatalf("a User-Agent was added to a request recorded without one: %q", userAgent)
	}
	if host != "virtual.example.com" {
		t.Fatalf("the recorded Host header was not replayed: %q", host)
	}
	if !strings.HasPrefix(req.URL(), srv.URL) {
		t.Fatalf("the connection target must stay the recorded authority: %s", req.URL())
	}
}

func TestSenderCapsTheBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("a", 5000))
	}))
	defer srv.Close()
	req, err := ParseRecorded(Recorded{URL: srv.URL + "/", ReqHead: "GET / HTTP/1.1\n"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&HTTPSender{MaxBody: 1000}).Send(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != 1000 || !resp.Truncated {
		t.Fatalf("%d bytes, truncated %t", len(resp.Body), resp.Truncated)
	}
}

func TestRawFormsMatchTheTrafficStore(t *testing.T) {
	req, err := ParseRecorded(Recorded{
		URL:     "https://app.example.com/a?b=1",
		ReqHead: "POST /a?b=1 HTTP/2.0\nHost: app.example.com\nContent-Type: application/json\nContent-Length: 2\n",
		ReqBody: []byte(`{"k":1}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "POST /a?b=1 HTTP/1.1\nHost: app.example.com\nContent-Type: application/json\nContent-Length: 7\n\n{\"k\":1}"
	if got := string(req.Raw()); got != want {
		t.Fatalf("request raw form:\n%s\nwant:\n%s", got, want)
	}
	resp := &Response{Status: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: []byte("ok")}
	if got := string(resp.Raw()); got != "HTTP 200\nContent-Type: text/plain\n\nok" {
		t.Fatalf("response raw form: %q", got)
	}
}
