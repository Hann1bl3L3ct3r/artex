package egress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGovernorOffIsStrictPassthrough(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	g := New(ProfileOff)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := g.Do(context.Background(), srv.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if snap := g.Snapshot(); len(snap.Hosts) != 0 {
		t.Fatalf("ProfileOff should not track host state, got %+v", snap.Hosts)
	}
}

func TestGovernorTracksRequestsAndBackoffOn429(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	g := New(ProfileAggressive)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := g.Do(context.Background(), srv.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	snap := g.Snapshot()
	if len(snap.Hosts) != 1 || snap.Hosts[0].Requests != 1 || snap.Hosts[0].RateLimited != 1 || snap.Hosts[0].BackoffUntil == "" {
		t.Fatalf("expected recorded 429 backoff, got %+v", snap)
	}

	// Context cancellation while waiting in backoff should return immediately.
	cctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	req2, _ := http.NewRequestWithContext(cctx, http.MethodGet, srv.URL, nil)
	if _, err := g.Do(cctx, srv.Client(), req2); err == nil {
		t.Fatal("expected context deadline exceeded during 429 backoff")
	}
}

func TestGovernorProfileValidation(t *testing.T) {
	g := New(ProfileOff)
	if err := g.SetProfile(ProfileBalanced); err != nil {
		t.Fatal(err)
	}
	if g.Profile() != ProfileBalanced {
		t.Fatalf("expected balanced, got %q", g.Profile())
	}
	if err := g.SetProfile("invalid"); err == nil {
		t.Fatal("expected error on invalid profile")
	}
}
