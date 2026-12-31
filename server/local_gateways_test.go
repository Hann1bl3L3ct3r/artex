package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDefaultLocalGatewayPresetsAreLoopbackOnly(t *testing.T) {
	for _, g := range defaultLocalGatewayPresets {
		if !strings.HasPrefix(g.BaseURL, "http://127.0.0.1:") {
			t.Errorf("preset %s has non-loopback base URL: %s", g.ID, g.BaseURL)
		}
		if !strings.HasPrefix(g.ProbeURL, "http://127.0.0.1:") {
			t.Errorf("preset %s has non-loopback probe URL: %s", g.ID, g.ProbeURL)
		}
	}
}

func TestProbeLocalGatewaysTreats200And401AsReachable(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authSrv.Close()

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()

	got := probeLocalGateways(context.Background(), []LocalGatewayPreset{
		{ID: "ok", ProbeURL: okSrv.URL},
		{ID: "auth", ProbeURL: authSrv.URL},
		{ID: "err", ProbeURL: errSrv.URL},
	}, okSrv.Client())

	if !got[0].Reachable || got[0].ProbeStatus != 200 {
		t.Fatalf("expected 200 server reachable, got %+v", got[0])
	}
	if !got[1].Reachable || got[1].ProbeStatus != 401 {
		t.Fatalf("expected 401 server reachable, got %+v", got[1])
	}
	if got[2].Reachable || got[2].ProbeStatus != 500 {
		t.Fatalf("expected 500 server unreachable, got %+v", got[2])
	}
}
