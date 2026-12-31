package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func serverPort(t *testing.T, srv *httptest.Server) (string, int) {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}

func TestProbeLocalRuntimeAcceptsOnlyAModelList(t *testing.T) {
	var sawAuth, sawPath string
	answers := map[string]func(w http.ResponseWriter){
		"list": func(w http.ResponseWriter) {
			fmt.Fprint(w, `{"object":"list","data":[{"id":"llama3.1:8b"},{"id":" qwen2.5-coder "},{"id":"bad\u0007name"},{"id":""}]}`)
		},
		"empty":  func(w http.ResponseWriter) { fmt.Fprint(w, `{"object":"list","data":[]}`) },
		"other":  func(w http.ResponseWriter) { fmt.Fprint(w, `{"status":"ok"}`) },
		"html":   func(w http.ResponseWriter) { fmt.Fprint(w, `<html>router admin</html>`) },
		"denied": func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) },
		"redirect": func(w http.ResponseWriter) {
			w.Header().Set("Location", "/elsewhere/models")
			w.WriteHeader(http.StatusFound)
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth, sawPath = r.Header.Get("Authorization"), r.URL.Path
		if r.URL.Path == "/elsewhere/models" {
			fmt.Fprint(w, `{"data":[{"id":"reached-by-redirect"}]}`)
			return
		}
		kind := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
		if answer, ok := answers[kind]; ok {
			answer(w)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	client := localRuntimeClient()

	models, ok := probeLocalRuntime(context.Background(), client, srv.URL+"/list/v1/")
	if !ok || len(models) != 2 || models[0] != "llama3.1:8b" || models[1] != "qwen2.5-coder" {
		t.Fatalf("model list: %v ok=%v", models, ok)
	}
	if sawAuth != "" || sawPath != "/list/v1/models" {
		t.Fatalf("the probe sent a credential or asked the wrong path: auth=%q path=%q", sawAuth, sawPath)
	}
	if models, ok := probeLocalRuntime(context.Background(), client, srv.URL+"/empty/v1"); !ok || len(models) != 0 {
		t.Fatalf("a runtime with no model loaded: %v ok=%v", models, ok)
	}
	for _, kind := range []string{"other", "html", "denied", "redirect", "missing"} {
		if models, ok := probeLocalRuntime(context.Background(), client, srv.URL+"/"+kind+"/v1"); ok {
			t.Errorf("%s was taken for a model server: %v", kind, models)
		}
	}
}

func TestDetectLocalRuntimesMarksWhatAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		var b strings.Builder
		for i := 0; i < localRuntimeModelCap+5; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"id":"model-%d"}`, i)
		}
		fmt.Fprintf(w, `{"object":"list","data":[%s]}`, b.String())
	}))
	defer srv.Close()
	host, port := serverPort(t, srv)

	// A closed port next to the live one: the first stays a preset on the
	// first host, the second is marked with the host that answered.
	idle := httptest.NewServer(http.NotFoundHandler())
	_, idlePort := serverPort(t, idle)
	idle.Close()
	got := detectLocalRuntimes(context.Background(), localRuntimeClient(), []string{"127.0.0.2", host}, []localRuntime{
		{ID: "idle", Name: "Idle", port: idlePort, path: "/v1"},
		{ID: "live", Name: "Live", port: port, path: "/v1"},
	})
	if len(got) != 2 {
		t.Fatalf("entries: %+v", got)
	}
	if rt := got[0]; rt.Detected || rt.Format != "openai" || rt.BaseURL != "http://"+net.JoinHostPort("127.0.0.2", strconv.Itoa(idlePort))+"/v1" {
		t.Errorf("idle entry: %+v", rt)
	}
	live := "http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/v1"
	if rt := got[1]; !rt.Detected || rt.BaseURL != live || rt.ModelCount != localRuntimeModelCap+5 || len(rt.Models) != localRuntimeModelCap {
		t.Errorf("live entry: %+v", rt)
	}
}

func TestLocalRuntimeCatalogIsLoopbackPresets(t *testing.T) {
	ids := map[string]bool{}
	for _, rt := range localRuntimeCatalog() {
		if rt.ID == "" || rt.Name == "" || ids[rt.ID] || rt.port < 1024 || rt.port > 65535 || !strings.HasPrefix(rt.path, "/") {
			t.Errorf("entry %+v: empty, repeated or out of range", rt)
		}
		ids[rt.ID] = true
	}
}

func TestLocalRuntimeHostsAddsTheDockerHostOnlyWhenPrivate(t *testing.T) {
	cases := []struct {
		name  string
		addrs []string
		err   error
		want  int
	}{
		{"does not resolve", nil, errors.New("no such host"), 1},
		{"docker bridge", []string{"192.168.65.254"}, nil, 2},
		{"loopback", []string{"127.0.0.1"}, nil, 2},
		{"public address", []string{"203.0.113.7"}, nil, 1},
		{"not an address", []string{"example.com"}, nil, 1},
	}
	for _, tc := range cases {
		lookup := func(context.Context, string) ([]string, error) { return tc.addrs, tc.err }
		got := localRuntimeHosts(context.Background(), lookup)
		if len(got) != tc.want || got[0] != "127.0.0.1" {
			t.Errorf("%s: hosts %v, want %d", tc.name, got, tc.want)
		}
	}
}

func TestCleanModelID(t *testing.T) {
	for in, want := range map[string]string{
		"llama3.1:8b":            "llama3.1:8b",
		"  spaced  ":             "spaced",
		"":                       "",
		"line\nbreak":            "",
		strings.Repeat("a", 129): "",
		"org/model-name_v2.gguf": "org/model-name_v2.gguf",
	} {
		if got := cleanModelID(in); got != want {
			t.Errorf("cleanModelID(%q) = %q, want %q", in, got, want)
		}
	}
}
