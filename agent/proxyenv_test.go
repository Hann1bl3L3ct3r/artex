package agent

import (
	"path/filepath"
	"strings"
	"testing"
)

// NetExec's state goes under the run directory, by absolute path, whether or
// not a proxy is configured; with no run directory nothing is added.
func TestBashEnvPointsNetExecAtTheRunDirectory(t *testing.T) {
	if env := bashEnv("", "", ""); env != nil {
		t.Fatalf("bashEnv with no proxy and no run directory = %v, want nil", env)
	}
	runDir := filepath.Join("data", "tasks", "7", "i3")
	abs, err := filepath.Abs(runDir)
	if err != nil {
		t.Fatal(err)
	}
	want := "NXC_PATH=" + filepath.Join(abs, ".nxc")

	env := bashEnv("", "", runDir)
	if len(env) != 1 || env[0] != want {
		t.Errorf("no proxy: env = %v, want [%s]", env, want)
	}
	env = bashEnv("http://127.0.0.1:8788", "/data/ca.pem", runDir)
	if env[len(env)-1] != want {
		t.Errorf("with proxy: last entry = %q, want %q", env[len(env)-1], want)
	}
	if !strings.HasPrefix(env[0], "HTTP_PROXY=") {
		t.Errorf("with proxy: the proxy settings are gone: %v", env)
	}
	// Two runs of one task do not share a directory.
	other := bashEnv("", "", filepath.Join("data", "tasks", "7", "i4"))
	if other[0] == want {
		t.Errorf("two run directories gave the same NXC_PATH %q", want)
	}
}

func TestProxyEnvEmptyIsNil(t *testing.T) {
	if env := proxyEnv("", ""); env != nil {
		t.Fatalf("proxyEnv(\"\", \"\") = %v, want nil (direct)", env)
	}
}

func TestProxyEnvSetsAllProxyForSocks5(t *testing.T) {
	// Capture-off egress path: a socks5 proxy, no MITM CA. ALL_PROXY must be set
	// (curl reads socks5 only from there), and no CA vars should appear.
	env := proxyEnv("socks5://10.0.0.1:1080", "")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "all_proxy="} {
		if !has(want) {
			t.Errorf("proxyEnv missing %s: %v", want, env)
		}
	}
	if has("SSL_CERT_FILE=") || has("CURL_CA_BUNDLE=") {
		t.Errorf("proxyEnv without CA must not inject CA vars: %v", env)
	}
}

func TestProxyEnvInjectsCAWhenRecording(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8788", "/data/ca.pem")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"SSL_CERT_FILE=", "CURL_CA_BUNDLE=", "REQUESTS_CA_BUNDLE=", "NODE_EXTRA_CA_CERTS="} {
		if !has(want) {
			t.Errorf("proxyEnv with CA missing %s: %v", want, env)
		}
	}
}
