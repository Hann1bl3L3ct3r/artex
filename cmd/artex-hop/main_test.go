package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/hop"
	"github.com/Autumn-27/artex/hoplink"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func runHop(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// addressIn returns the address a run of -init printed.
func addressIn(t *testing.T, stdout string) string {
	t.Helper()
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "https://") {
			return strings.TrimSpace(line)
		}
	}
	t.Fatalf("no address in the output: %q", stdout)
	return ""
}

func TestInitPrintsTheAddressOnce(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")

	code, out, errOut := runHop(t, "-init", "-state", state, "-advertise", "hop.example.net:8443")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	first := addressIn(t, out)
	link, err := hoplink.ParseAddress(first)
	if err != nil || link.Addr() != "hop.example.net:8443" {
		t.Fatalf("the printed address is not a hop's: %q, %v", first, err)
	}
	id, err := hop.Load(state)
	if err != nil || !strings.HasSuffix(first, id.Pin.String()) {
		t.Fatalf("the address does not carry the pin of the identity: %v", err)
	}

	// A second run shows the pin and no token.
	code, out, _ = runHop(t, "-init", "-state", state, "-advertise", "hop.example.net:8443")
	if code != exitOK || strings.Contains(out, "https://") || !strings.Contains(out, id.Pin.String()) {
		t.Fatalf("second -init: exit %d, output %q", code, out)
	}

	// A new token changes the address and keeps the pin.
	code, out, _ = runHop(t, "-init", "-new-token", "-state", state, "-advertise", "hop.example.net:8443")
	second := addressIn(t, out)
	if code != exitOK || second == first || !strings.HasSuffix(second, id.Pin.String()) {
		t.Fatalf("-new-token: exit %d, %q", code, second)
	}
}

func TestUsageErrors(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	if code, _, errOut := runHop(t, "-listen", "127.0.0.1:0"); code != exitUsage || !strings.Contains(errOut, "-state") {
		t.Fatalf("no -state: exit %d, %q", code, errOut)
	}
	if code, _, errOut := runHop(t, "-init", "-state", state); code != exitFailed || !strings.Contains(errOut, "-advertise") {
		t.Fatalf("-init without -advertise: exit %d, %q", code, errOut)
	}
	if code, _, _ := runHop(t, "-init", "-state", state, "-advertise", "hop.example.net"); code != exitFailed {
		t.Fatalf("-advertise without a port: exit %d", code)
	}
	if _, err := os.Stat(state); err == nil {
		t.Fatal("a failed -init left a state directory")
	}
	if code, _, errOut := runHop(t, "-state", state, "-allow", "203.0.113.0/24"); code != exitUsage || !strings.Contains(errOut, "-init") {
		t.Fatalf("serving without an identity: exit %d, %q", code, errOut)
	}
	if code, _, _ := runHop(t, "-init", "-state", state, "-advertise", "hop.example.net:8443"); code != exitOK {
		t.Fatal("-init failed")
	}
	// No scope, no hop.
	if code, _, errOut := runHop(t, "-state", state, "-listen", "127.0.0.1:0"); code != exitUsage || !strings.Contains(errOut, "scope is empty") {
		t.Fatalf("serving without a scope: exit %d, %q", code, errOut)
	}
	if code, _, errOut := runHop(t, "-state", state, "-allow", "0.0.0.0/0"); code != exitUsage || !strings.Contains(errOut, "no scope") {
		t.Fatalf("a scope of everything: exit %d, %q", code, errOut)
	}
	if code, _, _ := runHop(t, "-state", state, "-allow", "203.0.113.0/24", "-new-token"); code != exitUsage {
		t.Fatalf("-new-token without -init: exit %d", code)
	}
	if code, _, _ := runHop(t, "-state", state, "-allow", "203.0.113.0/24", "extra"); code != exitUsage {
		t.Fatalf("a stray argument: exit %d", code)
	}
}

func TestServe(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	code, out, errOut := runHop(t, "-init", "-state", state, "-advertise", "127.0.0.1:1")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	printed := addressIn(t, out)
	scopeFile := filepath.Join(dir, "scope.txt")
	if err := os.WriteFile(scopeFile, []byte("# the engagement\n\n*.example.com\n198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout, stderr buffer
	exited := make(chan int, 1)
	go func() {
		exited <- run(ctx, []string{"-state", state, "-listen", "127.0.0.1:0", "-allow", "203.0.113.0/24", "-allow-file", scopeFile}, &stdout, &stderr)
	}()

	// The first log line says where the hop listens.
	var started struct {
		Listen string   `json:"listen"`
		Pin    string   `json:"pin"`
		Scope  []string `json:"scope"`
		Record string   `json:"record"`
	}
	deadline := time.Now().Add(10 * time.Second)
	for started.Listen == "" {
		select {
		case code := <-exited:
			t.Fatalf("the hop exited with %d: %s", code, stderr.String())
		default:
		}
		if line, _, found := strings.Cut(stderr.String(), "\n"); found {
			if err := json.Unmarshal([]byte(line), &started); err != nil {
				t.Fatalf("the log line is not JSON: %q", line)
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the hop did not start: %s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if strings.Join(started.Scope, " ") != "203.0.113.0/24 *.example.com 198.51.100.0/24" || started.Record != filepath.Join(state, "audit.jsonl") {
		t.Fatalf("started = %+v", started)
	}
	// The token is in no log line.
	token, _, _ := strings.Cut(strings.TrimPrefix(printed, "https://hop:"), "@")
	if token == "" || strings.Contains(stderr.String(), token) || strings.Contains(stdout.String(), token) {
		t.Fatal("the token is in the output of the serving hop")
	}

	// The address printed by -init, at the port the hop listens on, is the hop.
	link, err := hoplink.ParseAddress(strings.Replace(printed, "@127.0.0.1:1/", "@"+started.Listen+"/", 1))
	if err != nil {
		t.Fatal(err)
	}
	st, err := link.Status(context.Background())
	if err != nil || len(st.Scope) != 3 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if _, err := link.Dial(context.Background(), "192.0.2.1:80"); !hoplink.IsRefused(err) {
		t.Fatalf("a destination outside the scope: %v", err)
	}
	record, err := os.ReadFile(started.Record)
	if err != nil || !strings.Contains(string(record), `"event":"refused"`) || !strings.Contains(string(record), `"host":"192.0.2.1"`) {
		t.Fatalf("the record: %q, %v", record, err)
	}

	cancel()
	select {
	case code := <-exited:
		if code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the hop did not stop")
	}
	if _, err := link.Status(context.Background()); err == nil {
		t.Fatal("the hop still answers after it stopped")
	}
}
