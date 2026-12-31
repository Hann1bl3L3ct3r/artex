package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpcatalog"
)

func catalogByID(entries []mcpCatalogEntry) map[string]mcpCatalogEntry {
	out := make(map[string]mcpCatalogEntry, len(entries))
	for _, e := range entries {
		out[e.ID] = e
	}
	return out
}

func TestResolveMCPCatalogPicksTheHostThatListens(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	listening := func(_ context.Context, addr string) bool {
		mu.Lock()
		asked[addr]++
		mu.Unlock()
		return addr == "host.docker.internal:9876" || addr == "127.0.0.1:8081" || addr == "host.docker.internal:8081"
	}
	hosts := []string{"127.0.0.1", dockerHostName}
	got := catalogByID(resolveMCPCatalog(context.Background(), hosts, listening, map[string]bool{"burp": true}))
	if len(got) != len(mcpcatalog.Entries()) {
		t.Fatalf("%d entries, want %d", len(got), len(mcpcatalog.Entries()))
	}

	// In a container: Burp runs on the machine around it.
	if e := got["burp"]; e.URL != "http://host.docker.internal:9876/mcp" || !e.Listening || !e.Added {
		t.Fatalf("burp: %s listening=%v added=%v", e.URL, e.Listening, e.Added)
	}
	// A port that is open on this machine is taken first, as a port the
	// operator forwarded here on purpose.
	if e := got["ghidra"]; e.URL != "http://127.0.0.1:8081/mcp" || !e.Listening || e.Added {
		t.Fatalf("ghidra: %s listening=%v added=%v", e.URL, e.Listening, e.Added)
	}
	// Nothing listens: the address is the Docker host's, where the program is.
	if e := got["metasploit"]; e.URL != "http://host.docker.internal:8085/sse" || e.Listening {
		t.Fatalf("metasploit: %s listening=%v", e.URL, e.Listening)
	}
	if asked["127.0.0.1:8085"] != 1 || asked["host.docker.internal:8085"] != 1 {
		t.Fatalf("metasploit was looked for at %v", asked)
	}
	if asked["host.docker.internal:8081"] != 0 {
		t.Fatal("the look went on after an address answered")
	}
	// What the entry carries is passed through untouched.
	if got["burp"].Headers["Host"] != "127.0.0.1:9876" || got["radare2"].Headers["Authorization"] != "Bearer " {
		t.Fatalf("headers were changed: %v %v", got["burp"].Headers, got["radare2"].Headers)
	}

	// The bare binary: one host, and every entry is on it.
	none := func(context.Context, string) bool { return false }
	for _, hosts := range [][]string{{"127.0.0.1"}, nil} {
		for _, e := range resolveMCPCatalog(context.Background(), hosts, none, nil) {
			if e.URL != e.Entry.URL("127.0.0.1") || e.Listening || e.Added {
				t.Fatalf("hosts %v: %s is at %s listening=%v added=%v", hosts, e.ID, e.URL, e.Listening, e.Added)
			}
		}
	}

	// A name is matched without regard to case, as the table's reader would.
	added := catalogByID(resolveMCPCatalog(context.Background(), nil, none, map[string]bool{"ghidra": true}))
	if !added["ghidra"].Added || added["ida"].Added {
		t.Fatalf("added: ghidra=%v ida=%v", added["ghidra"].Added, added["ida"].Added)
	}
}

func TestDialListeningConnectsAndSendsNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan int, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			read <- -1
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		read <- n
	}()
	addr := ln.Addr().String()
	if !dialListening(context.Background(), addr) {
		t.Fatalf("an open port at %s was not seen", addr)
	}
	if n := <-read; n != 0 {
		t.Fatalf("the look sent %d bytes; it must only connect", n)
	}
	ln.Close()
	if dialListening(context.Background(), addr) {
		t.Fatalf("a closed port at %s was reported as listening", addr)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if dialListening(cancelled, addr) {
		t.Fatal("a cancelled request reported a port as listening")
	}
}

// The console reads these names; the entry's own fields sit next to the three
// the server adds.
func TestMCPCatalogEntryJSON(t *testing.T) {
	entries := resolveMCPCatalog(context.Background(), []string{"127.0.0.1"}, func(context.Context, string) bool { return false }, nil)
	raw, err := json.Marshal(map[string]any{"entries": entries})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != len(entries) {
		t.Fatalf("%d entries in JSON", len(out.Entries))
	}
	for _, e := range out.Entries {
		for _, key := range []string{
			"id", "name", "title", "summary", "project", "license", "reviewed", "transport", "port", "path",
			"headers", "auth", "runs", "start", "gateway", "notes", "risk", "risk_note", "act_tools",
			"url", "listening", "added",
		} {
			if _, ok := e[key]; !ok {
				t.Errorf("%v: the field %s is missing", e["id"], key)
			}
		}
		// Lists and maps are never null: the console reads their length.
		for _, key := range []string{"notes", "act_tools"} {
			if _, ok := e[key].([]any); !ok {
				t.Errorf("%v: %s is %T, want a list", e["id"], key, e[key])
			}
		}
		if _, ok := e["headers"].(map[string]any); !ok {
			t.Errorf("%v: headers is %T, want an object", e["id"], e["headers"])
		}
	}
}

// Through the real mux: the catalogue is listed, an entry is marked once a
// server of its name exists, and listing it creates nothing.
func TestMCPCatalogAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) - skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable - skipping")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	get := func(auth bool) (int, []map[string]any) {
		r := httptest.NewRequest(http.MethodGet, "/api/mcp/catalog", nil)
		if auth {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out struct {
			Entries []map[string]any `json:"entries"`
		}
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.Entries
	}
	countServers := func() int {
		servers, err := m.pg.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		return len(servers)
	}

	if code, _ := get(false); code != http.StatusUnauthorized {
		t.Fatalf("without a session the catalogue answered %d, want 401", code)
	}

	m.pg.Exec(`DELETE FROM mcp_servers WHERE name = 'ghidra'`)
	before := countServers()
	code, entries := get(true)
	if code != 200 || len(entries) != len(mcpcatalog.Entries()) {
		t.Fatalf("GET catalog: %d with %d entries", code, len(entries))
	}
	for _, e := range entries {
		if e["id"] == "ghidra" && e["added"] != false {
			t.Fatalf("ghidra is marked as added in a database without it: %v", e["added"])
		}
	}
	if after := countServers(); after != before {
		t.Fatalf("listing the catalogue changed the servers: %d, then %d", before, after)
	}

	// The operator adds it the way the console does: off.
	ghidra, _ := mcpcatalog.Find("ghidra")
	id, err := m.pg.SaveMCP(&db.MCPServer{Name: "Ghidra", Transport: ghidra.Transport, URL: ghidra.URL(dockerHostName), Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.pg.DeleteMCP(id) })
	_, entries = get(true)
	marked := false
	for _, e := range entries {
		if e["id"] == "ghidra" {
			marked = e["added"] == true
		}
	}
	if !marked {
		t.Fatal("ghidra is not marked as added after a server of that name was saved")
	}
	// No agent sees a server nobody made visible.
	agents, err := m.pg.ResourceAgents("mcp", id)
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != 0 {
		t.Fatalf("a new server is visible to %v", agents)
	}
}
