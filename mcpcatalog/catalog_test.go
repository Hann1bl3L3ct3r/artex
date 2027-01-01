package mcpcatalog

import (
	"sort"
	"strings"
	"testing"
)

func TestTheCatalogueFollowsItsRules(t *testing.T) {
	for _, problem := range Check(Entries()) {
		t.Error(problem)
	}
}

// The seven programs the review of the toolkit settled on, plus sliver, added
// for authorized command and control; and no entry that was left out on purpose.
func TestTheCatalogueHoldsTheEightPrograms(t *testing.T) {
	var ids []string
	for _, e := range Entries() {
		ids = append(ids, e.ID)
	}
	sort.Strings(ids)
	want := "binary-ninja,burp,frida,ghidra,ida,metasploit,radare2,sliver"
	if got := strings.Join(ids, ","); got != want {
		t.Fatalf("entries = %s, want %s", got, want)
	}
}

func TestAnEntryGivesItsAddressAndToolNames(t *testing.T) {
	burp, ok := Find("burp")
	if !ok {
		t.Fatal("no entry for burp")
	}
	if got := burp.URL("host.docker.internal"); got != "http://host.docker.internal:9876/mcp" {
		t.Fatalf("URL = %s", got)
	}
	if got := burp.URL("::1"); got != "http://[::1]:9876/mcp" {
		t.Fatalf("URL on an IPv6 host = %s", got)
	}
	if got := burp.ToolName("send_http1_request"); got != "mcp__burp__send_http1_request" {
		t.Fatalf("ToolName = %s", got)
	}
	msf, _ := Find("metasploit")
	if got := msf.URL("127.0.0.1"); got != "http://127.0.0.1:8085/sse" || msf.Transport != "sse" {
		t.Fatalf("metasploit: %s over %s", got, msf.Transport)
	}
	if _, ok := Find("neurosploit"); ok {
		t.Fatal("an entry the review left out is in the catalogue")
	}
	if _, ok := Find(""); ok {
		t.Fatal("the empty id found an entry")
	}
}

// What is handed out is a copy: a caller that fills in a token or drops a
// tool does not change the catalogue for the next one.
func TestEntriesAreCopies(t *testing.T) {
	first := Entries()
	for i := range first {
		first[i].Name = "changed"
		first[i].Headers["Authorization"] = "Bearer secret"
		first[i].Notes[0] = "changed"
		if len(first[i].ActTools) > 0 {
			first[i].ActTools[0] = "changed"
		}
	}
	found, _ := Find("radare2")
	found.Headers["Authorization"] = "Bearer secret"
	found.ActTools[0] = "changed"

	for _, problem := range Check(Entries()) {
		t.Errorf("after a caller changed its copy: %s", problem)
	}
	again, _ := Find("radare2")
	if again.Headers["Authorization"] != "Bearer " || again.ActTools[0] != "run_command" || again.Name != "radare2" {
		t.Fatalf("the catalogue was changed through a copy: %+v", again)
	}
	// An entry without headers still gets a map, so that a caller can add one.
	ghidra, _ := Find("ghidra")
	if ghidra.Headers == nil || len(ghidra.Headers) != 0 {
		t.Fatalf("ghidra headers = %#v", ghidra.Headers)
	}
}

// Each rule of Check finds an entry written to break it.
func TestCheckFindsABrokenEntry(t *testing.T) {
	base := func(id string) Entry {
		e, ok := Find(id)
		if !ok {
			t.Fatalf("no entry %s", id)
		}
		return e
	}
	cases := []struct {
		name    string
		from    string
		change  func(*Entry)
		problem string
	}{
		{"an id with a capital", "ghidra", func(e *Entry) { e.ID = "Ghidra" }, "the id must be"},
		{"a name with an underscore", "ghidra", func(e *Entry) { e.Name = "ghidra_mcp" }, "must be one lower-case word"},
		{"the browser's name", "ghidra", func(e *Entry) { e.Name = "browser" }, "belongs to a server this build sets up itself"},
		{"no summary", "ghidra", func(e *Entry) { e.Summary = " " }, "summary is empty"},
		{"a long summary", "ghidra", func(e *Entry) { e.Summary = strings.Repeat("word ", 50) }, "keep it under 200"},
		{"a character outside ASCII", "ghidra", func(e *Entry) { e.Runs = "On the machine \u2014 with Ghidra." }, "printable ASCII"},
		{"a line break", "ghidra", func(e *Entry) { e.Start = "ghidra-mcp --mcp-port 8081 \\\n --mcp-host ADDRESS" }, "printable ASCII"},
		{"no notes", "burp", func(e *Entry) { e.Notes = nil }, "there are no notes"},
		{"a note that is not a sentence", "ghidra", func(e *Entry) { e.Notes = append(e.Notes, "see the README") }, "a note is a sentence"},
		{"a project that is a URL", "ghidra", func(e *Entry) { e.Project = "https://github.com/LaurieWired/GhidraMCP" }, "is not owner/repository"},
		{"no licence", "ghidra", func(e *Entry) { e.License = "" }, "the licence is missing"},
		{"a branch for a commit", "ghidra", func(e *Entry) { e.Reviewed = "main" }, "reviewed must be"},
		{"a stdio entry", "frida", func(e *Entry) { e.Transport = "stdio" }, "is not http or sse"},
		{"a privileged port", "ghidra", func(e *Entry) { e.Port = 80; e.Start = "ghidra-mcp --mcp-host ADDRESS --mcp-port 80" }, "not an unprivileged port"},
		{"a path with a query", "ghidra", func(e *Entry) { e.Path = "/mcp?ext=dbg" }, "must start with a slash and hold no query"},
		{"a command for another port", "ghidra", func(e *Entry) { e.Port = 8082 }, "does not name the port 8082"},
		{"a header on an open server", "ghidra", func(e *Entry) { e.Headers["X-Key"] = "" }, "needs no header"},
		{"an open server that does not say so", "metasploit", func(e *Entry) { e.Notes = e.Notes[1:] }, "must say that the endpoint has no authentication"},
		{"a token in the catalogue", "radare2", func(e *Entry) { e.Headers["Authorization"] = "Bearer REPLACE_ME" }, "with the prefix and no token"},
		{"a bearer entry without the token in its command", "radare2", func(e *Entry) { e.Start = "r2mcp -H ADDRESS:8765" }, "does not show where the token is set"},
		{"a host entry for another port", "burp", func(e *Entry) { e.Headers["Host"] = "127.0.0.1:9877" }, "carries the Host header 127.0.0.1:9876"},
		{"a host entry that hides the open port", "burp", func(e *Entry) { e.Notes = append(e.Notes[:2], e.Notes[3:]...) }, "must say that there is no credential"},
		{"an authentication nobody knows", "ghidra", func(e *Entry) { e.Auth = "oauth" }, "is not known"},
		{"a gateway that is not marked", "frida", func(e *Entry) { e.Gateway = false }, "gateway and the start command disagree"},
		{"a gateway that does not say why", "frida", func(e *Entry) { e.Notes = e.Notes[1:] }, "speaks stdio only"},
		{"a command without the address", "ghidra", func(e *Entry) { e.Start = "ghidra-mcp --transport streamable-http --mcp-port 8081" }, "does not show where the address is set"},
		{"an acting entry without tools", "metasploit", func(e *Entry) { e.ActTools = nil }, "names the tools that do"},
		{"a risk nobody knows", "ghidra", func(e *Entry) { e.Risk = "safe" }, "is not known"},
		{"a tool name in another case", "burp", func(e *Entry) { e.ActTools = append(e.ActTools, "SendHttp1Request") }, "is not a tool name"},
		{"a tool twice", "burp", func(e *Entry) { e.ActTools = append(e.ActTools, "send_to_intruder") }, "is listed twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := base(tc.from)
			if problems := Check([]Entry{e}); len(problems) != 0 {
				t.Fatalf("the entry is broken before the change: %v", problems)
			}
			tc.change(&e)
			got := strings.Join(Check([]Entry{e}), "\n")
			if !strings.Contains(got, tc.problem) {
				t.Fatalf("want a problem with %q, got:\n%s", tc.problem, got)
			}
		})
	}

	// Across entries: an id, a name and a port are each used once.
	a, b := base("ghidra"), base("ida")
	b.ID, b.Name, b.Port = a.ID, a.Name, a.Port
	b.Start = strings.Replace(b.Start, "8745", "8081", 1)
	got := strings.Join(Check([]Entry{a, b}), "\n")
	for _, want := range []string{"the id is used twice", `the name "ghidra" is used twice`, "the port 8081 is the port of ghidra as well"} {
		if !strings.Contains(got, want) {
			t.Errorf("want a problem with %q, got:\n%s", want, got)
		}
	}
}

// An entry that acts says so where the operator reads it, and one whose server
// has no authentication is not reached by a public name.
func TestWhatTheOperatorIsTold(t *testing.T) {
	for _, e := range Entries() {
		text := strings.Join(append([]string{e.RiskNote}, e.Notes...), " ")
		for _, tool := range e.ActTools {
			if e.Risk == RiskActs {
				continue
			}
			// A server that only changes an analysis as it is started names
			// each acting tool in a note, with the flag that brings it. The
			// debugger's tools are named as a group.
			named := strings.Contains(text, tool) || (strings.HasPrefix(tool, "dbg_") && strings.Contains(text, "debugger tools"))
			if !named {
				t.Errorf("%s: %s acts and no note names it", e.ID, tool)
			}
		}
		if e.Risk == RiskActs && !strings.Contains(strings.ToLower(text), "machine") {
			t.Errorf("%s: the notes do not say on which machine its tools act", e.ID)
		}
		if strings.Contains(e.Start, "0.0.0.0") {
			t.Errorf("%s: the start command binds every interface", e.ID)
		}
	}
}
