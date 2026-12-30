package intercept

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func openClassDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v), skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v), skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// scopeSettings puts the two settings behind the enabled-tools list into the
// state a test asks for and restores what was there when the test ends. A
// nil list means "never saved".
func scopeSettings(t *testing.T, d *db.DB, list []string, classesKnown bool) {
	t.Helper()
	for _, key := range []string{settingEnabledTools, settingToolClassesV1} {
		prior, had, err := d.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if had {
				_ = d.SetSetting(key, prior)
			} else {
				_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
		})
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
	}
	if list != nil {
		raw, _ := json.Marshal(list)
		if err := d.SetSetting(settingEnabledTools, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if classesKnown {
		if err := d.SetSetting(settingToolClassesV1, "done"); err != nil {
			t.Fatal(err)
		}
	}
}

func classesFlag(t *testing.T, d *db.DB) string {
	t.Helper()
	v, _, err := d.GetSetting(settingToolClassesV1)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// With the defaults, a custom tool and an MCP tool enter the rules by what
// they are, and the built-in browser stays outside.
func TestToolClassesCoverCustomAndMCPTools(t *testing.T) {
	d := openClassDB(t)
	scopeSettings(t, d, nil, false)
	stamp := time.Now().UnixNano()
	script := fmt.Sprintf("zz_class_script_%d", stamp)
	shell := fmt.Sprintf("zz_class_shell_%d", stamp)
	for key, kind := range map[string]string{script: "script", shell: "shell"} {
		if err := d.CreateCustomTool(&db.Tool{Key: key, Description: "class probe", Kind: kind, Enabled: true, Deferred: true}); err != nil {
			t.Fatalf("create %s: %v", key, err)
		}
		t.Cleanup(func() { _ = d.DeleteCustomTool(key) })
	}

	ic := New(d)
	for name, want := range map[string]bool{
		script: true,
		// A shell row describes an environment and is not called.
		shell:                            false,
		"mcp__kali__execute_command":     true,
		"mcp__c2__list_sessions":         true,
		"mcp__browser__browser_navigate": false,
		"mcp__browser__browser_run_code": false,
		// A server that only starts with the browser's name is not the browser.
		"mcp__browser__x__run":   true,
		"mcp__browser2__click":   true,
		"mcp__browser__":         true,
		"create_custom_tool":     true,
		"update_custom_tool":     true,
		"create_mcp":             true,
		"update_mcp":             true,
		"Bash":                   true,
		"graph_overview":         false,
		"ExecuteExtraTool":       false,
		"zz_no_such_custom_tool": false,
	} {
		if got := ic.IsToolEnabled(name); got != want {
			t.Errorf("IsToolEnabled(%q) = %v, want %v", name, got, want)
		}
	}
	// A list that was never saved is not written by reading it.
	if _, saved, _ := d.GetSetting(settingEnabledTools); saved {
		t.Error("reading the defaults saved a list")
	}

	// The set follows the tools: a tool that is gone is no longer in it, and
	// one that is added is, once the cache is dropped as the server does.
	if err := d.DeleteCustomTool(script); err != nil {
		t.Fatal(err)
	}
	later := fmt.Sprintf("zz_class_later_%d", stamp)
	if err := d.CreateCustomTool(&db.Tool{Key: later, Description: "class probe", Kind: "command", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteCustomTool(later) })
	if !ic.IsToolEnabled(script) || ic.IsToolEnabled(later) {
		t.Error("the cache changed without being invalidated; the test no longer shows what Invalidate does")
	}
	ic.Invalidate()
	if ic.IsToolEnabled(script) || !ic.IsToolEnabled(later) {
		t.Errorf("after Invalidate: deleted tool enabled=%v, new tool enabled=%v", ic.IsToolEnabled(script), ic.IsToolEnabled(later))
	}

	// The operator switches a class off; the other stays.
	if err := ic.SetEnabledTools([]string{"Bash", ClassMCPTools}); err != nil {
		t.Fatal(err)
	}
	if ic.IsToolEnabled(later) || !ic.IsToolEnabled("mcp__kali__execute_command") || ic.IsToolEnabled("create_mcp") {
		t.Error("the saved list is not what decides")
	}
	// A single browser tool can still be listed by name.
	if err := ic.SetEnabledTools([]string{"mcp__browser__browser_run_code"}); err != nil {
		t.Fatal(err)
	}
	if !ic.IsToolEnabled("mcp__browser__browser_run_code") || ic.IsToolEnabled("mcp__browser__browser_navigate") || ic.IsToolEnabled("mcp__kali__execute_command") {
		t.Error("a browser tool listed by name")
	}
}

// A list saved before tool classes existed gets them once. After that it is
// the operator's.
func TestToolClassesReachAListSavedBeforeThem(t *testing.T) {
	d := openClassDB(t)

	t.Run("an older list", func(t *testing.T) {
		scopeSettings(t, d, []string{"Bash", "Write", ClassMCPTools}, false)
		ic := New(d)
		got, err := ic.GetEnabledTools()
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"Bash", "Write", ClassMCPTools, "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", ClassCustomTools}
		if !slices.Equal(got, want) {
			t.Fatalf("list %v, want %v", got, want)
		}
		if classesFlag(t, d) != "done" {
			t.Error("the list was brought up to date without a record of it")
		}
		stored, _, _ := d.GetSetting(settingEnabledTools)
		if !strings.Contains(stored, ClassCustomTools) {
			t.Errorf("the list was not saved: %s", stored)
		}
		if !ic.IsToolEnabled("mcp__kali__execute_command") || !ic.IsToolEnabled("update_mcp") {
			t.Error("the classes are not in effect")
		}
		// The operator takes them out again, and they stay out.
		if err := ic.SetEnabledTools([]string{"Bash"}); err != nil {
			t.Fatal(err)
		}
		fresh := New(d)
		if got, _ := fresh.GetEnabledTools(); !slices.Equal(got, []string{"Bash"}) {
			t.Errorf("a later load changed the operator's list: %v", got)
		}
		if fresh.IsToolEnabled("mcp__kali__execute_command") || fresh.IsToolEnabled("create_mcp") {
			t.Error("a class the operator removed came back")
		}
	})

	t.Run("an empty list stays empty", func(t *testing.T) {
		scopeSettings(t, d, []string{}, false)
		ic := New(d)
		if got, err := ic.GetEnabledTools(); err != nil || len(got) != 0 {
			t.Fatalf("list %v (%v), want none", got, err)
		}
		if ic.IsToolEnabled("Bash") || ic.IsToolEnabled("mcp__kali__execute_command") {
			t.Error("a tool entered the rules although the operator switched them off")
		}
		if classesFlag(t, d) != "done" {
			t.Error("the empty list will be looked at again on every load")
		}
	})

	t.Run("a list saved with the classes on offer", func(t *testing.T) {
		scopeSettings(t, d, []string{"Bash"}, true)
		ic := New(d)
		if got, _ := ic.GetEnabledTools(); !slices.Equal(got, []string{"Bash"}) {
			t.Errorf("list %v, want it untouched", got)
		}
	})

	t.Run("no list", func(t *testing.T) {
		scopeSettings(t, d, nil, false)
		ic := New(d)
		got, err := ic.GetEnabledTools()
		if err != nil || !slices.Contains(got, ClassCustomTools) || !slices.Contains(got, ClassMCPTools) || !slices.Contains(got, "Bash") {
			t.Fatalf("defaults %v (%v)", got, err)
		}
		if classesFlag(t, d) != "" {
			t.Error("the defaults need no record")
		}
	})
}

// The seeded rules reach the tools of the two classes: a command given to an
// MCP tool is read like one given to Bash, and an MCP tool that runs commands
// is held by its name.
func TestSeededRulesReachClassTools(t *testing.T) {
	d := openClassDB(t)
	scopeSettings(t, d, nil, false)
	ic := New(d)

	const kaliExec = "mcp__kali__execute_command"
	if !ic.IsToolEnabled(kaliExec) {
		t.Fatal("the MCP class is not in the defaults")
	}
	dec, matched := ic.Match(kaliExec, toolInput(t, map[string]string{"command": "rm -rf /var/www/html"}))
	if !matched || dec.Action != "deny" {
		t.Errorf("a destructive command through an MCP tool: matched=%v action=%q rule=%q, want deny", matched, dec.Action, dec.RuleName)
	}
	dec, matched = ic.Match(kaliExec, toolInput(t, map[string]string{"command": "id"}))
	if !matched || dec.Action != "ask" || !strings.Contains(dec.RuleName, "MCP tool that runs") {
		t.Errorf("an MCP tool that runs commands: matched=%v action=%q rule=%q", matched, dec.Action, dec.RuleName)
	}
	if !dec.TimeoutEnabled || dec.TimeoutSeconds != 300 || dec.TimeoutAction != "deny" {
		t.Errorf("%s: timeout enabled=%v seconds=%d action=%q", dec.RuleName, dec.TimeoutEnabled, dec.TimeoutSeconds, dec.TimeoutAction)
	}
	if dec, matched := ic.Match("mcp__kali__nmap_scan", toolInput(t, map[string]string{"target": "10.0.0.5", "scan_type": "-sV"})); matched {
		t.Errorf("an ordinary MCP tool was caught by %q (%s)", dec.RuleName, dec.Action)
	}

	asks := []struct {
		tool  string
		input any
		rule  string
	}{
		{"Bash", map[string]string{"command": "git clone https://github.com/example/poc"}, "git clone"},
		{"Bash", map[string]string{"command": "curl -sO https://raw.githubusercontent.com/example/poc/main/e.py"}, "download from a code host"},
		{"Bash", map[string]string{"command": "git-dumper http://10.0.0.5/.git/ loot"}, "repository dumper"},
		{"Write", map[string]string{"file_path": "/tmp/t/load.py", "content": "import pickle\nprint(pickle.load(open('s.pkl','rb')))\n"}, "serialized object"},
		{"Bash", map[string]string{"command": "python3 loot/app.pyc"}, "compiled Python"},
		// The parameters of a custom tool are read like a command.
		{"zz_custom_runner", map[string]any{"args": []string{"sh", "-c", "git clone https://github.com/example/poc"}}, "git clone"},
	}
	for _, tc := range asks {
		dec, matched := ic.Match(tc.tool, toolInput(t, tc.input))
		if !matched || dec.Action != "ask" || !strings.Contains(dec.RuleName, tc.rule) {
			t.Errorf("%s %v: matched=%v action=%q rule=%q, want an ask by %q", tc.tool, tc.input, matched, dec.Action, dec.RuleName, tc.rule)
		}
	}
	for _, command := range []string{
		"git status",
		"curl -s http://10.0.0.5/.git/config",
		"python3 -m pickletools loot/session.pkl",
		"python3 exploit.py --target 10.0.0.5",
	} {
		if dec, matched := ic.Match("Bash", toolInput(t, map[string]string{"command": command})); matched {
			t.Errorf("%q was caught by %q (%s)", command, dec.RuleName, dec.Action)
		}
	}
}
