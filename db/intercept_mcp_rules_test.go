package db

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/mcpcatalog"
)

func TestMCPActRulePatterns(t *testing.T) {
	cases := []struct {
		part      string
		hit, miss []string
	}{
		{
			part: "sends a request from another machine",
			hit: []string{
				"mcp__burp__send_http1_request",
				"mcp__burp__send_http2_request",
				"mcp__burp__send_to_intruder",
				"mcp__burp_pro__send_http1_request",
				"mcp__my__burp__send_http2_request",
			},
			miss: []string{
				"mcp__burp__get_proxy_http_history",
				"mcp__burp__get_proxy_http_history_regex",
				"mcp__burp__create_repeater_tab",
				"mcp__burp__url_encode",
				"mcp__burp__send_http1_request_draft",
				"mcp__mail__send_message",
				"send_http1_request",
				"mcp__send_http1_request",
			},
		},
		{
			part: "drives a process or ends a session",
			hit: []string{
				"mcp__frida__attach_to_process",
				"mcp__frida__create_interactive_session",
				"mcp__frida__resume_process",
				"mcp__ida__dbg_start",
				"mcp__ida__dbg_exit",
				"mcp__ida__dbg_continue",
				"mcp__ida__dbg_step_into",
				"mcp__ida__dbg_step_over",
				"mcp__ida__dbg_write",
				"mcp__radare2__alloc_memory",
				"mcp__radare2__change_memory_protection",
				"mcp__metasploit__terminate_session",
				"mcp__metasploit__stop_job",
			},
			miss: []string{
				// Looking at a process or a debugger changes nothing.
				"mcp__frida__enumerate_processes",
				"mcp__frida__get_process_by_name",
				"mcp__frida__get_session_messages",
				"mcp__ida__dbg_regs",
				"mcp__ida__dbg_read",
				"mcp__ida__dbg_bps",
				"mcp__ida__dbg_add_bp",
				"mcp__ida__dbg_stacktrace",
				"mcp__radare2__dump_registers",
				"mcp__radare2__list_memory_maps",
				"mcp__metasploit__list_active_sessions",
				"mcp__ci__list_jobs",
				"mcp__ci__stop_jobs",
				"terminate_session",
			},
		},
		{
			part: "changes another program's settings",
			hit: []string{
				"mcp__burp__set_project_options",
				"mcp__burp__set_user_options",
				"mcp__burp__set_proxy_intercept_state",
				"mcp__burp__set_task_execution_engine_state",
			},
			miss: []string{
				"mcp__burp__output_project_options",
				"mcp__burp__output_user_options",
				"mcp__burp__set_active_editor_contents",
				"mcp__ghidra__set_function_prototype",
				"mcp__ghidra__set_decompiler_comment",
				"mcp__ida__set_comments",
				"set_user_options",
			},
		},
		{
			part: "starts a C2 listener",
			hit: []string{
				"mcp__sliver__sliver_start_mtls",
				"mcp__sliver__sliver_start_https",
				"mcp__sliver__sliver_start_http",
				"mcp__sliver__sliver_start_dns",
				"mcp__sliver__sliver_start_wg",
				"mcp__renamed__sliver_start_mtls",
				// A pivot listener is opened on a host an implant is on.
				"mcp__sliver__sliver_pivot_start_tcp",
				"mcp__lab__re__sliver_pivot_start_tcp",
			},
			miss: []string{
				// Listing listeners and killing one are not starting one.
				"mcp__sliver__sliver_listeners",
				"mcp__sliver__sliver_kill_listener",
				"mcp__sliver__sliver_pivot_listeners",
				"mcp__sliver__sliver_start",
				"mcp__sliver__sliver_pivot_start",
				"sliver_start_mtls",
			},
		},
		{
			part: "tasks an implant on a host",
			hit: []string{
				"mcp__sliver__sliver_ls",
				"mcp__sliver__sliver_pwd",
				"mcp__sliver__sliver_cd",
				"mcp__sliver__sliver_mkdir",
				"mcp__sliver__sliver_rm",
				"mcp__sliver__sliver_download",
				"mcp__lab__re__sliver_download",
				// What the host is doing, and the pivots of a session: each
				// is a task for the implant as much as a file listing is.
				"mcp__sliver__sliver_ps",
				"mcp__sliver__sliver_ifconfig",
				"mcp__sliver__sliver_netstat",
				"mcp__sliver__sliver_screenshot",
				"mcp__sliver__sliver_pivot_listeners",
				"mcp__renamed__sliver_screenshot",
			},
			miss: []string{
				// upload, execute and shell carry a word the v10 rule reads.
				"mcp__sliver__sliver_upload",
				"mcp__sliver__sliver_execute",
				"mcp__sliver__sliver_ls_extra",
				"mcp__sliver__ls",
				"sliver_ls",
				// These read the C2 server and task no implant.
				"mcp__sliver__sliver_sessions",
				"mcp__sliver__sliver_hosts",
				"mcp__sliver__sliver_creds",
			},
		},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		rule := toolRule(t, tc.part)
		seen[rule.name] = true
		if rule.target != "tool_name" {
			t.Fatalf("%s: target %q, want tool_name", rule.name, rule.target)
		}
		re, err := regexp.Compile(rule.pattern)
		if err != nil {
			t.Fatalf("%s: pattern does not compile: %v", rule.name, err)
		}
		for _, name := range tc.hit {
			if !re.MatchString(name) {
				t.Errorf("%s: not matched: %s", rule.name, name)
			}
		}
		for _, name := range tc.miss {
			if re.MatchString(name) {
				t.Errorf("%s: false positive: %s", rule.name, name)
			}
		}
	}
	acting := append(append([]interceptSeedRule{}, defaultInterceptRulesV11...), defaultInterceptRulesV12...)
	for _, rule := range acting {
		if !seen[rule.name] {
			t.Errorf("%s has no pattern cases", rule.name)
		}
		if rule.action != "ask" || rule.priority != 70 {
			t.Errorf("%s: action %q at priority %d, want an ask at 70", rule.name, rule.action, rule.priority)
		}
		if !strings.Contains(rule.message, "operator approval") {
			t.Errorf("%s: the message does not say the call waits for the operator: %q", rule.name, rule.message)
		}
		if !strings.Contains(rule.message, "disable this rule") {
			t.Errorf("%s: the message does not say how an operator lets the tool through: %q", rule.name, rule.message)
		}
		if !strings.HasPrefix(rule.name, "[Built-in] ") {
			t.Errorf("%s: a built-in rule is named with the [Built-in] prefix", rule.name)
		}
	}
}

// askRulesOnToolNames are the built-in rules that hold a tool by its name.
func askRulesOnToolNames(t *testing.T) map[string]*regexp.Regexp {
	t.Helper()
	out := map[string]*regexp.Regexp{}
	for _, rule := range allToolRules() {
		if rule.target != "tool_name" || rule.action != "ask" {
			continue
		}
		re, err := regexp.Compile(rule.pattern)
		if err != nil {
			t.Fatalf("%s: %v", rule.name, err)
		}
		out[rule.name] = re
	}
	if len(out) < 4 {
		t.Fatalf("%d rules hold a tool by its name; the v10 rule and the three of v11 are expected", len(out))
	}
	return out
}

func heldBy(rules map[string]*regexp.Regexp, tool string) []string {
	var names []string
	for name, re := range rules {
		if re.MatchString(tool) {
			names = append(names, name)
		}
	}
	return names
}

// The catalogue says which tools of its servers act, and the rules are what
// makes that true: each of them waits for the operator, under the name the
// entry gives the server and under any other.
func TestEveryActingToolOfTheCatalogueWaitsForTheOperator(t *testing.T) {
	rules := askRulesOnToolNames(t)
	acting := 0
	for _, e := range mcpcatalog.Entries() {
		for _, tool := range e.ActTools {
			acting++
			for _, name := range []string{e.ToolName(tool), "mcp__renamed__" + tool, "mcp__lab__re__" + tool} {
				if len(heldBy(rules, name)) == 0 {
					t.Errorf("%s: no built-in rule holds %s", e.ID, name)
				}
			}
		}
	}
	if acting < 30 {
		t.Fatalf("the catalogue lists %d acting tools; the check is not reading it", acting)
	}
}

// The tools that read, and the ones that write to an analysis, pass. A rule
// that held them would make the servers useless and teach the operator to
// approve without reading.
func TestCatalogueToolsThatReadOrAnnotatePass(t *testing.T) {
	rules := askRulesOnToolNames(t)
	for _, name := range []string{
		"mcp__ghidra__decompile_function",
		"mcp__ghidra__list_functions",
		"mcp__ghidra__get_xrefs_to",
		"mcp__ghidra__read_memory",
		"mcp__ghidra__rename_function",
		"mcp__ghidra__set_function_prototype",
		"mcp__ghidra__set_decompiler_comment",
		"mcp__ida__decompile",
		"mcp__ida__idb_open",
		"mcp__ida__patch_asm",
		"mcp__ida__dbg_regs",
		"mcp__radare2__open_file",
		"mcp__radare2__decompile_function",
		"mcp__radare2__rename_function",
		"mcp__radare2__search_gadgets",
		"mcp__binja__get_il",
		"mcp__binja__patch_bytes",
		"mcp__binja__retype_variable",
		"mcp__frida__enumerate_processes",
		"mcp__frida__enumerate_devices",
		"mcp__frida__get_session_messages",
		"mcp__burp__get_proxy_http_history",
		"mcp__burp__get_scanner_issues",
		"mcp__burp__get_collaborator_interactions",
		"mcp__burp__create_repeater_tab",
		"mcp__burp__base64_decode",
		"mcp__metasploit__list_exploits",
		"mcp__metasploit__list_payloads",
		"mcp__metasploit__list_active_sessions",
		"mcp__metasploit__list_listeners",
		// Every tool of the Sliver server that reads the C2 server and tasks
		// no implant. With the entry's acting tools and the two pinned below
		// these are all 31 tools the project defines at the recorded commit.
		"mcp__sliver__sliver_version",
		"mcp__sliver__sliver_operators",
		"mcp__sliver__sliver_sessions",
		"mcp__sliver__sliver_beacons",
		"mcp__sliver__sliver_listeners",
		"mcp__sliver__sliver_hosts",
		"mcp__sliver__sliver_creds",
	} {
		if by := heldBy(rules, name); len(by) != 0 {
			t.Errorf("%s is held by %v", name, by)
		}
	}
	// Known and accepted: the v10 rule reads the word payload in this name, so
	// asking Burp for a Collaborator address waits for the operator too. It is
	// pinned here so that a change to it is seen.
	if by := heldBy(rules, "mcp__burp__generate_collaborator_payload"); len(by) != 1 {
		t.Errorf("generate_collaborator_payload is held by %v; docs/mcp-catalog.md says it is held by one rule", by)
	}
	// Same: the v10 rule reads the word implant, so listing Sliver's implant
	// builds and profiles (both reads) waits for the operator too. Pinned so a
	// change is seen.
	for _, name := range []string{"mcp__sliver__sliver_implant_builds", "mcp__sliver__sliver_implant_profiles"} {
		if by := heldBy(rules, name); len(by) != 1 {
			t.Errorf("%s is held by %v; docs/mcp-catalog.md says it is held by one rule", name, by)
		}
	}
}

// The Sliver entry names every tool of its project that reaches a host. The
// first form of the entry listed sixteen and let six taskings of an implant
// pass; the count is pinned so that a tool dropped from the list is seen.
func TestTheSliverEntryListsEveryToolThatReachesAHost(t *testing.T) {
	var entry *mcpcatalog.Entry
	for _, e := range mcpcatalog.Entries() {
		if e.ID == "sliver" {
			e := e
			entry = &e
		}
	}
	if entry == nil {
		t.Fatal("the catalogue has no sliver entry")
	}
	listed := map[string]bool{}
	for _, tool := range entry.ActTools {
		listed[tool] = true
	}
	for _, tool := range []string{"sliver_ps", "sliver_ifconfig", "sliver_netstat", "sliver_screenshot", "sliver_pivot_listeners", "sliver_pivot_start_tcp"} {
		if !listed[tool] {
			t.Errorf("%s tasks an implant and is not listed as acting", tool)
		}
	}
	if len(entry.ActTools) != 22 {
		t.Errorf("the entry lists %d acting tools, want 22 of the project's 31", len(entry.ActTools))
	}
}

// A database that seeded the first form of the two Sliver rules gets the wider
// patterns, unless the operator changed the rule.
func TestC2RulesAreWidenedOnADatabaseThatSeededTheirFirstForm(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	listener, tasking := defaultInterceptRulesV12[0], defaultInterceptRulesV12[1]
	pattern := func(name string) string {
		t.Helper()
		var p string
		if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&p); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return p
	}
	set := func(name, p string) {
		t.Helper()
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE name=$1`, name, p); err != nil {
			t.Fatal(err)
		}
	}
	asFirstSeeded := func() {
		t.Helper()
		set(listener.name, mcpC2ListenerToolPatternFirst)
		set(tasking.name, mcpImplantTaskToolPatternFirst)
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, c2RulesWiderFlag); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		set(listener.name, listener.pattern)
		set(tasking.name, tasking.pattern)
		_ = d.SetSetting(c2RulesWiderFlag, "done")
	}()

	if pattern(listener.name) != listener.pattern || pattern(tasking.name) != tasking.pattern {
		t.Fatal("a new database does not hold the current patterns")
	}

	asFirstSeeded()
	if err := d.upgradeC2RulesV12(); err != nil {
		t.Fatal(err)
	}
	if pattern(listener.name) != listener.pattern || pattern(tasking.name) != tasking.pattern {
		t.Fatalf("the first form was not widened: %s, %s", pattern(listener.name), pattern(tasking.name))
	}

	// A rule the operator edited is left alone, and the step runs once.
	asFirstSeeded()
	const edited = `^mcp__lab__sliver_ls$`
	set(tasking.name, edited)
	if err := d.upgradeC2RulesV12(); err != nil {
		t.Fatal(err)
	}
	if pattern(tasking.name) != edited {
		t.Fatalf("an edited rule was overwritten: %s", pattern(tasking.name))
	}
	set(listener.name, mcpC2ListenerToolPatternFirst)
	if err := d.upgradeC2RulesV12(); err != nil {
		t.Fatal(err)
	}
	if pattern(listener.name) != mcpC2ListenerToolPatternFirst {
		t.Fatal("the upgrade ran a second time")
	}
}
