// Package mcpcatalog is a fixed list of MCP servers for programs an assessment
// uses next to this one: disassemblers, an instrumentation toolkit, an
// intercepting proxy, an exploitation framework and a command-and-control
// server. An entry is what the
// operator needs to connect one: where the server runs, how it is started so
// that this host reaches it, the address it then has, and what its tools can
// do.
//
// Nothing of these servers is shipped or installed, and nothing is fetched. Each
// runs where its program runs, started by the operator, and is reached over
// HTTP. An entry only fills in the form for a new MCP server; the server it
// creates is off until the operator switches it on, and no agent sees its
// tools until the operator makes it visible to that agent.
//
// The idea of presets comes from a third-party toolkit
// (audit/artex-arsenal-kit-audit.md). Its presets named commands that exist on
// no machine; every entry here was written against the source of the project
// it names, at the commit in Reviewed.
package mcpcatalog

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// What the tools of a server can do at most, as it is started in Start.
const (
	// RiskChanges: the tools read a program under analysis and write names,
	// types, comments or patches to its project. Nothing runs and nothing is
	// sent.
	RiskChanges = "changes"
	// RiskActs: some tools run code, drive a process, send traffic or change
	// the settings of the program behind the server.
	RiskActs = "acts"
)

// The authentication a server asks of its caller.
const (
	// AuthNone: whoever reaches the port can call every tool.
	AuthNone = "none"
	// AuthBearer: a token in the Authorization header.
	AuthBearer = "bearer"
	// AuthHost: no credential; the server answers only a request whose Host
	// header names its own loopback address.
	AuthHost = "host"
)

// AddressPlaceholder stands in a start command for an address of the machine
// the server runs on that this host can reach.
const AddressPlaceholder = "ADDRESS"

// Entry is one server of the catalogue.
type Entry struct {
	// ID names the entry in the API.
	ID string `json:"id"`
	// Name is the name the server gets here. Its tools are called
	// mcp__<Name>__<tool>, which is what an approval rule matches.
	Name string `json:"name"`
	// Title is the program, as people write it.
	Title string `json:"title"`
	// Summary says in one sentence what an agent can do with the tools.
	Summary string `json:"summary"`
	// Project is the repository on GitHub the entry was written against,
	// License its licence and Reviewed the commit that was read.
	Project  string `json:"project"`
	License  string `json:"license"`
	Reviewed string `json:"reviewed"`
	// Transport is how this host speaks to the server: http (Streamable HTTP)
	// or sse.
	Transport string `json:"transport"`
	// Port and Path are where the server listens when started as in Start.
	Port int    `json:"port"`
	Path string `json:"path"`
	// Headers are sent with every request. A value is never a secret: it is
	// empty, a prefix the operator completes, or an address.
	Headers map[string]string `json:"headers"`
	// Auth is what the server asks of its caller.
	Auth string `json:"auth"`
	// Runs says where the server runs and what must be there.
	Runs string `json:"runs"`
	// Start is the command the operator runs there.
	Start string `json:"start"`
	// Gateway is set when the project speaks stdio only, so Start puts a
	// stdio-to-HTTP gateway in front of it.
	Gateway bool `json:"gateway"`
	// Notes are what the operator should know before switching it on.
	Notes []string `json:"notes"`
	// Risk is RiskChanges or RiskActs, and RiskNote says why.
	Risk     string `json:"risk"`
	RiskNote string `json:"risk_note"`
	// ActTools are the tools that run code, drive a process, send traffic or
	// change the program's settings, including the ones a flag has to enable.
	// Each is matched by a built-in approval rule that asks the operator.
	ActTools []string `json:"act_tools"`
}

// URL is the address of the server on host.
func (e Entry) URL(host string) string {
	return "http://" + net.JoinHostPort(host, strconv.Itoa(e.Port)) + e.Path
}

// ToolName is the name an agent calls one of the server's tools by.
func (e Entry) ToolName(tool string) string {
	return "mcp__" + e.Name + "__" + tool
}

const noAuthNote = "The endpoint has no authentication: whoever reaches the port can call every tool. Give it an address only this host reaches, not every interface."

var entries = []Entry{
	{
		ID:        "ghidra",
		Name:      "ghidra",
		Title:     "Ghidra",
		Summary:   "Decompile, list and cross-reference the program open in Ghidra, and rename, retype and comment in its project.",
		Project:   "LaurieWired/GhidraMCP",
		License:   "Apache-2.0",
		Reviewed:  "1e980252087b",
		Transport: "http",
		Port:      8081,
		Path:      "/mcp",
		Auth:      AuthNone,
		Runs:      "On the machine that runs Ghidra, with the GhidraMCP extension enabled in the CodeBrowser.",
		Start:     "ghidra-mcp --transport streamable-http --mcp-host ADDRESS --mcp-port 8081 --ghidra-server http://127.0.0.1:8080/",
		Notes: []string{
			noAuthNote,
			"With --headless --binary FILE the same command analyses one file without the Ghidra window.",
		},
		Risk:     RiskChanges,
		RiskNote: "Names, prototypes, variable types and comments are written to the Ghidra project. No tool runs code or opens a connection.",
	},
	{
		ID:        "ida",
		Name:      "ida",
		Title:     "IDA Pro",
		Summary:   "Decompile, search and cross-reference a database in IDA Pro, and rename, retype, comment and patch in it.",
		Project:   "mrexodia/ida-pro-mcp",
		License:   "MIT",
		Reviewed:  "127f4da7aaad",
		Transport: "http",
		Port:      8745,
		Path:      "/mcp",
		Auth:      AuthNone,
		Runs:      "On the machine that has IDA Pro 9 or later with idalib activated.",
		Start:     "idalib-mcp --host ADDRESS --port 8745",
		Notes: []string{
			noAuthNote,
			"Started with --unsafe it also offers py_eval and py_exec_file, which run Python on that machine, and the debugger tools, which also need ?ext=dbg at the end of the address. Leave the flag off unless the work needs them; here they wait for the operator.",
			"--profile with the project's profiles/readonly.txt leaves only the tools that do not change the database.",
			"idb_open opens any file that machine can read.",
			"To use the database open in the IDA window instead, start ida-pro-mcp --transport http://ADDRESS:8744/mcp and change the port here to 8744.",
		},
		Risk:     RiskChanges,
		RiskNote: "Names, types, comments and patches are written to the IDA database. As started here no tool runs code; --unsafe adds Python execution and the debugger.",
		ActTools: []string{
			"py_eval", "py_exec_file",
			"dbg_start", "dbg_exit", "dbg_continue", "dbg_run_to", "dbg_step_into", "dbg_step_over", "dbg_write",
		},
	},
	{
		ID:        "radare2",
		Name:      "radare2",
		Title:     "radare2",
		Summary:   "Open a file in radare2 and list, disassemble, decompile and search it.",
		Project:   "radareorg/radare2-mcp",
		License:   "MIT",
		Reviewed:  "2b431cdd20ca",
		Transport: "http",
		Port:      8765,
		Path:      "/mcp",
		Headers:   map[string]string{"Authorization": "Bearer "},
		Auth:      AuthBearer,
		Runs:      "On a machine with radare2 and r2mcp installed and the files to analyse.",
		Start:     "r2mcp -H ADDRESS:8765 -a TOKEN -s DIRECTORY",
		Notes: []string{
			"-a makes the server ask for TOKEN: write it after Bearer in the Authorization header here. -A generates one and prints it.",
			"-s confines open_file to DIRECTORY. Without it the tool opens any absolute path that machine can read.",
			"-R offers only the tools that change nothing.",
			"-r adds run_command, run_javascript, run_script and run_frida_script. A raw radare2 command can start a program, so here they wait for the operator.",
			"A process can be opened only when -g grants it. alloc_memory and change_memory_protection then act on that process, and wait for the operator here.",
		},
		Risk:     RiskChanges,
		RiskNote: "Names, prototypes and comments are written to the radare2 session. As started here no tool runs code; -r adds the tools that do.",
		ActTools: []string{
			"run_command", "run_javascript", "run_script", "run_frida_script",
			"alloc_memory", "change_memory_protection",
		},
	},
	{
		ID:        "binary-ninja",
		Name:      "binja",
		Title:     "Binary Ninja",
		Summary:   "Decompile, list and cross-reference the file open in Binary Ninja, and rename, retype, comment and patch in it.",
		Project:   "fosdickio/binary_ninja_mcp",
		License:   "GPL-3.0",
		Reviewed:  "8c5134ee46e2",
		Transport: "http",
		Port:      8096,
		Path:      "/mcp",
		Headers:   map[string]string{"Authorization": "Bearer "},
		Auth:      AuthBearer,
		Runs:      "On the machine that runs Binary Ninja with the project's plugin started; the plugin serves a local API on port 9009.",
		Start:     "MCP_PROXY_AUTH_TOKEN=TOKEN mcp-proxy --host ADDRESS --port 8096 --allowed-host host.docker.internal:8096 -- python bridge/binja_mcp_bridge.py",
		Gateway:   true,
		Notes: []string{
			"The project's bridge speaks stdio only. The command above puts mcp-proxy in front of it, which serves it over HTTP; any gateway that does the same will do, and the port is your choice.",
			"Write TOKEN after Bearer in the Authorization header here.",
			"--allowed-host is the name and port this host calls the gateway by. Change it when the address here is not the one shown.",
			"patch_bytes writes to the file on disk when it is called with save_to_file.",
		},
		Risk:     RiskChanges,
		RiskNote: "Names, types, comments and byte patches are written to the Binary Ninja database, and a patch can be saved to the file. No tool runs code or opens a connection.",
	},
	{
		ID:        "frida",
		Name:      "frida",
		Title:     "Frida",
		Summary:   "List the processes of a device, attach to or start one and run instrumentation scripts in it.",
		Project:   "dnakov/frida-mcp",
		License:   "MIT",
		Reviewed:  "f8003c7de69c",
		Transport: "http",
		Port:      8097,
		Path:      "/mcp",
		Headers:   map[string]string{"Authorization": "Bearer "},
		Auth:      AuthBearer,
		Runs:      "On the machine that has Frida and reaches the device under test, over USB or as the local system.",
		Start:     "MCP_PROXY_AUTH_TOKEN=TOKEN mcp-proxy --host ADDRESS --port 8097 --allowed-host host.docker.internal:8097 -- frida-mcp",
		Gateway:   true,
		Notes: []string{
			"The project speaks stdio only. The command above puts mcp-proxy in front of it, which serves it over HTTP; any gateway that does the same will do, and the port is your choice.",
			"Write TOKEN after Bearer in the Authorization header here.",
			"--allowed-host is the name and port this host calls the gateway by. Change it when the address here is not the one shown.",
			"Every tool acts on whatever device that machine reaches, the machine itself included. Connect only the device under test.",
			"The project had no change since May 2025 when this entry was written.",
		},
		Risk:     RiskActs,
		RiskNote: "The tools start, stop and attach to processes and run JavaScript inside them. That is code execution on the device and, for the local device, on the machine that runs Frida.",
		ActTools: []string{
			"attach_to_process", "spawn_process", "resume_process", "kill_process",
			"create_interactive_session", "execute_in_session",
		},
	},
	{
		ID:        "burp",
		Name:      "burp",
		Title:     "Burp Suite",
		Summary:   "Read Burp's proxy history, scanner issues and Collaborator interactions, and send requests from Burp.",
		Project:   "PortSwigger/mcp-server",
		License:   "GPL-3.0",
		Reviewed:  "9ad4384b74cc",
		Transport: "http",
		Port:      9876,
		Path:      "/mcp",
		Headers:   map[string]string{"Host": "127.0.0.1:9876"},
		Auth:      AuthHost,
		Runs:      "In Burp Suite, with the MCP Server extension loaded and enabled in its MCP tab.",
		Start:     "Burp Suite: MCP tab, Enabled. Under Advanced options the host and port default to 127.0.0.1:9876.",
		Notes: []string{
			"The extension answers only a request whose Host header names localhost or 127.0.0.1, which is why this entry sends one. Change the header together with the port.",
			"Under Docker Desktop this host reaches Burp on its default address. On Linux set the host under Advanced options to an address this host reaches.",
			"There is no credential: whoever reaches the port and sends that header can call every tool.",
			"Burp asks in its own window before it sends a request or hands out proxy history, unless auto-approval is set in the MCP tab.",
			"A request sent with these tools leaves from the machine that runs Burp. It is not in this task's traffic record, is not paced with the task and cannot back a claim.",
			"The tools that edit Burp's project and user options exist only when the extension's config editing box is ticked.",
		},
		Risk:     RiskActs,
		RiskNote: "The tools send requests to any host from the machine that runs Burp, hand out the proxy history with whatever credentials it holds, and can change Burp's settings and pause its tasks.",
		ActTools: []string{
			"send_http1_request", "send_http2_request", "send_to_intruder",
			"set_project_options", "set_user_options",
			"set_proxy_intercept_state", "set_task_execution_engine_state",
		},
	},
	{
		ID:        "metasploit",
		Name:      "metasploit",
		Title:     "Metasploit Framework",
		Summary:   "Search modules, build payloads, run exploit, auxiliary and post modules, and work in the sessions they open.",
		Project:   "GH05TCREW/MetasploitMCP",
		License:   "Apache-2.0",
		Reviewed:  "afc792d9ee17",
		Transport: "sse",
		Port:      8085,
		Path:      "/sse",
		Auth:      AuthNone,
		Runs:      "On the machine that runs the Metasploit RPC daemon (msfrpcd), with MSF_PASSWORD set to its password.",
		Start:     "python MetasploitMCP.py --transport http --host ADDRESS --port 8085",
		Notes: []string{
			"The endpoint has no authentication: whoever reaches the port can run any module. Give it an address only this host reaches, not every interface.",
			"A module runs from the machine that runs Metasploit. Its traffic is not in this task's traffic record and is not paced with the task, and the target is whatever the call names: nothing here holds it to the task's scope.",
			"Every tool that runs a module, builds a payload, starts a listener or types into a session waits for the operator here.",
			"Payloads are written to the directory PAYLOAD_SAVE_DIR names on that machine.",
		},
		Risk:     RiskActs,
		RiskNote: "The tools exploit hosts, run commands in the sessions that opens and start listeners, all from the machine that runs Metasploit.",
		ActTools: []string{
			"run_exploit", "run_post_module", "run_auxiliary_module",
			"generate_payload", "send_session_command", "start_listener",
			"stop_job", "terminate_session",
		},
	},
	{
		ID:        "sliver",
		Name:      "sliver",
		Title:     "Sliver",
		Summary:   "Drive a Sliver C2 operator session: list sessions and beacons, start and stop listeners, and task an implant on its host: commands, a shell, files, processes, a screenshot, a pivot listener.",
		Project:   "schwarztim/sec-sliver-c2-mcp",
		License:   "MIT",
		Reviewed:  "261bccc474ec",
		Transport: "http",
		Port:      8086,
		Path:      "/mcp",
		Headers:   map[string]string{"Authorization": "Bearer "},
		Auth:      AuthBearer,
		Runs:      "On the machine that runs the Sliver client, with Node, Python and sliver-py installed, and an operator .cfg for the Sliver server.",
		Start:     "MCP_PROXY_AUTH_TOKEN=TOKEN mcp-proxy --host ADDRESS --port 8086 --allowed-host host.docker.internal:8086 -- node dist/index.js --operator-config OPERATOR.cfg",
		Gateway:   true,
		Notes: []string{
			"The project speaks stdio only. The command above puts mcp-proxy in front of it, which serves it over HTTP; any gateway that does the same will do, and the port is your choice.",
			"Write TOKEN after Bearer in the Authorization header here.",
			"--allowed-host is the name and port this host calls the gateway by. Change it when the address here is not the one shown.",
			"--operator-config names the Sliver operator .cfg, an mTLS credential for the C2 server; generate it with least privilege and keep it on the machine that runs the client, not here.",
			"The project ships source only: run npm install and npm run build in its directory first, and start the command from there.",
			"Every tool acts from the machine that runs the client, and a tasking reaches whatever host the session or beacon is on. That traffic is not in this task's traffic record, is not paced with the task and cannot back a claim.",
			"Listing the version, operators, sessions, beacons, listeners, builds, profiles, hosts and credentials reads the Sliver server; starting or stopping a listener, killing a session and every implant tasking wait for the operator here.",
			"sliver_creds hands out the credentials the C2 server has collected, without an approval: it reads the server and changes nothing, and what it returns reaches the model an agent runs on. Leave the server off for an agent that should not see them.",
		},
		Risk:     RiskActs,
		RiskNote: "The tools start and stop C2 listeners, kill sessions, and task an implant to run commands, open a shell, read, write and delete files, list processes, interfaces and connections, take a screenshot and open a pivot listener on the host it is on. One reading tool hands out the credentials the C2 server has collected.",
		ActTools: []string{
			"sliver_start_mtls", "sliver_start_https", "sliver_start_http", "sliver_start_dns", "sliver_start_wg",
			"sliver_kill_listener", "sliver_kill_session",
			"sliver_ls", "sliver_pwd", "sliver_cd", "sliver_mkdir", "sliver_rm",
			"sliver_download", "sliver_upload", "sliver_execute", "sliver_shell",
			"sliver_ps", "sliver_ifconfig", "sliver_netstat", "sliver_screenshot",
			"sliver_pivot_listeners", "sliver_pivot_start_tcp",
		},
	},
}

// Entries returns the catalogue. The caller owns the result.
func Entries() []Entry {
	out := make([]Entry, len(entries))
	for i, e := range entries {
		out[i] = e.clone()
	}
	return out
}

// Find returns the entry with the given ID.
func Find(id string) (Entry, bool) {
	for _, e := range entries {
		if e.ID == id {
			return e.clone(), true
		}
	}
	return Entry{}, false
}

func (e Entry) clone() Entry {
	headers := make(map[string]string, len(e.Headers))
	for k, v := range e.Headers {
		headers[k] = v
	}
	e.Headers = headers
	e.Notes = append([]string{}, e.Notes...)
	e.ActTools = append([]string{}, e.ActTools...)
	return e
}

var (
	idPattern       = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	namePattern     = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	toolPattern     = regexp.MustCompile(`^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$`)
	projectPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	reviewedPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)
	headerPattern   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
	hostPortPattern = regexp.MustCompile(`^[a-z0-9.-]+:[0-9]{1,5}$`)
)

// reservedNames are server names this build uses itself.
var reservedNames = map[string]bool{"browser": true, "scopesentry": true}

// Check returns what is wrong with a set of entries, in a fixed order. The
// tests run it over the catalogue; it is exported so that a test of another
// package can hold the catalogue to its own rules as well.
func Check(list []Entry) []string {
	var problems []string
	bad := func(e Entry, format string, args ...any) {
		problems = append(problems, e.ID+": "+fmt.Sprintf(format, args...))
	}
	ids, names, ports := map[string]bool{}, map[string]bool{}, map[int]string{}
	for _, e := range list {
		if !idPattern.MatchString(e.ID) {
			bad(e, "the id must be lower-case words joined by hyphens")
		}
		if ids[e.ID] {
			bad(e, "the id is used twice")
		}
		ids[e.ID] = true
		// A tool is called mcp__<name>__<tool>: a name with an underscore
		// could not be told from the separator.
		if !namePattern.MatchString(e.Name) || len(e.Name) > 20 {
			bad(e, "the name %q must be one lower-case word of at most 20 characters", e.Name)
		}
		if reservedNames[strings.ToLower(e.Name)] {
			bad(e, "the name %q belongs to a server this build sets up itself", e.Name)
		}
		if names[e.Name] {
			bad(e, "the name %q is used twice", e.Name)
		}
		names[e.Name] = true

		for _, field := range [][2]string{
			{"title", e.Title}, {"summary", e.Summary}, {"runs", e.Runs}, {"start", e.Start}, {"risk_note", e.RiskNote},
		} {
			if strings.TrimSpace(field[1]) == "" {
				bad(e, "%s is empty", field[0])
			}
		}
		if len(e.Summary) > 200 {
			bad(e, "the summary is %d bytes; keep it under 200", len(e.Summary))
		}
		texts := append([]string{e.Title, e.Summary, e.Runs, e.Start, e.RiskNote}, e.Notes...)
		for _, text := range texts {
			for _, r := range text {
				if r < 0x20 || r > 0x7e {
					bad(e, "text holds %q; the catalogue is printable ASCII on one line", r)
					break
				}
			}
		}
		if len(e.Notes) == 0 {
			bad(e, "there are no notes")
		}
		for _, note := range e.Notes {
			if len(note) > 320 || !strings.HasSuffix(note, ".") {
				bad(e, "a note is a sentence of at most 320 bytes: %.40q", note)
			}
		}

		if !projectPattern.MatchString(e.Project) {
			bad(e, "the project %q is not owner/repository", e.Project)
		}
		if strings.TrimSpace(e.License) == "" {
			bad(e, "the licence is missing")
		}
		if !reviewedPattern.MatchString(e.Reviewed) {
			bad(e, "reviewed must be the first 12 characters of the commit that was read")
		}

		if e.Transport != "http" && e.Transport != "sse" {
			bad(e, "the transport %q is not http or sse: a server of the catalogue runs on another machine", e.Transport)
		}
		if e.Port < 1024 || e.Port > 65535 {
			bad(e, "the port %d is not an unprivileged port", e.Port)
		}
		if other, taken := ports[e.Port]; taken {
			bad(e, "the port %d is the port of %s as well", e.Port, other)
		}
		ports[e.Port] = e.ID
		if !strings.HasPrefix(e.Path, "/") || strings.ContainsAny(e.Path, " ?#") {
			bad(e, "the path %q must start with a slash and hold no query", e.Path)
		}
		// The command has to produce the address the entry gives.
		port := strconv.Itoa(e.Port)
		if !strings.Contains(e.Start, port) {
			bad(e, "the start command does not name the port %s", port)
		}

		switch e.Auth {
		case AuthNone:
			if len(e.Headers) != 0 {
				bad(e, "a server without authentication needs no header")
			}
			if !mentions(e.Notes, "no authentication") {
				bad(e, "a note must say that the endpoint has no authentication")
			}
		case AuthBearer:
			if e.Headers["Authorization"] != "Bearer " || len(e.Headers) != 1 {
				bad(e, "a bearer entry carries the Authorization header with the prefix and no token")
			}
			if !strings.Contains(e.Start, "TOKEN") {
				bad(e, "the start command does not show where the token is set")
			}
		case AuthHost:
			want := "127.0.0.1:" + port
			if e.Headers["Host"] != want || len(e.Headers) != 1 {
				bad(e, "a host entry carries the Host header %s and nothing else", want)
			}
			if !mentions(e.Notes, "no credential") {
				bad(e, "a note must say that there is no credential")
			}
		default:
			bad(e, "the authentication %q is not known", e.Auth)
		}
		headerNames := make([]string, 0, len(e.Headers))
		for name := range e.Headers {
			headerNames = append(headerNames, name)
		}
		sort.Strings(headerNames)
		for _, name := range headerNames {
			value := e.Headers[name]
			if !headerPattern.MatchString(name) {
				bad(e, "%q is not a header name", name)
			}
			// A value is a prefix to complete or an address, never a secret
			// and never a made-up one that would be sent as it is.
			if value != "" && value != "Bearer " && !hostPortPattern.MatchString(value) {
				bad(e, "the header %s holds %q: a value is empty, the Bearer prefix or an address", name, value)
			}
		}

		if e.Gateway != strings.Contains(e.Start, " -- ") {
			bad(e, "gateway and the start command disagree: a gateway command holds the server's own command after --")
		}
		if e.Gateway && !mentions(e.Notes, "stdio only") {
			bad(e, "a note must say that the project speaks stdio only")
		}
		if !e.Gateway && e.Auth != AuthHost && !strings.Contains(e.Start, AddressPlaceholder) {
			bad(e, "the start command does not show where the address is set")
		}

		switch e.Risk {
		case RiskChanges:
		case RiskActs:
			if len(e.ActTools) == 0 {
				bad(e, "an entry that acts names the tools that do")
			}
		default:
			bad(e, "the risk %q is not known", e.Risk)
		}
		seen := map[string]bool{}
		for _, tool := range e.ActTools {
			if !toolPattern.MatchString(tool) {
				bad(e, "%q is not a tool name", tool)
			}
			if seen[tool] {
				bad(e, "the tool %s is listed twice", tool)
			}
			seen[tool] = true
		}
	}
	return problems
}

func mentions(notes []string, phrase string) bool {
	for _, note := range notes {
		if strings.Contains(note, phrase) {
			return true
		}
	}
	return false
}
