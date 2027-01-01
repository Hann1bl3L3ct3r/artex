package db

// Approval rules for MCP tools that act and whose names the v10 rule does not
// read as running something. They were written for the servers of the MCP
// catalogue (mcpcatalog), where each tool was read in the project's source,
// and match by the tool's own name, so they hold for a server under any name
// and for another server that offers a tool of the same name.
//
// The v10 rule already stops a tool with exec, run, eval, shell, command,
// spawn, kill, payload, exploit or listener as a part of its name. That leaves
// the kinds a name does not give away: a remote request, driving a process and
// changing a program's settings (v11), and Sliver's listener-start and
// implant-filesystem tools (v12).

const (
	// A request built by the agent and sent by another program, from the
	// machine that program runs on: Burp's send_http1_request and
	// send_http2_request, and send_to_intruder, which hands a request to a tool
	// that sends many.
	mcpRemoteRequestToolPattern = `^mcp__.+__(?:send_http1_request|send_http2_request|send_to_intruder)$`

	// A live process or a session: attaching to one, letting it run, stepping
	// it in a debugger, writing or allocating its memory, changing what its
	// memory may do, ending a session or a job.
	mcpProcessToolPattern = `^mcp__.+__(?:` +
		`attach_to_process|create_interactive_session|resume_process` +
		`|dbg_(?:start|exit|continue|step_into|step_over|write)` +
		`|alloc_memory|change_memory_protection` +
		`|terminate_session|stop_job` +
		`)$`

	// The settings of the program behind the server: Burp's project and user
	// options, whether its proxy holds requests, whether its tasks run.
	mcpSettingsToolPattern = `^mcp__.+__(?:set_project_options|set_user_options|set_proxy_intercept_state|set_task_execution_engine_state)$`

	// A command-and-control listener: Sliver's tools that start an mTLS, HTTPS,
	// HTTP, DNS or WireGuard listener. The v10 rule reads "listener" as a word,
	// but these names carry the protocol, not the word.
	mcpC2ListenerToolPattern = `^mcp__.+__sliver_start_(?:mtls|https|http|dns|wg)$`

	// An implant's filesystem on a host it is on: Sliver's navigation, make,
	// delete and download tools. Each tasks the implant, so it is traffic to a
	// compromised host; none carries a word the v10 rule reads (download is not
	// upload).
	mcpImplantFSToolPattern = `^mcp__.+__sliver_(?:ls|pwd|cd|mkdir|rm|download)$`
)

const mcpRuleSuffix = " An operator who wants agents to work this way for an engagement can add an allow rule for the server's tools above this one, or disable this rule."

// defaultInterceptRulesV11 is the rule set for MCP tools that act without
// saying so in their name.
var defaultInterceptRulesV11 = []interceptSeedRule{
	{
		name:     "[Built-in] MCP tool that sends a request from another machine",
		target:   "tool_name",
		typ:      "regex",
		pattern:  mcpRemoteRequestToolPattern,
		action:   "ask",
		message:  "This MCP tool needs operator approval: it sends a request from the machine the other program runs on. That request is not in this task's traffic record, is not paced with the task and cannot back a claim, and nothing holds its target to the task's scope. Send it with the built-in tools where that is enough." + mcpRuleSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] MCP tool that drives a process or ends a session",
		target:   "tool_name",
		typ:      "regex",
		pattern:  mcpProcessToolPattern,
		action:   "ask",
		message:  "This MCP tool needs operator approval: it attaches to a process, lets it run, steps it, changes its memory, or ends a session or a job, on a system the server reaches and outside the checks the built-in tools have." + mcpRuleSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] MCP tool that changes another program's settings",
		target:   "tool_name",
		typ:      "regex",
		pattern:  mcpSettingsToolPattern,
		action:   "ask",
		message:  "This MCP tool needs operator approval: it changes the settings of the program behind the server, which the operator works in as well." + mcpRuleSuffix,
		priority: 70,
	},
}

// seedDefaultInterceptRulesV11 adds the rules once, under its own flag.
func (d *DB) seedDefaultInterceptRulesV11() error {
	return d.seedToolRules("intercept_default_rules_v11", defaultInterceptRulesV11)
}

// defaultInterceptRulesV12 holds the Sliver C2 tools that open a listener or act
// on a host and whose names the v10 rule does not read. The v10 word rule
// already holds the rest of the Sliver entry's acting tools: execute, shell,
// upload and the two kill tools.
var defaultInterceptRulesV12 = []interceptSeedRule{
	{
		name:     "[Built-in] MCP tool that starts a C2 listener",
		target:   "tool_name",
		typ:      "regex",
		pattern:  mcpC2ListenerToolPattern,
		action:   "ask",
		message:  "This MCP tool needs operator approval: it opens a command-and-control listener on the machine that runs the C2 server, which targets then call back to, outside the checks the built-in tools have." + mcpRuleSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] MCP tool that tasks an implant on a host",
		target:   "tool_name",
		typ:      "regex",
		pattern:  mcpImplantFSToolPattern,
		action:   "ask",
		message:  "This MCP tool needs operator approval: it tasks a C2 implant to read, make, delete or fetch files on the host it is on, which is traffic to a compromised system that is not in this task's record, is not paced with the task and cannot back a claim." + mcpRuleSuffix,
		priority: 70,
	},
}

// seedDefaultInterceptRulesV12 adds the Sliver rules once, under its own flag.
func (d *DB) seedDefaultInterceptRulesV12() error {
	return d.seedToolRules("intercept_default_rules_v12", defaultInterceptRulesV12)
}
