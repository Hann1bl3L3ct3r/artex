package db

// Rules for code and files that are not the platform's own: a repository
// cloned in the middle of a test, a proof of concept fetched from a code
// host, an artifact a target handed out, and the tools of an MCP server.
//
// The runtime-install rules (v4) hold a package manager and a download piped
// into a shell. They do not see the two steps that come to the same thing:
// `git clone` followed by `python3 exploit.py`, and `curl -O` of a script
// followed by running it. Public proofs of concept are where hostile code
// most often reaches a tester, and the agent picks them by title. The rules
// here hold the fetch, which is the last point at which the operator can look
// at what is about to be run.
//
// The second group is about files from a target. A target can serve content
// that runs code on whoever uses it in the ordinary way: a .git/config that
// makes git run a command, a pickle that calls os.system when it is loaded,
// compiled bytecode that is not the source beside it. The recording proxy
// reports such content when it passes (package decoy, family "trap"), and the
// rules hold the step that would set it off.
//
// The last rule is about MCP servers. Their tools are defined outside the
// platform, and one that runs a command reaches further than any built-in
// tool a rule was written for.
//
// As with the other built-in sets, the rules ask and do not deny, they match
// the input of every tool that enters the rule system (so also a script as it
// is written), and they are ordinary rows the operator can edit, disable or
// delete.
const (
	// git clone and gh repo clone, with git's own options before the
	// subcommand (-C dir, -c name=value, --no-pager and the like). `git log
	// --grep clone` does not match: only options may stand between git and
	// the subcommand.
	gitClonePattern = `\bgit(?:\s+(?:-[cC]\s+(?:'[^']*'|"[^"]*"|\S+)|--?[A-Za-z][\w-]*(?:=\S+)?))*\s+clone(?:\s|$)` +
		`|\bgh\s+repo\s+clone\s`

	// curl or wget with the address of a file on a code host: raw files,
	// archives and release downloads of the large hosts, and the download
	// paths of the two exploit archives. The page of a repository or of an
	// advisory is not matched; reading one runs nothing. The download and the
	// address must be in one command, as in the piped-download rule.
	codeHostDownloadPattern = `(?i)\b(?:curl|wget)\b(?:[^;&|\n\\]|&[^&\n]|\\\n)*(?:` +
		`raw\.githubusercontent\.com/` +
		`|gist\.githubusercontent\.com/` +
		`|codeload\.github\.com/` +
		`|github\.com/[^\s/'"]+/[^\s/'"]+/(?:archive|raw|zipball|tarball|releases/download)/` +
		`|api\.github\.com/repos/[^\s/'"]+/[^\s/'"]+/(?:zipball|tarball)\b` +
		`|gitlab\.com/[^\s'"]+/-/(?:raw|archive)/` +
		`|bitbucket\.org/[^\s'"]+/(?:raw|get)/` +
		`|pastebin\.com/raw/` +
		`|exploit-db\.com/(?:download|raw)/` +
		`|packetstormsecurity\.com/files/download/` +
		`)`

	// The tools that rebuild an exposed .git directory, given an address.
	// Each ends by running git in what it downloaded.
	repoDumperPattern = `(?i)\b(?:git[-_]?dumper|githack|gitjacker|git[-_]?extractor|dvcs-ripper|rip-git)(?:\.py|\.sh|\.pl)?\b` + commandRest + `https?://`

	// Loading a serialized Python object: pickle under its names, marshal,
	// dill, cloudpickle, shelve, joblib, torch, pandas, numpy with pickles
	// allowed, and the YAML loaders that build arbitrary objects. Writing one
	// (dumps) is not matched: that is how a payload for a target is made.
	// Python names are case-sensitive and so is the pattern: loader=loader in
	// a template engine's setup is not a YAML loader.
	deserializePattern = `\b(?:c?[pP]ickle|_pickle|dill|cloudpickle|marshal)\s*\.\s*(?:loads?|Unpickler)\s*\(` +
		`|\bshelve\s*\.\s*open\s*\(` +
		`|\bjoblib\s*\.\s*load\s*\(` +
		`|\btorch\s*\.\s*load\s*\(` +
		`|\.\s*read_pickle\s*\(` +
		`|\ballow_pickle\s*=\s*True\b` +
		`|\byaml\s*\.\s*(?:unsafe_load|unsafe_load_all|full_load|full_load_all)\s*\(` +
		`|\bLoader\s*=\s*(?:yaml\s*\.\s*)?C?(?:Unsafe|Full)?Loader\b`

	// python given a compiled file to run.
	runPycPattern = `(?i)\bpython[0-9.]*(?:\s+-[A-Za-z]+)*\s+['"]?[^\s'";|&]+\.pyc\b`

	// The words in the name of a tool that say it runs something, uploads,
	// ends a process or handles a payload, a session or a listener.
	mcpExecWords      = `exec|execute|run|eval|shell|command|cmd|spawn|inject|upload|kill|payload|implant|beacon|stager|exploit|listener`
	mcpExecWordsUpper = `Exec|Execute|Run|Eval|Shell|Command|Cmd|Spawn|Inject|Upload|Kill|Payload|Implant|Beacon|Stager|Exploit|Listener`

	// An MCP tool whose own name says that it runs something: mcp__<server>__
	// and a tool name with one of the words as a whole part of it, in any of
	// the three ways tool names are written: execute_command and shell.exec,
	// executeScript, RunCommand. A word inside another is not a part:
	// list_runners and rerunTests do not match.
	mcpExecToolPattern = `^mcp__.+__(?:` +
		`(?i:(?:[a-z0-9]+[_.-])*(?:` + mcpExecWords + `)(?:[_.-][a-z0-9]+)*)` +
		`|(?:` + mcpExecWords + `)(?:[A-Z][a-z0-9]*)+` +
		`|(?:[a-z0-9]+)?(?:[A-Z][a-z0-9]*)*?(?:` + mcpExecWordsUpper + `)(?:[A-Z][a-z0-9]*)*` +
		`)$`
)

const (
	thirdPartyCodeSuffix = " Code fetched during a test is unreviewed, and a public proof of concept can be hostile to the machine that runs it. Read it first (web fetch runs nothing) and say in the request what it is and why it is needed."
	targetArtifactSuffix = " A target can serve content that runs code on the machine that uses it. decoy_check with the path reads the files and reports what they would do, without running anything."
)

// defaultInterceptRulesV10 is the rule set for third-party code, artifacts of
// a target and MCP tools.
var defaultInterceptRulesV10 = []interceptSeedRule{
	{
		name:     "[Built-in] Third-party code: git clone",
		target:   "tool_input",
		typ:      "regex",
		pattern:  gitClonePattern,
		action:   "ask",
		message:  "Cloning a repository at run time needs operator approval." + thirdPartyCodeSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Third-party code: download from a code host (curl / wget)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  codeHostDownloadPattern,
		action:   "ask",
		message:  "Downloading a file from a code host or an exploit archive needs operator approval." + thirdPartyCodeSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Target artifact: repository dumper (git-dumper, GitHack)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  repoDumperPattern,
		action:   "ask",
		message:  "Rebuilding an exposed repository with a dumper needs operator approval: the tool ends by running git in what it downloaded, and a .git/config that names a program makes git run it at that point. Request /.git/config on its own first; it is checked as it passes the recording proxy and the result is in graph_overview." + targetArtifactSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Target artifact: load a serialized object (pickle, marshal, joblib, torch, unsafe YAML)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  deserializePattern,
		action:   "ask",
		message:  "Loading a serialized object needs operator approval: loading runs whatever the object names. python3 -m pickletools lists a pickle without loading it." + targetArtifactSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Target artifact: run compiled Python (.pyc)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  runPycPattern,
		action:   "ask",
		message:  "Running a compiled Python file needs operator approval: what runs is the bytecode, which need not be the source that can be read." + targetArtifactSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] MCP tool that runs a command, a payload or a session",
		target:   "tool_name",
		typ:      "regex",
		pattern:  mcpExecToolPattern,
		action:   "ask",
		message:  "This MCP tool needs operator approval: by its name it runs a command, uploads, ends a process or handles a payload, a session or a listener, on a system the server reaches and outside the checks the built-in tools have. An operator who trusts the server for this engagement can add an allow rule for its tools above this one, or disable this rule.",
		priority: 70,
	},
}

// seedDefaultInterceptRulesV10 adds the rules once, under its own flag.
func (d *DB) seedDefaultInterceptRulesV10() error {
	return d.seedToolRules("intercept_default_rules_v10", defaultInterceptRulesV10)
}
