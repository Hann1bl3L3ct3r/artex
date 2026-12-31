package db

import "fmt"

// Runtime software installation.
//
// The container runs as root with network access, so an agent that lacks a
// tool installs it: an unpinned `apt-get install`, `pip install` or
// `curl ... | sh` in the middle of an engagement, from whatever a registry
// serves that day. The image ships the tools its prompts name, pinned and
// verified (image/tool-inventory.txt), and software fetched during a test is
// neither. Nothing gated that before: no rule matched an install command and
// the approval policy allows what it cannot classify.
//
// The rules ask; they do not deny. The operator may have a reason to allow an
// install, and the rules stay ordinary [Built-in] rows that can be edited,
// disabled or deleted.
//
// A rule matches the input of every tool that enters the rule system, not only
// shell commands, so the patterns also see file content written with Write or
// Edit and search queries. A script that installs packages is caught when it
// is written, which is the only point a rule can see it: running it later is
// just `sh setup.sh`. The price is an approval request for a document that
// quotes an install command.
//
// Go's regexp has no lookahead, so a pattern cannot require that a flag is
// absent. Where that matters the pattern spells out what may follow instead.
//
// A rule is tried against the raw JSON of the input and then against each
// decoded string. In the raw form & is written \u0026 and a newline \n, so a
// character class that is meant to stop at a command separator excludes the
// backslash as well. Without that, `npm install x && npm ls -g` matches in its
// raw form because nothing between the two commands looks like a separator.
const (
	// apt, apt-get and aptitude with install or build-dep as a later argument
	// (options can take arguments, as in `apt-get -o Acquire::Retries=3
	// install`), and dpkg -i. Arguments stop at a command separator, and the
	// name must be followed by whitespace, so apt-cache and dpkg-query do not
	// match. dpkg's -i stays case-sensitive: -I only prints package details.
	installSystemPackagePattern = `(?i)\b(?:apt(?:-get)?|aptitude)(?:\s+[^\s;&|\\]+){0,8}?\s+(?:install|build-dep)\b` +
		`|\bdpkg(?:\s+[^\s;&|\\]+){0,6}?\s+(?:(?-i:-i)|--install)\b`

	// pip under any of its names (pip, pip3, pip3.12, python -m pip, a path to
	// a virtual environment's pip, uv pip) and pipx, which also fetches on run.
	installPythonPackagePattern = `(?i)\bpip[0-9.]*(?:\s+[^\s;&|\\]+){0,6}?\s+install\b` +
		`|\bpipx\s+(?:install|run|inject)\b`

	// npm install -g in either flag position, the npm commands that download
	// and run a package (exec, x, init <name>, create <name>), npx, go install,
	// gem install and cargo install.
	//
	// npx runs a local binary when there is one and downloads the package when
	// there is not, and with no terminal attached it downloads without asking.
	// The pattern cannot tell the two apart, so it matches every npx whose
	// first argument does not start with --no: `npx --no-install playwright`
	// passes, `npx playwright test` asks.
	installLanguagePackagePattern = `(?i)\bnpm\s+(?:install|i|add)\b[^;&|\n\\]{0,120}?\s(?:-g|--global|--location=global)\b` +
		`|\bnpm\s+(?:-g|--global)\s+(?:install|i|add)\b` +
		`|\bnpm\s+(?:exec|x)\s` +
		`|\bnpm\s+(?:init|create)\s+[^-\s]` +
		`|\bnpx\s+(?:[^-\s]|-[^-\s]|--[^n\s]|--n[^o\s])` +
		`|\bgo\s+install\b` +
		`|\b(?:gem|cargo)\s+install\b`

	// A download handed straight to an interpreter: `curl ... | sh`, with sudo,
	// through other pipes, into `python -`, or as `bash <(curl ...)` and
	// `sh -c "$(curl ...)"`. A single & is allowed between the download and the
	// pipe because URLs contain it; && ends the command. A backslash is allowed
	// only as a line continuation.
	//
	// `curl ... | python3 -m json.tool` and `| python3 -c '...'` do not match:
	// there python runs a program of the agent's own and the download is its
	// input.
	downloadPipedToShellPattern = `(?i)\b(?:curl|wget)\b(?:[^;&\n\\]|&[^&\n]|\\\n)*\|\s*(?:sudo\s+)?` +
		`(?:(?:ba|z|da|k)?sh\b|python[0-9.]*\s*(?:-\s*)?(?:$|[;&|\n]))` +
		`|\b(?:(?:ba|z|da|k)?sh|eval|source)\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b`
)

// installRuleAskTimeoutSeconds bounds how long a worker waits for the operator.
// It matches the approval model's default wait. On expiry the install is
// refused, so an unattended task continues with the tools the image has.
const installRuleAskTimeoutSeconds = 300

// installRuleSuffix ends each rule's message.
const installRuleSuffix = " The image ships a fixed, verified tool set (image/tool-inventory.txt); software fetched during a test is neither pinned nor checked."

// defaultInterceptRulesV4 is the runtime-installation rule set.
var defaultInterceptRulesV4 = []interceptSeedRule{
	{
		name:     "[Built-in] Runtime install: system packages (apt / dpkg)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  installSystemPackagePattern,
		action:   "ask",
		message:  "Installing a system package at run time needs operator approval." + installRuleSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Runtime install: Python packages (pip / pipx)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  installPythonPackagePattern,
		action:   "ask",
		message:  "Installing a Python package at run time needs operator approval." + installRuleSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Runtime install: npm -g / npx / go / gem / cargo",
		target:   "tool_input",
		typ:      "regex",
		pattern:  installLanguagePackagePattern,
		action:   "ask",
		message:  "Installing or fetching a package with npm, npx, go, gem or cargo at run time needs operator approval." + installRuleSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Runtime install: download piped into a shell",
		target:   "tool_input",
		typ:      "regex",
		pattern:  downloadPipedToShellPattern,
		action:   "ask",
		message:  "Running a downloaded script directly (curl or wget into a shell or interpreter) needs operator approval." + installRuleSuffix,
		priority: 70,
	},
}

// seedDefaultInterceptRulesV4 adds the runtime-installation rules once. It has
// its own flag so the rules also land on databases that already ran v1 to v3,
// and so a rule the operator later disables or deletes is not brought back.
//
// Priority 70 puts the rules below the built-in deny rules (80 and 100): a
// command that both installs and destroys is denied, not asked about.
func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	for _, r := range defaultInterceptRulesV4 {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, $3, $4, $5, $6, $7, true, $8, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message, installRuleAskTimeoutSeconds,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}
