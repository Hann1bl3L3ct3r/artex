package db

import (
	"fmt"
	"strconv"
	"strings"
)

// Rate and capability rules for the assessment tools the image ships.
//
// The image now holds tools that can lock accounts, saturate a service or
// write to a target: hydra, ffuf, httpx, sqlmap. Nothing bounded them. The
// approval model allows what it cannot classify, and a fuzzer at its own
// default (ffuf: 40 threads, no rate limit) is not something it classifies.
//
// Two mechanisms, because a pattern cannot match a flag that is absent:
//
//   - The image runs hydra, ffuf and httpx through a wrapper that puts lowered
//     defaults in front of the caller's arguments (image/tool-defaults.txt). A
//     command with no flag gets the default.
//   - The rules here deny a flag that raises a limit above a ceiling, for an
//     agent that sets it explicitly.
//
// The ceilings are a judgment about a client's production estate. They are
// constants so that changing one is a one-line edit, and the rules stay
// ordinary [Built-in] rows the operator can edit, disable or delete.
//
// What the rules do not see: a limit set in a tool's own configuration file
// (ffuf -config, httpx -config, sqlmap -c), and a tool run by its real path
// with no flag, which gets the tool's default and not the image's.
const (
	// hydra: parallel connections per target (-t) and across targets (-T).
	// Its own defaults are 16 and 64; sshd's MaxStartups starts dropping at 10.
	hydraMaxTasksPerTarget = 16
	hydraMaxTasksOverall   = 64

	// ffuf: threads (-t) and requests per second (-rate). Its own defaults are
	// 40 threads and no rate limit.
	ffufMaxThreads = 40
	ffufMaxRate    = 200

	// httpx: threads (-t) and requests per second (-rl). Its own defaults are
	// 50 and 150.
	httpxMaxThreads = 50
	httpxMaxRate    = 150

	// nmap: the floor --min-rate forces, in packets per second. A floor turns
	// off the backing-off that keeps a scan from flooding a slow link.
	nmapMaxMinRate = 1000

	// masscan is not in the image. Its rule covers one installed with operator
	// approval. Its own default is 100 packets per second.
	masscanMaxRate = 1000
)

// commandRest matches the rest of one shell command, lazily: everything up to
// a separator (; && || | or a newline), with quoted strings taken whole so a
// separator inside one does not end the command. `-H 'Cookie: a=1; b=2'` is
// ordinary for a fuzzer, and a flag after it must still be seen.
//
// A rule is tried against the raw JSON of the tool input and then against each
// decoded string. The decoded form is the accurate one. In the raw form & is
// written & and a newline \n, so a backslash is allowed only when the next
// character is neither u nor n: the raw form then stops at && and at a line
// break, as the decoded form does. A single & is allowed, because URLs have
// one.
//
// Double quotes differ between the two forms too. In the raw form a shell
// quote is written \" and is taken whole from one \" to the next, so a flag
// quoted inside a header or a URL is not read as a flag there either. A bare
// double quote in the raw form is the end of the JSON string, and what follows
// it is another field: a double-quoted string is therefore taken whole only
// when it is empty or does not start with , : } or ], which is what follows a
// JSON string. Without that, a command in one field and "-t 100" in a
// description field next to it would read as one command.
const commandRest = `(?:[^;&|\n\\'"]` +
	`|'[^']*'` +
	`|""|"(?:[^"\\,:}\]]|\\[\s\S])(?:[^"\\]|\\[\s\S])*"` +
	`|\\"(?:[^"\\]|\\[^"])*\\"` +
	`|&[^&\n]` +
	`|\\[^un"])*?`

// flagValue matches what separates a flag from its value in the Go tools:
// `-t 40` and `-t=40`.
const flagValue = `(?:\s+|=)`

// intAbove returns a pattern for a decimal integer greater than n, with any
// leading zeros, ending at a word boundary. Go's regexp cannot compare
// numbers, so the comparison is spelled out digit by digit: for 40 it is
// "three or more digits, or 4 then 1-9, or 5-9 then any digit".
func intAbove(n int) string {
	s := strconv.Itoa(n)
	alts := []string{fmt.Sprintf(`[1-9][0-9]{%d,}`, len(s))}
	for i := 0; i < len(s); i++ {
		if s[i] == '9' {
			continue
		}
		alt := s[:i] + fmt.Sprintf(`[%c-9]`, s[i]+1)
		if rest := len(s) - i - 1; rest > 0 {
			alt += fmt.Sprintf(`[0-9]{%d}`, rest)
		}
		alts = append(alts, alt)
	}
	return `0*(?:` + strings.Join(alts, "|") + `)\b`
}

var (
	// hydra takes its options through getopt: `-t 32`, `-t32`, and in a cluster
	// behind flags that take no argument, `-Vt32`. The flag letters are
	// case-sensitive: -t is per target, -T overall.
	hydraRatePattern = `\bhydra\b` + commandRest + `\s-[RISOKuUfFvVdq46]*(?:` +
		`t\s*` + intAbove(hydraMaxTasksPerTarget) +
		`|T\s*` + intAbove(hydraMaxTasksOverall) + `)`

	// ffuf: -t and -rate, with one dash or two. -rate 0 is "no limit" and is
	// denied as well, since it removes the image default.
	ffufRatePattern = `\bffuf\b` + commandRest + `\s--?(?:` +
		`t` + flagValue + intAbove(ffufMaxThreads) +
		`|rate` + flagValue + `(?:` + intAbove(ffufMaxRate) + `|0+\b))`

	// httpx: -t / -threads, -rl / -rate-limit, and the per-minute form.
	httpxRatePattern = `\bhttpx\b` + commandRest + `\s--?(?:` +
		`(?:t|threads)` + flagValue + intAbove(httpxMaxThreads) +
		`|(?:rl|rate-limit)` + flagValue + intAbove(httpxMaxRate) +
		`|(?:rlm|rate-limit-minute)` + flagValue + intAbove(httpxMaxRate*60) + `)`

	// nmap: the insane timing template and a forced packet floor. --max-rate
	// is not matched: it is a ceiling, and a high one changes nothing.
	nmapRatePattern = `\bnmap\b` + commandRest + `\s(?:` +
		`-T\s*(?:5|(?i:insane))\b` +
		`|--min-rate` + flagValue + intAbove(nmapMaxMinRate) + `)`

	masscanRatePattern = `\bmasscan\b` + commandRest + `\s--(?:max-)?rate` + flagValue + intAbove(masscanMaxRate)
)

// sqlmap accepts any unambiguous prefix of a long option (--os-sh runs
// --os-shell), so each option is matched from its shortest unique prefix. The
// prefixes were read from `sqlmap -hh` of the shipped version (1.10.11).
const (
	sqlmapCommand = `\bsqlmap(?:\.py)?\b` + commandRest + `\s`

	// Options that run a command on the database host, write a file to it,
	// load code into the DBMS or change its registry: --os-cmd, --os-shell,
	// --os-pwn, --os-smbrelay, --os-bof, --file-write, --file-dest,
	// --priv-esc, --udf-inject, --shared-lib, --reg-add, --reg-del.
	// --file-read and --reg-read only read and are not matched.
	sqlmapTakeoverPattern = sqlmapCommand + `--(?:os-[a-z]|file-[wd]|priv-|ud|sha|reg-a|reg-de)`

	// --eval runs Python inside this container on every request; --update
	// replaces the pinned tool with whatever its repository serves.
	sqlmapLocalPattern = sqlmapCommand + `--(?:ev|up)[a-z]*\b`

	// -g takes its targets from a search engine result page. Whatever that
	// returns is not the engagement's scope.
	sqlmapSearchTargetsPattern = sqlmapCommand + `-g(?:\s|=)`

	// --sql-query, --sql-shell and --sql-file run SQL the agent wrote,
	// including statements that write.
	sqlmapSQLPattern = sqlmapCommand + `--sql-[qsf]`

	// --risk 3 adds OR-based payloads. Injected into an UPDATE or DELETE they
	// make the WHERE clause true for every row.
	sqlmapRiskPattern = sqlmapCommand + `--ri[a-z]*(?:\s+|=)["']?3\b`

	// httpx replaces its own binary with -up / -update. The flag must end
	// there: -duc and a longer flag that starts with "up" are something else.
	httpxUpdatePattern = `\bhttpx\b` + commandRest + `\s--?(?:up|update)(?:[^\w-]|$)`
)

const (
	rateRuleSuffix = " Lower the value. The image's own defaults are in /app/tool-defaults.txt; an operator who needs more for an engagement can edit or disable this rule."
	pinRuleSuffix  = " The image ships this tool at a fixed, verified version."
)

// defaultInterceptRulesV5 is the rate and capability rule set. Deny rules sit
// at priority 80 with the other built-in denials, ask rules at 70 with the
// runtime-install rules, so a command that is both is denied.
var defaultInterceptRulesV5 = []interceptSeedRule{
	{
		name:     "[Built-in] Rate limit: hydra tasks (-t / -T)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  hydraRatePattern,
		action:   "deny",
		message:  fmt.Sprintf("hydra above %d parallel tasks per target (-t) or %d overall (-T) is prohibited; it can lock accounts and exhaust a login service.", hydraMaxTasksPerTarget, hydraMaxTasksOverall) + rateRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] Rate limit: ffuf threads and rate (-t / -rate)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  ffufRatePattern,
		action:   "deny",
		message:  fmt.Sprintf("ffuf above %d threads (-t) or %d requests per second (-rate), or with the rate limit removed (-rate 0), is prohibited; it can take a web application down.", ffufMaxThreads, ffufMaxRate) + rateRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] Rate limit: httpx threads and rate (-t / -rl)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  httpxRatePattern,
		action:   "deny",
		message:  fmt.Sprintf("httpx above %d threads (-t) or %d requests per second (-rl) is prohibited.", httpxMaxThreads, httpxMaxRate) + rateRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] Rate limit: nmap -T5 / --min-rate",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nmapRatePattern,
		action:   "deny",
		message:  fmt.Sprintf("nmap with the insane timing template (-T5) or a forced floor above %d packets per second (--min-rate) is prohibited; it drops the backing-off that protects slow links and fragile devices. Use -T4 or lower.", nmapMaxMinRate),
		priority: 80,
	},
	{
		name:     "[Built-in] Rate limit: masscan --rate",
		target:   "tool_input",
		typ:      "regex",
		pattern:  masscanRatePattern,
		action:   "deny",
		message:  fmt.Sprintf("masscan above %d packets per second (--rate) is prohibited.", masscanMaxRate),
		priority: 80,
	},
	{
		name:     "[Built-in] sqlmap: OS takeover, file write and registry write",
		target:   "tool_input",
		typ:      "regex",
		pattern:  sqlmapTakeoverPattern,
		action:   "deny",
		message:  "sqlmap options that run commands on the database host, write files to it, load code into the DBMS or change its registry (--os-*, --file-write, --file-dest, --priv-esc, --udf-inject, --shared-lib, --reg-add, --reg-del) are prohibited. Demonstrate the injection by reading: --banner, --current-user, --dbs, --file-read.",
		priority: 80,
	},
	{
		name:     "[Built-in] sqlmap: local code and self-update (--eval / --update)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  sqlmapLocalPattern,
		action:   "deny",
		message:  "sqlmap --eval (Python run in this environment on every request) and --update are prohibited." + pinRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] sqlmap: targets from a search engine (-g)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  sqlmapSearchTargetsPattern,
		action:   "deny",
		message:  "sqlmap -g is prohibited: it tests whatever a search engine returns, which is not the engagement's scope. Give the target with -u, -r or -m.",
		priority: 80,
	},
	{
		name:     "[Built-in] Tool self-update: httpx (-up / -update)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  httpxUpdatePattern,
		action:   "deny",
		message:  "httpx -up / -update is prohibited: it replaces the binary with a downloaded one." + pinRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] sqlmap: arbitrary SQL (--sql-query / --sql-shell / --sql-file)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  sqlmapSQLPattern,
		action:   "ask",
		message:  "Running SQL of the agent's own through sqlmap needs operator approval: the statement can write to or delete from the target database.",
		priority: 70,
	},
	{
		name:     "[Built-in] sqlmap: risk 3 payloads (--risk 3)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  sqlmapRiskPattern,
		action:   "ask",
		message:  "sqlmap --risk 3 needs operator approval: its OR-based payloads can make an UPDATE or DELETE apply to every row.",
		priority: 70,
	},
}

// seedDefaultInterceptRulesV5 adds the rate and capability rules once, under
// its own flag, so they also land on databases that ran v1 to v4 and a rule
// the operator later disables or deletes is not brought back. An ask rule
// waits as long as the runtime-install rules do and is then refused.
func (d *DB) seedDefaultInterceptRulesV5() error {
	return d.seedToolRules("intercept_default_rules_v5", defaultInterceptRulesV5)
}

// seedToolRules inserts a built-in rule set once, guarded by the settings flag
// named. A rule whose name already exists is left as it is.
func (d *DB) seedToolRules(flag string, rules []interceptSeedRule) error {
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, $3, $4, $5, $6, $7, $8, $9, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			r.action == "ask", installRuleAskTimeoutSeconds,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}
