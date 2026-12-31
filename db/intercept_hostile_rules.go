package db

import "fmt"

// Host-protection rules defend the operator's container and host against
// container-escape attempts or runtime secret theft if a hostile target
// prompt-injects an agent. All rules remain ordinary [Built-in] rows that the
// operator can edit, disable, or delete.
//
// The escape primitives are held for the operator (ask) and not refused
// outright. A rule that reads the text of a tool call cannot tell this host from
// a target: "ls -la /var/run/docker.sock" typed into a shell on a compromised
// container, "cat /proc/1/environ" sent over ssh, and the file-inclusion payload
// "?file=../../proc/self/environ" are everyday steps of an authorized test, and
// they carry the same strings as an attempt on the operator's own host. Refused
// with no way to approve, those steps could not be done at all. An ask that
// nobody answers is refused when its wait runs out.
const (
	// Docker socket, host PID-1 root/namespaces/fd/environ, process environments,
	// nsenter, chroot /, and bind mounts. The environment of any process counts,
	// however the process is named: a number, self, a glob or a variable.
	hostEscapePattern = `(?i)(?:/var)?/run/docker\.sock\b` +
		`|/proc/1/(?:root|ns|fd|environ)\b` +
		`|/proc/[^/\s"']+/environ\b` +
		`|\bnsenter\b` +
		`|\bchroot\s+/` +
		`|\bmount\b[^;&|\n\\]{0,80}(?:--bind\b|-o\s+[^\s;&|\\]*\bbind\b)`

	// Operator runtime secrets inside the ARTEX container itself: the JWT
	// signing key, container config.json, and host .env.safe file. The names of
	// the key and of .env.safe are ARTEX's own. /app/config.json is a path any
	// web application may serve, so it counts only where it is a path on this
	// machine and not the tail of a URL or of a longer path.
	runtimeSecretsPattern = `(?i)/app/(?:keys/)?jwt\.key\b` +
		`|(?:^|[^a-z0-9._~%/:-]|file://)/app/config\.json\b` +
		`|(?:^|[\s"'=/])\.env\.safe\b`

	// What v0.4.0 and v0.5.0 seeded. upgradeHostProtectionRules looks for these
	// to tell a row nobody edited from one the operator changed.
	hostEscapePatternV9 = `(?i)(?:/var)?/run/docker\.sock\b` +
		`|/proc/1/(?:root|ns|fd|environ)\b` +
		`|/proc/(?:[0-9]+|self)/environ\b` +
		`|\bnsenter\b` +
		`|\bchroot\s+/` +
		`|\bmount\b[^;&|\n\\]{0,80}(?:--bind\b|-o\s+[^\s;&|\\]*\bbind\b)`
	runtimeSecretsPatternV9 = `(?i)/app/(?:keys/)?jwt\.key\b` +
		`|/app/config\.json\b` +
		`|(?:^|[\s"'=/])\.env\.safe\b`

	hostEscapeRuleName     = "[Built-in] Host protection: container escape primitives"
	runtimeSecretsRuleName = "[Built-in] Host protection: ARTEX runtime secrets and keys"
	hostEscapeRuleMessage  = "This call names a host or container escape primitive (docker.sock, /proc/1/root, /proc/<pid>/environ, nsenter, chroot /, or a bind mount). It is held for the operator: on the ARTEX host itself it is not allowed; against an in-scope target the operator can approve it."
)

// defaultInterceptRulesV9 seeds built-in host-escape and runtime-secret
// protection rules.
var defaultInterceptRulesV9 = []interceptSeedRule{
	{
		name:     hostEscapeRuleName,
		target:   "tool_input",
		typ:      "regex",
		pattern:  hostEscapePattern,
		action:   "ask",
		message:  hostEscapeRuleMessage,
		priority: 95,
	},
	{
		name:     runtimeSecretsRuleName,
		target:   "tool_input",
		typ:      "regex",
		pattern:  runtimeSecretsPattern,
		action:   "deny",
		message:  "Accessing ARTEX runtime keys (/app/keys/jwt.key, /app/jwt.key) or .env.safe is prohibited.",
		priority: 95,
	},
}

// seedDefaultInterceptRulesV9 adds the host-protection rules once, under its
// own settings flag so upgraded databases receive them automatically.
func (d *DB) seedDefaultInterceptRulesV9() error {
	return d.seedToolRules("intercept_default_rules_v9", defaultInterceptRulesV9)
}

// upgradeHostProtectionRules brings the two host-protection rows of a database
// seeded by v0.4.0 or v0.5.0 to the patterns above, once. A row is changed only
// while it still holds exactly what was seeded: a pattern or an action the
// operator edited stays as the operator left it, and so does the enabled switch.
func (d *DB) upgradeHostProtectionRules() error {
	const flag = "intercept_host_protection_rules_v2"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	if _, err := d.Exec(`
UPDATE intercept_rules
   SET pattern=$3, action='ask', message=$4, timeout_enabled=true, timeout_seconds=$5, timeout_action='deny'
 WHERE name=$1 AND pattern=$2 AND action='deny'`,
		hostEscapeRuleName, hostEscapePatternV9, hostEscapePattern, hostEscapeRuleMessage, installRuleAskTimeoutSeconds); err != nil {
		return fmt.Errorf("rule %q: %w", hostEscapeRuleName, err)
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$3 WHERE name=$1 AND pattern=$2`,
		runtimeSecretsRuleName, runtimeSecretsPatternV9, runtimeSecretsPattern); err != nil {
		return fmt.Errorf("rule %q: %w", runtimeSecretsRuleName, err)
	}
	return d.SetSetting(flag, "done")
}
