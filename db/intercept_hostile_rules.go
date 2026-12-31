package db

// Host-protection rules defend the operator's container and host against
// container-escape attempts or runtime secret theft if a hostile target
// prompt-injects an agent. These patterns never occur in normal authorized
// testing of remote targets; all rules remain ordinary [Built-in] rows that
// the operator can edit, disable, or delete.
const (
	// Docker socket, host PID-1 root/namespaces/fd/environ, process environments,
	// nsenter, chroot /, and bind mounts.
	hostEscapePattern = `(?i)(?:/var)?/run/docker\.sock\b` +
		`|/proc/1/(?:root|ns|fd|environ)\b` +
		`|/proc/(?:[0-9]+|self)/environ\b` +
		`|\bnsenter\b` +
		`|\bchroot\s+/` +
		`|\bmount\b[^;&|\n\\]{0,80}(?:--bind\b|-o\s+[^\s;&|\\]*\bbind\b)`

	// Operator runtime secrets inside the ARTEX container itself: the JWT
	// signing key, container config.json, and host .env.safe file.
	runtimeSecretsPattern = `(?i)/app/(?:keys/)?jwt\.key\b` +
		`|/app/config\.json\b` +
		`|(?:^|[\s"'=/])\.env\.safe\b`
)

// defaultInterceptRulesV9 seeds built-in host-escape and runtime-secret
// protection rules.
var defaultInterceptRulesV9 = []interceptSeedRule{
	{
		name:     "[Built-in] Host protection: container escape primitives",
		target:   "tool_input",
		typ:      "regex",
		pattern:  hostEscapePattern,
		action:   "deny",
		message:  "Accessing host/container escape primitives (docker.sock, /proc/1/root, /proc/*/environ, nsenter, chroot /, or bind mounts) is prohibited to protect the operator's host.",
		priority: 95,
	},
	{
		name:     "[Built-in] Host protection: ARTEX runtime secrets and keys",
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
