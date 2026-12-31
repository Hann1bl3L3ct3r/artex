package db

import "fmt"

// Rules for the external-surface tools: dnsx and subfinder. testssl.sh and
// sslscan have none; they connect to the target they are given and nothing
// else.
//
// dnsx resolves names in bulk. Left alone it sends every name to eight public
// resolvers at 100 threads with no rate limit. The image's wrapper gives it
// this container's resolver and lowered limits (image/tool-defaults.txt); the
// rule here puts a ceiling on the limits, as the v5 rules do for the other
// tools. A resolver the agent names with -r is not matched: dig @server is
// not either, and an internal test has to ask the target's own DNS server.
//
// subfinder finds subdomains by asking third-party services about a domain:
// certificate logs, passive DNS collections, search APIs. It cannot work any
// other way, so a run tells those services which domain is being looked at.
// That is the client's to agree to, and the rule holds a run for the operator.
//
// Both replace their own binary with -up, like httpx and nuclei.
//
// Flag names were read from the help of the shipped versions (dnsx 1.3.1,
// subfinder 2.17.0). Their flags take one dash or two, and a value after a
// space or an equals sign.
const (
	// dnsx: threads (-t) and queries per second (-rl). Its own defaults are
	// 100 threads and no rate limit. The queries land on one resolver, which
	// on an internal test is often the client's domain controller.
	dnsxMaxThreads = 100
	dnsxMaxRate    = 500
)

const (
	// dnsxFlag and subfinderFlag are everything up to a flag's name: the
	// command, the rest of the same command, and the dash or two.
	dnsxFlag      = `\bdnsx(?:\s|\s` + commandRest + `\s)--?`
	subfinderFlag = `\bsubfinder(?:\s|\s` + commandRest + `\s)--?`

	// -up / -update, on either tool.
	surfaceUpdatePattern = `\b(?:dnsx|subfinder)(?:\s|\s` + commandRest + `\s)--?(?:up|update)` + flagEnd

	// A subfinder run is one that is given a domain: with -d or -dL, or on
	// standard input, which is a pipe into it or a redirect. -ls, -version and
	// -h ask nobody and are not matched; -list-sources is not -list, because
	// the flag must end where its value starts.
	subfinderRunPattern = `(?:` +
		subfinderFlag + `(?:d|domain|dL|list)` + flagValue +
		`|\|\s*subfinder\b` +
		`|\bsubfinder\b` + commandRest + `<` + `)`
)

// -rl 0 and a negative -rl both mean "no limit" to dnsx, and are denied as
// ffuf -rate 0 is: they remove the image default.
var dnsxRatePattern = dnsxFlag + `(?:` +
	`(?:t|threads)` + flagValue + intAbove(dnsxMaxThreads) +
	`|(?:rl|rate-limit)` + flagValue + `(?:` + intAbove(dnsxMaxRate) + `|0+\b|-[0-9])` + `)`

// defaultInterceptRulesV8 is the rule set for the external-surface tools.
var defaultInterceptRulesV8 = []interceptSeedRule{
	{
		name:     "[Built-in] Rate limit: dnsx threads and rate (-t / -rl)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  dnsxRatePattern,
		action:   "deny",
		message:  fmt.Sprintf("dnsx above %d threads (-t) or %d queries per second (-rl), or with the rate limit removed (-rl 0, -rl -1), is prohibited; the queries land on one resolver.", dnsxMaxThreads, dnsxMaxRate) + rateRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] Tool self-update: dnsx and subfinder (-up / -update)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  surfaceUpdatePattern,
		action:   "deny",
		message:  "dnsx and subfinder -up / -update are prohibited: they replace the binary with a downloaded one." + pinRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] Third-party disclosure: subfinder",
		target:   "tool_input",
		typ:      "regex",
		pattern:  subfinderRunPattern,
		action:   "ask",
		message:  "subfinder waits for operator approval: it finds subdomains by sending the domain to third-party services (certificate logs, passive DNS, search APIs), so those services learn which domain is being assessed. Approve it when the client has agreed to passive enumeration. Without an answer it is refused.",
		priority: 70,
	},
}

// seedDefaultInterceptRulesV8 adds the external-surface tool rules once, under
// its own flag.
func (d *DB) seedDefaultInterceptRulesV8() error {
	return d.seedToolRules("intercept_default_rules_v8", defaultInterceptRulesV8)
}
