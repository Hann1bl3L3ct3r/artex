package db

import "fmt"

// Rules for nuclei.
//
// nuclei is the one tool in the image with a supply chain of its own at run
// time. Left alone it downloads its template repository on first use, checks
// for a newer engine and newer templates on every run, sends out-of-band
// callbacks through its vendor's public servers, and has flags that load
// templates from a URL, generate one with a cloud service, upload results to a
// cloud dashboard and take targets from search engines. A template is not
// inert data either: the code protocol runs commands on the scanning host.
//
// The image closes the default paths: the templates are baked in from one
// pinned commit, and the wrapper runs nuclei with the update check off,
// out-of-band templates off and the image's own Chromium for headless
// templates (image/tool-defaults.txt). The rules here deny the flags that
// would open them again, and put a ceiling on rate and concurrency as the v5
// rules do for the other tools.
//
// Flag names were read from `nuclei -h` of the shipped version (3.11.1). Its
// flags take one dash or two, and a value after a space or an equals sign.
//
// Not matched: a template the agent wrote or saved and runs with -t. Without
// -code a template can only send requests, read files where -lfa allows and
// drive the browser, which the agent can do from Bash already; and a pattern
// cannot tell a path relative to the baked templates from one relative to the
// working directory. Also not matched: limits and switches set in a file
// (-config, -tp), as for the other tools.
const (
	// Requests per second (-rl), templates in parallel (-c) and hosts in
	// parallel per template (-bs). The ceilings are nuclei's own defaults; the
	// image starts below them.
	nucleiMaxRate        = 150
	nucleiMaxConcurrency = 25
	nucleiMaxBulkSize    = 25
)

const (
	// nucleiFlag is everything up to a flag's name: the command, the rest of
	// the same command, and the dash or two. The name must be followed by
	// whitespace, so a path under /opt/nuclei-templates given to grep or ls is
	// not read as the command.
	nucleiFlag = `\bnuclei(?:\s|\s` + commandRest + `\s)--?`

	// flagEnd ends a flag name, so -up does not match -upload-something and
	// -ai does not match -ais.
	flagEnd = `(?:[^\w-]|$)`

	// -code enables the code protocol. The image ships no such templates, so
	// this only matters for one written or fetched during the test.
	nucleiCodePattern = nucleiFlag + `code` + flagEnd

	// -up and -ut replace the engine and the templates with downloaded ones,
	// -ud moves the template directory, and -reset deletes the configuration
	// and the baked templates.
	nucleiUpdatePattern = nucleiFlag + `(?:up|update|ut|update-templates|ud|update-template-dir|reset)` + flagEnd

	// Templates and workflows fetched from a URL, and -ai, which sends a prompt
	// to a cloud service and runs the template it returns.
	nucleiRemoteTemplatePattern = nucleiFlag + `(?:turl|template-url|wurl|workflow-url|ai|prompt)` + flagEnd

	// Results, and with them the client's findings, uploaded to the vendor's
	// cloud dashboard.
	nucleiCloudPattern = nucleiFlag + `(?:pd|dashboard|pdu|dashboard-upload|cup|cloud-upload|tid|team-id|sid|scan-id|auth)` + flagEnd

	// The uncover engine asks search engines for hosts and scans what they
	// return. That is not the engagement's scope, and the query goes to a
	// third party.
	nucleiSearchTargetsPattern = nucleiFlag + `(?:uc|uncover|uq|uncover-query|ue|uncover-engine)` + flagEnd

	// The wrapper's switches turned back off: -duc=false brings the update
	// check back, -ni=false the public interactsh servers, -sc=false a browser
	// nuclei downloads for itself. Go's flag parser reads these spellings as
	// false.
	nucleiDefaultsOffPattern = nucleiFlag +
		`(?:duc|disable-update-check|ni|no-interactsh|sc|system-chrome)=(?:0|f|F|false|False|FALSE)` + flagEnd

	// Templates tagged dos are left out of a scan by nuclei's own ignore list.
	// Naming the tag, or including it with -itags, runs them.
	nucleiDosPattern = nucleiFlag + `(?:tags|itags|include-tags)` + flagValue + `["']?(?:[\w.-]+,)*dos` + flagEnd
)

var nucleiRatePattern = nucleiFlag + `(?:` +
	`(?:rl|rate-limit)` + flagValue + intAbove(nucleiMaxRate) +
	`|(?:rlm|rate-limit-minute)` + flagValue + intAbove(nucleiMaxRate*60) +
	`|(?:c|concurrency)` + flagValue + intAbove(nucleiMaxConcurrency) +
	`|(?:bs|bulk-size)` + flagValue + intAbove(nucleiMaxBulkSize) + `)`

const nucleiPinSuffix = " The image runs nuclei at a fixed version with a fixed, reviewed template set."

// defaultInterceptRulesV6 is the nuclei rule set. All of it denies, at
// priority 80 with the other built-in denials.
var defaultInterceptRulesV6 = []interceptSeedRule{
	{
		name:     "[Built-in] Rate limit: nuclei rate and concurrency (-rl / -c / -bs)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiRatePattern,
		action:   "deny",
		message:  fmt.Sprintf("nuclei above %d requests per second (-rl), %d templates in parallel (-c) or %d hosts in parallel (-bs) is prohibited.", nucleiMaxRate, nucleiMaxConcurrency, nucleiMaxBulkSize) + rateRuleSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] nuclei: code templates (-code)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiCodePattern,
		action:   "deny",
		message:  "nuclei -code is prohibited: code templates run commands in this environment, not on the target.",
		priority: 80,
	},
	{
		name:     "[Built-in] Tool self-update: nuclei engine and templates (-up / -ut / -ud / -reset)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiUpdatePattern,
		action:   "deny",
		message:  "Updating nuclei or its templates, moving the template directory or resetting it is prohibited." + nucleiPinSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] nuclei: templates from a URL or an AI service (-turl / -wurl / -ai)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiRemoteTemplatePattern,
		action:   "deny",
		message:  "nuclei templates loaded from a URL (-turl, -wurl) or generated by a cloud service (-ai) are prohibited: a template is code for the scanner, and -ai sends the prompt to a third party." + nucleiPinSuffix,
		priority: 80,
	},
	{
		name:     "[Built-in] nuclei: results uploaded to the vendor cloud (-pd / -pdu / -cup)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiCloudPattern,
		action:   "deny",
		message:  "Uploading nuclei results to the vendor's cloud dashboard is prohibited: findings about the target would leave the engagement. Write them to a file with -o or -jsonl.",
		priority: 80,
	},
	{
		name:     "[Built-in] nuclei: targets from a search engine (-uc / -uq / -ue)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiSearchTargetsPattern,
		action:   "deny",
		message:  "nuclei's uncover engine is prohibited: it scans whatever a search engine returns, which is not the engagement's scope. Give the targets with -u or -l.",
		priority: 80,
	},
	{
		name:     "[Built-in] nuclei: image defaults switched off (-duc=false / -ni=false / -sc=false)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiDefaultsOffPattern,
		action:   "deny",
		message:  "Turning nuclei's update check, public interactsh servers or self-installed browser back on is prohibited. An operator who runs an interactsh server for the engagement can set it in /app/tool-defaults.txt.",
		priority: 80,
	},
	{
		name:     "[Built-in] nuclei: denial-of-service templates (dos tag)",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nucleiDosPattern,
		action:   "deny",
		message:  "Running nuclei templates tagged dos is prohibited; they are built to take the service down.",
		priority: 80,
	},
}

// seedDefaultInterceptRulesV6 adds the nuclei rules once, under its own flag.
func (d *DB) seedDefaultInterceptRulesV6() error {
	return d.seedToolRules("intercept_default_rules_v6", defaultInterceptRulesV6)
}
