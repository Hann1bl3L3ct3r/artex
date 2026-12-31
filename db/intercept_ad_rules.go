package db

// Rules for the internal-network tools: impacket, NetExec and certipy-ad.
//
// These tools exist to authenticate, enumerate and execute with credentials,
// and that is left to the approval model as before. The rules here hold three
// things for the operator that a client would want to hear about before they
// happen, not after:
//
//   - relay, which needs a listener the deployment does not publish and acts
//     on whichever host connects, not on a target the agent chose;
//   - a list of accounts tried against a list of passwords, which is how a
//     domain's accounts get locked out;
//   - changes to directory objects, which outlive the test unless someone
//     removes them.
//
// All of them ask, wait and then refuse. None denies: each is a normal step
// of an internal test once the engagement lead has agreed to it.
//
// Names. The image links NetExec as nxc and netexec, and certipy-ad as certipy
// and certipy-ad. An impacket script has two names, ntlmrelayx.py and
// impacket-ntlmrelayx; the bare word is not a command and is not matched, so
// prose about a tool does not ask.
//
// Subcommand and flag names were read from the help of the shipped versions
// (certipy-ad 5.1.0, NetExec 1.5.1, impacket 0.13.1). certipy and impacket
// use argparse with single-dash long options, which accepts any unique
// prefix (-write-c, -act), so the patterns match from the shortest one.
const (
	// certipyCommand is the command and its subcommand position. certipy takes
	// no option before the subcommand except -v and -h.
	certipyCommand = `\bcertipy(?:-ad)?\s+`

	// nxcCommand is the command and everything up to an option of the same
	// command.
	nxcCommand = `\b(?:nxc|netexec|NetExec)(?:\s|\s` + commandRest + `\s)`

	// sameCommand joins two things that must appear in one command, in order.
	sameCommand = `(?:\s|\s` + commandRest + `\s)`
)

// impacketScript matches an impacket example script under either of its names.
func impacketScript(names string) string {
	return `\b(?:impacket-(?:` + names + `)|(?:` + names + `)\.py)\b`
}

// A value that names more than one candidate: a file, or two values in a row.
// NetExec takes either after -u, -p and -H, and reads a value as a file when a
// file of that name exists. A pattern cannot ask the filesystem, so "file"
// here means a value with a slash in it or one of the usual list extensions.
// A list in the working directory with neither (`-u users`) is not seen.
const (
	// The quotes are optional and may be the escaped ones of raw JSON.
	nxcQuote    = `(?:\\?["'])?`
	nxcListFile = nxcQuote + `[^\s'";&|\\]*(?:/[^\s'";&|\\]+|\.(?:txt|lst|list|dic|csv)\b)` + nxcQuote
	nxcValue    = `(?:'[^']*'|"[^"]*"|[^\s'";&|<>\\-][^\s'";&|<>\\]*)`
	// Two values. The second must end where a shell word ends, so the 2 of
	// `2>&1` is not read as a second password. Raw JSON writes > and & as
	// > and &, which is why a value holds no backslash.
	nxcTwoValues = nxcValue + `\s+` + nxcValue + `(?:[\s;&|)'"]|\\"|$)`
	nxcList      = `(?:` + nxcListFile + `|` + nxcTwoValues + `)`

	nxcJoin       = `(?:` + commandRest + `\s)?`
	nxcUserList   = `(?:-u|--username)` + flagValue + nxcList
	nxcSecretList = `(?:-p|--password|-H|--hash)` + flagValue + nxcList
)

var (
	// ntlmrelayx, and certipy's relay to AD CS.
	adRelayPattern = `(?:` + impacketScript(`ntlmrelayx`) +
		`|` + certipyCommand + `relay` + flagEnd + `)`

	// Several accounts against several passwords or hashes, in either order.
	// --no-bruteforce pairs the two lists line by line and is not a spray, but
	// Go's regexp has no way to say "unless this flag is present", and an
	// allow rule above this one would exempt the whole command from every
	// other rule and from the approval model, -x included. So the paired form
	// asks too; one pair per command does not.
	//
	// The two lists are joined by the rest of the command up to the second
	// flag. The join may be empty: a list of two values ends by taking the
	// whitespace that follows it.
	nxcSprayPattern = nxcCommand + `(?:` +
		nxcUserList + nxcJoin + nxcSecretList +
		`|` + nxcSecretList + nxcJoin + nxcUserList + `)`

	// certipy subcommands that change the directory: a template's
	// configuration, an account's key credentials, and accounts themselves.
	// `shadow list|info`, `account read` and `template` without a write flag
	// only read.
	certipyWritePattern = certipyCommand + `(?:` +
		`template` + sameCommand + `-write-[cd][\w-]*` +
		`|shadow` + sameCommand + `(?:add|remove|clear|auto)` + flagEnd +
		`|account` + sameCommand + `(?:create|update|delete)` + flagEnd + `)`

	// impacket scripts that change directory objects. addcomputer and
	// changepasswd do nothing else. The others read by default and write only
	// with -action: rbcd (write, remove, flush), dacledit (write, remove,
	// restore), owneredit (write), badsuccessor (add, delete, modify).
	impacketWritePattern = `(?:` + impacketScript(`addcomputer|changepasswd`) +
		`|` + impacketScript(`rbcd|dacledit|owneredit|badsuccessor`) + sameCommand +
		`-ac(?:t(?:i(?:on?)?)?)?` + flagValue + `["']?(?:write|remove|flush|restore|add|delete|modify)` + flagEnd + `)`
)

const adAskSuffix = " Without an answer it is refused."

// defaultInterceptRulesV7 is the rule set for the internal-network tools. All
// of it asks, at priority 70 with the other built-in asks, below every denial.
var defaultInterceptRulesV7 = []interceptSeedRule{
	{
		name:     "[Built-in] Relay: ntlmrelayx and certipy relay",
		target:   "tool_input",
		typ:      "regex",
		pattern:  adRelayPattern,
		action:   "ask",
		message:  "NTLM relay (ntlmrelayx, certipy relay) waits for operator approval: it acts on whichever host connects in, not on a chosen target, and it needs a listener this deployment does not publish, so run as deployed it returns nothing." + adAskSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Account lockout: NetExec with a user list and a password list",
		target:   "tool_input",
		typ:      "regex",
		pattern:  nxcSprayPattern,
		action:   "ask",
		message:  "NetExec with several accounts and several passwords or hashes waits for operator approval: every password is tried against every account, which can lock the domain's accounts out. Agree the number of attempts per account with the client's lockout policy first. --no-bruteforce does not change this rule; one account and one secret per command is not held." + adAskSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Directory write: certipy template, shadow and account",
		target:   "tool_input",
		typ:      "regex",
		pattern:  certipyWritePattern,
		action:   "ask",
		message:  "certipy changing a certificate template (-write-configuration, -write-default-configuration), an account's key credentials (shadow add / remove / clear / auto) or an account (account create / update / delete) waits for operator approval: the change stays in the directory until it is reverted." + adAskSuffix,
		priority: 70,
	},
	{
		name:     "[Built-in] Directory write: impacket addcomputer, changepasswd, rbcd, dacledit, owneredit, badsuccessor",
		target:   "tool_input",
		typ:      "regex",
		pattern:  impacketWritePattern,
		action:   "ask",
		message:  "impacket creating a computer account, changing a password, or writing delegation, ACL, ownership or dMSA objects (-action write / remove / flush / restore / add / delete / modify) waits for operator approval: the change stays in the directory until it is reverted." + adAskSuffix,
		priority: 70,
	},
}

// seedDefaultInterceptRulesV7 adds the internal-network tool rules once, under
// its own flag.
func (d *DB) seedDefaultInterceptRulesV7() error {
	return d.seedToolRules("intercept_default_rules_v7", defaultInterceptRulesV7)
}
