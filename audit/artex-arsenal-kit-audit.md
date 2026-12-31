# artex-arsenal-kit - source review of a third-party toolkit

**Date:** 2026-12-30
**Scope:** the `JoasASantos/artex-arsenal-kit` repository: an installer that adds custom tools,
intercept rules, skills, MCP server presets, environment profiles, a command-and-control adapter and
an egress redirector to an ARTEX installation.
**Question:** does it contain a backdoor or other code that acts against the operator, and which of
its parts are worth having in this repository?

This is a source review. Nothing from the repository was built, installed or run, so no finding below
was reproduced by execution. It is not a proof that the code is free of defects.

## Verdict

**No malicious code was found.** There is no hidden destination, no encoded or obfuscated payload, no
install-time trick, no hardcoded credential and no code that behaves differently by date, host or
environment.

**It is not installed as it is.** The security problems are design weaknesses, most of them in the
redirector and its relay (section 3). The larger issue is one of this tree and not of the kit: a
custom tool or an MCP tool did not pass through the approval rules here at all, so installing thirty
of them would have put thirty commands outside the control the same commands meet through Bash.
Section 5 says what was done about that before anything else is taken.

## 1. Source

| Field | Value |
|---|---|
| Repository | `JoasASantos/artex-arsenal-kit` |
| Reviewed head | `413aab2` |
| Size | 682 files |
| Written for | a later release line of the original project (0.7.x) than the `v0.3.32` this repository imports |

## 2. Method

The clone was kept in a directory of its own, read only, and nothing in it was executed. The scripts
used to read it were kept elsewhere and run with Python's isolated mode.

| Part | Coverage |
|---|---|
| The installer, `c2/`, `redirector/` | read in full |
| The 29 custom tool scripts (embedded in the installer as text, extracted for reading) | read in full |
| Intercept rules, MCP presets, environment profiles, install wrappers | read in full |
| The decoy and stealth skills | read in full |
| The other skill files (595 Markdown files in all) | swept by pattern; about 10 read; every file name listed |
| Binary files: one PNG, three PDFs | structure checked: no scripts, no automatic actions, no embedded files, no data after the end marker. Byte sequences that look like a script marker occur only inside compressed streams |
| Other documents and the tests | skimmed |

## 3. Findings

Scores are CVSS v3.1 and describe the code as the kit ships it.

| # | Finding | CVSS v3.1 |
|---|---|---|
| A-1 | **Redirector command execution is not confined.** The scope check looks only for URLs and IPv4 literals in the text of the command, and the allowlist checks only the first word, while the examples allow `bash`, `sh` and `python3`. Whoever holds the token runs any command on the hop, to any destination. | 8.8 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (the token is needed; full control of the hop) |
| A-2 | **One hop can act as another.** The agent token of the relay falls back to the API token when it is not set, and a hop can poll under any agent name. A compromised hop can task the others or take their jobs. | 9.9 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` (crosses from one hop to the rest) |
| A-3 | **Scope is decided on the name, not on the address.** The resolved address is never checked, and an empty scope list allows everything. `allow_private: false` is passed by a name that resolves to loopback or to a cloud metadata address. | 8.5 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` (request forgery from the hop) |
| A-4 | **The relay has no transport security.** Its configuration has certificate fields that nothing reads, and the examples bind every interface. Tokens, commands and output travel in clear text. | 8.1 `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` (needs a position on the path) |
| A-5 | **File paths are checked by prefix without being normalised** in `ffuf_fuzz`, `jwt_crack` and `cve_lookup`, so a path that starts inside the workspace and climbs out of it reads any file. `ffuf_fuzz` then sends each line of that file to the target. | 5.9 `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` (needs the agent steered by content from a target) |
| A-6 | **A hop identifies itself.** `/health` answers without a token and the `Server` header names the product. | 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |

Not scored:

- A relay job that timed out stays queued and runs on the hop's next poll.
- Regular expressions supplied by the caller can stall the redirector.
- Both audit logs are best effort: a write that fails is not an error.
- The command-and-control adapter formats values into console lines and argument lists, which allows
  argument injection.
- The `c2_*` tools have no scope check and no approval step.
- The check for swapped bytecode in the kit's `decoy_detect` compares the size recorded in a `.pyc`
  with the source beside it. Python makes that comparison itself and recompiles on a mismatch, so the
  check finds nothing Python would run. What Python does run without looking is bytecode marked as
  unchecked; that is what the detector written here looks for.

## 4. Fit with this tree

- **Compatible as they are:** custom tools (the same convention: parameters as JSON on standard input
  and mirrored to `TOOL_` variables), intercept rules, skills, and the MCP API.
- **The environment profiles do nothing here.** None of the 12 variables they set is read by this
  tree's code. Pacing, sandboxing and the rest belong to the later release line the kit was written
  for.
- **Most of the stealth profile is already the default here.** Requests carry a current browser
  User-Agent, and there is no assessment label to remove.
- **Traffic through the redirector does not pass the recording proxy.** Nothing sent that way is
  recorded, so there is no proof replay, no decoy signal and no firewall classification for it.
- **Custom and MCP tools were outside the approval rules.** See section 5.
- **The skills are mostly another framework's prompt templates.** 541 of the 595 files carry unfilled
  placeholders such as `{target}` and `{recon_json}` and their own finding format, 51 are exact
  duplicates (197 KB), three are in Portuguese, and 547 contain characters outside ASCII, which this
  tree's English check refuses.

## 5. What this repository does with it

Excluded by the operator before the review: the cross-platform installer (this tree has its own
build) and the "zero secrets, zero client data" validator (authorised testing needs the client's data
for notification).

No file of the kit was copied. What is taken is written again on this tree.

### Done first (this change)

| Item | What was written here |
|---|---|
| **Custom and MCP tools under the approval rules** (prerequisite) | A deferred tool is called through the SDK's dispatcher, `ExecuteExtraTool`, which names the tool in its input and runs it without raising another event. Every MCP tool and every custom tool marked deferred is called that way, so the guard saw only the dispatcher's name: such a tool could not be put into the rule scope, and no rule could match it. The guard now applies the rules to the tool that will run and to its parameters. The scope gained two classes, `@custom` and `@mcp`, which stand for every custom tool and every tool of an MCP server (the built-in browser excepted), including tools defined later. The agent tools that define a custom tool or an MCP server enter the rules by default. A scope saved before this change gets the additions once. An agent can no longer change the built-in browser server or give its name to another server. |
| **Trap detection** (from the idea of the kit's `decoy_detect`) | `decoy/artifact.go`: a git configuration that makes git run a program, a serialized Python object that names a callable which runs a command, compiled Python marked to be loaded without a check against its source, an active git hook. Read from recorded responses and, through `decoy_check` with a path, from files in a working directory. Nothing is executed, loaded or parsed by the tool the content is meant for. See `docs/decoy-detection.md`, section 3.7. The kit's URL-side checks were not taken; the detection already here is stronger. |
| **Rules** (from two of the kit's six) | `git clone` at run time; download from a code host or an exploit archive; repository dumpers; loading a serialized object; running a `.pyc`; an MCP tool whose name says it runs a command. All ask the operator. The kit's install and pipe-to-shell rules were already covered here, and the secrets its deny rule protects are already removed from the environment at start. |

### Done second

| Item | What was written here |
|---|---|
| **`cve_lookup`** (from the kit's `cve_lookup` and the product table of its `tech_fingerprint`) | The package `vulnintel`: the NVD CVE API 2.0 by CPE name and version, FIRST's EPSS scores, and an order of urgency (in CISA's catalogue of exploited vulnerabilities, then a public exploit reference, then the CVSS score). A banner is read into products by a table written for this tree. The API key is a server setting that no agent sees, where the kit's script took it as an argument of the call, which puts the key in the model's context. The tool takes no file path, so A-5 has nothing to act on. A query leaves with product names, versions and CVE IDs only, and one that holds a term of the task's scope is refused. |
| **Offline helpers** (from `jwt_decode`, `jwt_alg_none`, `jwt_crack`, `hash_identify`, `payload_encode`, `secret_scan`) | The package `offline` and four tools: `jwt_token`, `hash_identify`, `encode_payload`, `secret_scan`. Every path is resolved to its real path and confined to the working directory or the image's word list directory, links included (A-5). A word-list search is bounded in time and in how many run at once, because it runs in the server process. `secret_scan` masks what it shows and marks a canary token, using the detector of `docs/decoy-detection.md`. |
| **Probes** (from `cors_check`, `open_redirect_check`, `graphql_introspect`, `s3_bucket_check`, `subdomain_takeover_check`, `dns_axfr_check`, `tls_inspect`) | The package `probe` and one tool, `surface_check`, with seven checks. The kit's scripts sent their own requests, with a fixed host (`evil.example`) in the payload and the script's own reading as the result. Here a check opens no connection: the server holds each request to the task's scope rules and the local-address guard (the weakness of A-3 is not repeated: an empty allow list does not switch the guard off), paces it, sends HTTP through the recording proxy and names the exchange. Every made-up host is random and under a reserved domain. Five oracles were added to the finding verifier (`cors_grant`, `schema_introspection`, `bucket_listing`, `zone_transfer`, `tls_handshake`), so a finding of a check is proven by the server with values of its own. `subdomain_takeover` ends as a candidate and claims nothing on a third party's service. See `docs/agent-helper-tools.md`. |

### Done third

| Item | What was written here |
|---|---|
| **Playbook skills** (from the topics of `vulnerability-playbooks`, `web-exploitation`, `web-payloads-advanced`, `cve-research-fingerprint` and the storage and TLS files of `cloud-and-infra-security`) | Nine skills, `playbook-*`, one for each family of claims the finding verifier proves: code execution, query injection, request forgery and external entities, file read, access control, script injection, credentials, exposed surface, and known vulnerabilities of a fingerprinted product. The kit's files were used as a list of topics and nothing else: each playbook was written for this tree, names only programs the image holds and the tools an agent has here, and ends in the claim for its class with the rules that make the server accept it. The 281 files of the kit's largest directory became nine playbooks because the kit splits by payload (`sqli_blind`, `sqli_error`, `sqli_time`, `sqli_union`) and repeats files across directories, where a playbook here covers what one family of oracles proves. A new check, `internal/skillcheck`, fails the tests when a playbook holds a fill-in field, a character outside ASCII, a placeholder that is not the verifier's, a claim the verifier rejects, or the name of a tool this build does not have. The first two are defects section 4 found in the kit's files, held here as rules. The same change fixes a defect of this tree: a default skill an operator switched off came back at the next start. See `docs/playbook-skills.md`. |

### Done fourth

| Item | What was written here |
|---|---|
| **MCP catalogue** (in place of seven of the kit's twelve presets) | The package `mcpcatalog`: seven entries, for Ghidra, IDA Pro, radare2, Binary Ninja, Frida, Burp Suite and Metasploit, each written from the source of the MCP project it names at a recorded commit (`UPSTREAM.md`). The kit's presets for these seven could not be used: six named a stdio command to be started inside the image, which has neither the commands nor the programs behind them, and the Burp preset pointed at a path Burp does not serve with a `Host` header Burp rejects. Here every entry is a remote server the operator starts where the program runs; two projects speak stdio only and their entries put a gateway in front. Nothing is shipped, installed or fetched, and an entry is not a row in the database: `GET /api/mcp/catalog` lists the entries with the address from this host and whether the port accepts a connection, and the console's add form offers them as buttons that fill in the form and show the entry's notes. A server added from an entry is saved switched off and is visible to no agent until agents are ticked for it; the console asks it for its tools as it is switched on. Each entry says whether its server authenticates (four do not) and lists the tools that act on a system. Three approval rules (rule set 10) ask the operator before an MCP tool sends a request from another machine, drives a process or ends a session, or changes another program's settings; with the word rule of the first group they hold every tool an entry lists, and a test fails when an entry lists a tool no rule holds. `mcpcatalog.Check` refuses an entry that carries a secret, hides that it has no authentication, or lists no acting tool for a server that acts. See `docs/mcp-catalog.md`. |

### Planned, in this order

| Item | Form |
|---|---|
| Egress through a hop | The idea only: an authenticated forwarder used as the recording proxy's upstream, scoped by resolved address, with no remote command execution (A-1 to A-4, A-6). |
| Command and control | Sliver only, written again: off unless the task opts in, approval on every tasking call, sessions bound to the task's assets. The other three adapters are one generic REST client whose paths could not be matched to either product's API. |

### Not taken

| Item | Why |
|---|---|
| `tech_fingerprint` as a tool that fetches a page | Agents fingerprint with `httpx` under the built-in rules. What was worth keeping, the map from a product name to its CPE name, is in `vulnintel` and is used by `cve_lookup`. |
| `wordlist_inventory` | The agents' prompt already lists the word lists of the image, and `internal/toolinventory` keeps that list true. |
| `ssti_probe`, `xss_reflection_check` | The verifier's `computed_marker` and `browser_exec` oracles decide these from a request the agent crafted; a fixed probe is weaker than both and would add requests without adding proof. |
| Scanner wrappers (nmap, nuclei, ffuf, sqlmap, httpx, subfinder, dig, whois) | Agents already run these through Bash, under about thirty built-in rules that a wrapper would have to repeat. |
| Environment and stealth profiles | Nothing to port (section 4). Per-host pacing and back-off would be worth building at the recording proxy. |
| The redirector and relay as written | A-1 to A-4 and A-6. |
| Skills for Active Directory, internal networks, cloud identity, mobile, AI systems, source review, reverse engineering, post-exploitation and containers (`ad-*`, `pentest-internal-network`, the rest of `cloud-and-infra-security`, `mobile-security-playbooks`, `pentest-mobile`, `ai-redteam`, `code-audit-playbooks`, `reverse-engineering-playbook`, `post-exploitation`, `container-security-playbooks`, `exploit-development`, `red-team-operations`) | The verifier has no oracle for what they find, so a playbook could not end in a claim: its findings would rest on the agent's word, which is what the curated set exists to avoid. The six `ad-*` files are the best written of the kit and are the first to take once there is an oracle for a domain login. Web flaws without an oracle (request smuggling, cache poisoning, race conditions, business logic) have no playbook for the same reason. Where the method of a playbook can itself end in a result without an oracle (a forged token that is accepted, a login form, a blind stored script), the playbook says how to report it without a claim. |
| Methodology and recon skills (`end-to-end-pentest`, `pentest-web-methodology`, `bugbounty-hunter`, `recon-oneliners`) | Planning and recon are done here by the planner and by the `api-recon` and `nuclei-scan` skills. The two long methodology files exist in English and in Portuguese and are a checklist of the classes the playbooks cover. |
| `c2-operations`, `redirector-operations`, `stealth-fingerprint-control`, `decoy-honeypot-detection` | They describe parts of the kit that are planned below, not taken, or already built here (`docs/decoy-detection.md`). |
| The MCP presets `neurosploit` and `rea` | Each names a command to be installed in the image (`neurosploit-mcp`, `/usr/local/bin/rea-task mcp`). The kit holds neither program and names no source for them, so there was nothing to review. |
| The MCP presets `c2-adapters`, `redirector` and `redirector-relay` | They connect parts of the kit that are planned below in another form or not taken (A-1 to A-4 and A-6). |
| The installer and the secrets validator | Excluded by the operator. |

## 6. Verification

The review ran nothing from the kit. What was written here was built and tested on a Linux host with
Go 1.26 and PostgreSQL 17; `CHANGELOG.md` and `docs/decoy-detection.md` (section 11) name the tests.

Beyond the tests, the pickle detector was run over 3,140 objects written by Python 3.14 in all six
protocols, plain, optimized and base64-encoded: each one that calls a listed callable was reported
(`os.system`, `os.popen`, `subprocess`, `eval`, `exec`, `__import__`, alone and nested in data), and
none of 2,766 pickles of data was, among them bound methods, dataclasses with a field called
`system`, and strings and byte values that contain the bytes of a reference. Every pickle fixture of
the tests (24, among them the ones written to get past a scanner) was loaded in Python with the
command callables replaced by recorders, which confirmed that the hostile ones call what they are
said to and the others call nothing. Git 2.53 was seen to run a `core.fsmonitor` value on
`git status` in a scratch repository.

The second group was built and tested the same way. `cve_lookup` was run from that host against the
public NVD and EPSS services for four products and two CVE IDs (an Apache HTTP Server 2.4.49 lookup
ranks CVE-2021-41773 and CVE-2021-42013 first, both in the exploited catalogue). Every claim a check
of `surface_check` produces is handed to the real verifier in `probe/probe_test.go`, and
`server/probe_test.go` sends a check through a listening recording proxy, reads the exchange back
from the traffic store and has the verifier prove the claim.

Not verified for the second group: the checks against a real cloud storage provider, a real hosted
service's page for an unclaimed name or a public name server; the alias lookup against a live
resolver; `cve_lookup` with an API key.

The third group, the playbooks, is text. `internal/skillcheck` was run on the same host: every claim the playbooks show is accepted by `verify.ParseClaim` and `Validate`, and the check was seen to fail when two playbooks were changed for one run to hold a fill-in field, a resource the verifier does not know, a script payload without the verifier's function and a tool name that does not exist; the files were then put back. For this group the names of all 595 skill files of the kit were listed and each directory's size, name and description read; two more files were read in full.

Not verified for the third group: a playbook followed by a live model, and the claims against a real target (the tests check their structure; what each oracle proves is tested in `verify/`).

The fourth group, the MCP catalogue, was written from a read of seven projects, each cloned at the commit `UPSTREAM.md` records and not run: the transport, port, path, flags, authentication and tool names of every entry come from that source and not from a README or from the kit. It was built and tested on the same host. The tests hold the seven entries to the catalogue's rules and break one field at a time to see each rule fail; check what each of the three approval rules matches and lets pass, and that every tool an entry lists as acting is held by a built-in rule under any server name; and call the API through the server's own routes against a database, where listing the catalogue creates no server and a server saved from an entry is visible to no agent. The connection check was run against a real listener and was seen to send no byte. The console's picker was used in headless Chromium against the binary built with the console and a database of its own (37 checks): an entry fills in the form and shows its notes, a bearer entry is not saved without its token, a server saved from an entry is off and visible to no agent, and switching it on with nothing at its address reports the failed connection at once.

Not verified for the fourth group: a connection to any of the seven servers. None was installed or run, so an entry's address, headers and tool names are as the source reads and not as a running server answered.

Not verified: the trap detector against content served by a real deception product (the tests use
files written for them), the MCP tool-name rule against the tool lists of real servers other than the
ones named in its tests, and a task run by a live model.
