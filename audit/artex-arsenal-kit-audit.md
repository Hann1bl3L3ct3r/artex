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

### Done fifth

| Item | What was written here |
|---|---|
| **Domain-login oracle** (so the kit's `ad-*` files could be taken) | The finding verifier's `auth_check` oracle gained two services, `ldap` and `smb`. `ldap` is a simple bind the domain controller answers, hand-rolled in BER over the connection the recording proxy pays out, as the tree's FTP and Redis authenticators already are, so no dependency was added. `smb` is an NTLM session setup through `go-smb2` that stops at session-setup and connects no tree, so it authenticates and touches no share. Two claim fields were added, `domain` and `nt_hash`, and the second proves a recovered NT hash by passing the hash, so a dump does not have to be cracked to end in a claim. The differential method is unchanged: the claimed secret is accepted, a random one for the same account is turned away, and the claimed secret is accepted again; the server supplies the random control and the agent never sees it. `oracle_auth_ad.go` reads an answer that names the state of the account (locked, disabled, expired: an NTSTATUS, or an Active Directory sub-code over LDAP) as no decision, like a transport error, so the run ends `unverifiable` with `account_cannot_log_in` and a valid secret on an account that cannot log in is never miscounted as a refusal. `go-smb2` indexes a server's message before it checks the length, in a goroutine whose panic no caller can recover; `oracle_auth_smbguard.go` reads each message first, hands the library only a checked negotiate or session-setup answer and nothing after the last one, and the verdict is taken from the status in that answer's header. |
| **Active Directory playbooks** (from the kit's six `ad-*` files) | Four skills, `playbook-ad-enumeration`, `playbook-ad-password-attacks`, `playbook-ad-credential-access` and `playbook-ad-privilege-escalation`, one for each phase a domain engagement moves through, consolidated from the kit's six files as the web playbooks were consolidated from its 281. Each names only programs the image holds (`nxc`, `certipy`, `secretsdump.py` and the other impacket scripts, `ldapsearch`, `rpcclient`, `smbclient`) and the tools an agent has here (`hash_identify` for a ticket or a dump line, `insert_assets`, `decoy_check`), and ends in an `auth_check` claim: `ldap` for a password that enumeration, spraying or cracking recovered, `smb` with `nt_hash` for a hash that a dump or a certificate yielded. A `$krb5tgs$`, `$krb5asrep$` or `NetNTLMv2` line the image cannot crack is reported without a claim, as the curated set requires. `internal/skillcheck` and `internal/toolinventory` hold them to the same rules as the rest. |

### Done sixth

| Item | What was written here |
|---|---|
| **Egress through a hop** (the idea of the kit's redirector, none of its code) | The program `artex-hop` (`cmd/artex-hop`, package `hop`) and this installation's end of it (package `hoplink`), which import nothing outside the Go standard library. A hop opens a TCP tunnel for a caller that shows its token, over TLS 1.3 to a key the caller has pinned, to a destination its scope holds, and has no other request but one that reports its scope. Against the findings: there is no command execution to confine (A-1); a hop has a key and a token made on its own host, shares nothing with another hop, and there is no relay (A-2); the scope is decided on the address the hop connects to after it resolved the name itself, a name in scope reaches public addresses only unless a range holds the address, loopback, link-local, metadata and the hop's own addresses are reached for nobody, and a hop with no scope does not start (A-3); the transport is TLS 1.3 to a pinned key, and a wrong key ends the handshake before the token is sent (A-4); nothing answers without the token and neither the answer nor the certificate names the program (A-6). The two unscored notes are answered as well: there are no jobs to stay queued, and the line that says a connection is about to be made is written before the connection, so a hop that cannot write its record opens nothing. On this side the hop is the upstream of the recording proxy, which section 4 named as the gap in the kit's design: what leaves through it is recorded, can back a claim, and is replayed by the verifier from the same address. The recorder's proxy client checks no certificate of an upstream proxy, so it is never given a hop's address: `traffic.SetUpstreamProxy` refuses one, and the address goes only to the local forwarder (`server/forward_proxy.go`), which makes the pinned connection. The proxy test and the pool's health check ask the hop itself, since the outside services they otherwise ask are in no engagement's scope; a refusal by the hop is answered 403 and is not treated as a failed proxy. See `docs/hop-egress.md`. |

### Done seventh

The first form of this record left nineteen of the kit's skills out, for three reasons: the verifier has no oracle for what eleven of them find, so a playbook could not end in a claim; planning and recon are done here by the planner and by `api-recon` and `nuclei-scan`; and four describe parts of the kit that were built here in another form or not taken. The operator then asked for them as skills of another kind.

| Item | What was written here |
|---|---|
| **Operational and methodology skills** (the topics of `pentest-internal-network`, the rest of `cloud-and-infra-security`, `mobile-security-playbooks` and `pentest-mobile`, `ai-redteam`, `code-audit-playbooks`, `reverse-engineering-playbook`, `post-exploitation`, `container-security-playbooks`, `exploit-development`, `red-team-operations`, `end-to-end-pentest`, `pentest-web-methodology`, `bugbounty-hunter`, `recon-oneliners`, `c2-operations`, `redirector-operations`, `stealth-fingerprint-control` and `decoy-honeypot-detection`) | Eighteen skills (`docs/playbook-skills.md`, section 7; the two mobile files are one skill). None is a playbook and none ends in a claim of its own, which answers the first reason: each sends a finding of a provable class to the playbook that proves it and tells the agent to say, for the rest, that the server could not check the finding. They name the tools of this tree (`record_fact`, `report_finding`, `decoy_check`, `surface_check`, `cve_lookup`, `secret_scan`, the traffic tools, `oast_token`) and not the kit's, and `redirector-operations`, `stealth-fingerprint` and `decoy-honeypot-detection` describe the hop, the request defaults and the trap detection built here, not the kit's redirector, profiles and decoy tool. `c2-operations` describes working with a server the operator runs: the Sliver adapter stays planned. They are bound by default to the worker and the pentest agent (`end-to-end-pentest` to the pentest agent only), each with a description short enough for all of them to fit the listing beside the playbooks. |
| **A class for prompt injection** (the callout case of the kit's `ai-redteam`) | The class `prompt_injection` (CWE-1427) on the `oast_callback` oracle, and `playbook-prompt-injection`. The callback must carry the sum of two numbers the server put into the replayed request: an address that is only fetched (a link preview, a crawler, a mail gateway) proves nothing about the model. |

Checked for this group: the eighteen files were compared line by line with the kit's nineteen at the reviewed commit and share skill names and four headings with them, and no other line. The kit is under the MIT licence. Every tool and skill a file names exists in this tree; the programs it names that the image lacks are listed in `docs/playbook-skills.md`, section 7. Not verified: no skill was run by a live model against a target.

### Done eighth

| Item | What was written here |
|---|---|
| **A connection to Sliver** (in place of the kit's `c2-adapters` preset; none of the kit's adapter code, and not the adapter planned below) | The entry `sliver` of the MCP catalogue (`docs/mcp-catalog.md`), written from a read of `schwarztim/sec-sliver-c2-mcp` at `261bccc474ec` (MIT), a project the kit neither holds nor names. The operator runs the Sliver client and that server on another machine, behind a gateway with a bearer token; nothing of it is shipped, installed or fetched, and the operator `.cfg` stays there. The project defines 31 tools. The 22 that reach a host or change the C2 server are listed as acting and wait for the operator: the word rule of set 10 holds five of them, and two rules of set 12 hold the listeners and the other taskings of an implant. Seven read the C2 server and pass; one of those, `sliver_creds`, hands out the credentials the server has collected, which the entry's notes say. What an implant does is sent from another machine: it is not held to the task's scope by the server, is not in the traffic record, is not paced and cannot back a claim. |

Checked for this record: the tool names were read in `src/index.ts` at the commit, and the tests account for each of the 31 (`db/intercept_mcp_rules_test.go`). Not verified: no Sliver server was installed, run or connected.

### Planned

| Item | Form |
|---|---|
| Command and control | Sliver only, written again: off unless the task opts in, approval on every tasking call, sessions bound to the task's assets. Until then the catalogue entry of the eighth record connects a Sliver the operator runs, with an approval on every tasking and none of the recording. The other three adapters are one generic REST client whose paths could not be matched to either product's API. |

### Not taken

| Item | Why |
|---|---|
| `tech_fingerprint` as a tool that fetches a page | Agents fingerprint with `httpx` under the built-in rules. What was worth keeping, the map from a product name to its CPE name, is in `vulnintel` and is used by `cve_lookup`. |
| `wordlist_inventory` | The agents' prompt already lists the word lists of the image, and `internal/toolinventory` keeps that list true. |
| `ssti_probe`, `xss_reflection_check` | The verifier's `computed_marker` and `browser_exec` oracles decide these from a request the agent crafted; a fixed probe is weaker than both and would add requests without adding proof. |
| Scanner wrappers (nmap, nuclei, ffuf, sqlmap, httpx, subfinder, dig, whois) | Agents already run these through Bash, under about thirty built-in rules that a wrapper would have to repeat. |
| Environment and stealth profiles | Nothing to port (section 4). Per-host pacing and back-off would be worth building at the recording proxy. |
| The redirector and relay as written | A-1 to A-4 and A-6. |
| The MCP presets `neurosploit` and `rea` | Each names a command to be installed in the image (`neurosploit-mcp`, `/usr/local/bin/rea-task mcp`). The kit holds neither program and names no source for them, so there was nothing to review. |
| The MCP presets `c2-adapters`, `redirector` and `redirector-relay` | They connect parts of the kit that are planned or built here in another form, or not taken (A-1 to A-4 and A-6). In place of `c2-adapters` the catalogue has an entry for another project's Sliver server (eighth record). |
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

For the fifth group (the domain-login oracle and the Active Directory playbooks) the change was reviewed before it was committed, and three defects the review found were corrected first. A server that answered the SMB negotiate with a message shorter than a header, or with a next-message offset past its end, ended the process: `go-smb2` indexes the message in its reader goroutine before it checks the length (`slice bounds out of range` at `conn.go:556` and `:557` of v1.1.0), and no caller can recover a panic there. An answer that named the state of the account was returned as a rejection, so a right password on a disabled account, and any login to a locked one, was `refuted`. And a user name written `DOMAIN\user` went to NTLM whole, so a right password was `refuted`. Verified after the correction, on Go 1.27: `go mod verify` and `go mod tidy -diff` with the two new modules, the build, `go vet` and `gofmt`, and the full isolated suite, 1489 passed, 0 failed, 7 reported skips. With the guard taken out of the path the hostile-server, trailing-bytes and damaged-answer tests end the test binary with that panic, and with it they pass; three answers the library decodes in the calling goroutine panic there and are caught. 30,000 logins against answers damaged at random ended without a panic. Against Samba 4.25 with one account on a loopback port, a password, a passed hash in the bare and the `LM:NT` form, and the `DOMAIN\user` and `DOMAIN/user` forms were `proven`; a wrong password, a wrong hash and an unknown user were `refuted`; a disabled account with the right password, a lockout the control caused and a login to an account already locked were `unverifiable` with `account_cannot_log_in`; and a wrong password on the disabled account was `refuted`. Against impacket's `smbserver`, whose failing answers the library cannot decode and where the logoff made every accepted step last fifteen seconds before the correction, the same nine base cases gave the same verdicts in a fraction of a second.

Not verified for the fifth group: a Windows domain controller. The SMB path ran against Samba and impacket's server, the LDAP path against the in-process server only, no playbook was followed by a live model, and a user principal name as the `username` of an `smb` claim was not tried against a server that takes one.

For the sixth group (egress through a hop) the packages `hop`, `hoplink` and `cmd/artex-hop` were built and tested on the same host with the race detector on. The tests hold the scope rules to a table of names and addresses, among them a name in scope that resolves to a private address, an address written as IPv4-mapped IPv6 and a name outside a scope that has no ranges, which must not be looked up. They run a hop on a loopback port whose way out is a table of documentation addresses and try it as a caller without the token, with a wrong one, over TLS 1.2 and with another key pinned. In `server` they send a plain and a TLS request through the real recording proxy, the forwarder and a hop, and check that the recorder is never given a hop's address, that a refusal is not reported as a failed proxy and an unusable hop is, and that an edit of a pool entry puts the stored token back only under the pin it was saved with. Four changes were made to the code to see a test fail, and each did: a name in scope allowed to reach a private address, the list of addresses reached for nobody switched off, any key taken in place of the pinned one, and a tunnel opened although its line could not be written to the record. The full suite on the final tree: 1520 passed, 0 failed, 7 reported skips. The image's `go-builder` stage was built with the pinned Go 1.26.10 and produced the program for amd64 and arm64, both static and with no module linked beside the standard library. The three changed files of the console pass the type check, and the linter with the warnings they had before.

It was then run: a hop in one container and a target in another on the bridge network of the test host, and this server with the hop's address as its global proxy and capture on. The target saw the hop's address where a direct request showed the host's. The hop refused seven destinations: the gateway of the bridge, loopback as an address, as a name its scope lists and over IPv6, a metadata address, its own address, and an address of the host that the scope does not hold. Three paths without the token, and a `CONNECT` with none and with a wrong one, were answered 404 with no header and no body that names the program; a TLS 1.2 handshake was refused; and `curl` went through with the pin given as `--proxy-pinnedpubkey` and ended in the handshake with another. Through the recording proxy the request in scope arrived from the hop's address and the two outside it failed, with one log line each. The settings API showed the address with its token masked, the proxy test reported the hop, the address it was reached at and its scope, an edit of the pool entry with the masked address was taken and one with another pin or with none was refused, and with the hop stopped the same request failed and the test named the hop as unreachable. The token was in neither the server's log, nor any answer of the pool API, nor the hop's record, which had 15 lines, nine of them refusals. In a browser, on a build with the console in it, the settings page showed the saved address with its token masked, and after Test proxy the row of the proxy read `via HOP` and `sends only to` with the hop's scope; the token was nowhere in the page.

Two defects were found on a read of every place that reads the proxy address, after the first full run, and were corrected before the last one. An edit of a pool entry that holds a hop was refused, because the masked address the console sends back was judged before the stored token was put back, and the same merge would have put the token into an address with another pin or with none. And a hop configured while the local forwarder was not running left the recording proxy with no upstream, which is a direct connection; it is now given one that fails.

Not verified for the sixth group: a hop across the internet or behind address translation, a target reached over IPv6, a pool that rotates away from a hop that went down in the middle of a task (the forwarder's report of it is tested, the rotation under a running task is not), a task run by a live model through a hop, and the arm64 program beyond its version.

Not verified: the trap detector against content served by a real deception product (the tests use
files written for them), the MCP tool-name rule against the tool lists of real servers other than the
ones named in its tests, and a task run by a live model.
