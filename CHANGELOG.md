# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/).

## [Unreleased]

### Added

- **Web search can go to your own SearXNG instance (`searxng` provider)**: web search went through a scrape of DuckDuckGo, which is rate-limited by address, or through paid APIs that need an account and receive every query under it. A new provider sends `web_search` to a SearXNG instance the operator runs. It is a setting, `searxng_url`, next to the provider choice on the settings page, with the same test button. Agents keep the same `web_search` tool, input and output, so prompts, the per-agent switch and the approval rules for `web_search` apply unchanged; ARTEX provides the tool itself for this provider (`agent/searxng_search.go`) and switches the SDK's off. The request to the instance is direct, never through the outbound search proxy or a proxy from the environment, does not follow redirects, and reads at most 4 MiB. The URL must be a plain `http(s)` base URL with no credentials, and the tool stays off until one is saved. An instance that has the JSON format disabled answers 403, and the error says which setting to change. ARTEX does not ship or start SearXNG; see [`docs/searxng.md`](docs/searxng.md).
- **The server verifies a finding itself (proof-carrying findings, phase 1)**: a finding was whatever the reporting agent said it was. `report_finding` stored it as confirmed the moment it was called, and the only thing between a hallucinated or misread result and the report was a prompt rule. `report_finding` now takes an optional `claim`: the vulnerability class, the recorded request that showed the behaviour, where the payload sits in it, and which check can reproduce it. The server replays that request with values the agent never sees and decides in code. Seven checks exist (`verify/`): `computed_marker` (the target computes the product of two random primes), `oast_callback` (a callback to a token minted for the trial; for anything but SSRF and XXE the callback must also carry a computed value, so a URL fetcher is not mistaken for command execution), `boolean_differential`, `timing_differential`, `content_match`, `identity_diff` and `redirect_target`. Which checks can prove which class is a table in code, so an agent cannot pick a weak check for a serious class. The verdict is `proven`, `refuted` or `unverifiable`, stored with every step, and returned in the tool result while the agent still holds the session; a new tool `submit_proof` lets it correct a claim (three per finding) instead of reporting twice. A finding without a claim is stored as before and reads `asserted`. The exchanges a proven verdict rests on are bound to the finding as evidence. The finding page shows the state, the claim, the verdict with its assumptions and each step, and has a "Verify now" button; `list_findings` and the planner's overview carry the state. This release is `annotate` mode: the verdict is shown and nothing is hidden, blocked or left out of a report because of it. Setting `finding_proof_mode` (Settings, "Finding verification") switches it off. Replays are real requests to the target, so each one passes the task's block and allow rules and the Repeater's address guard, goes to the recorded host only, leaves through the recording proxy when capture is on, and is limited to 20 per verification and two a second per task; a request other than GET, HEAD or OPTIONS is replayed only when the agent declared it safe to repeat, and DELETE never is. Pausing or stopping a task also stops a verification one of its agents started: the request in flight completes and no further one is sent. A verification interrupted by a restart runs again at the next start, unless its task was paused or finished in the meantime. Existing databases gain three columns on `findings` and two tables, and the `claim` parameter is added once to a stored `report_finding` schema without touching edited text or bindings (`finding_proof_tools_v1`). Limits: a feature that evaluates input by design passes `computed_marker`, and two sessions of one user or a co-owned object pass `identity_diff`; both are recorded as assumptions on the verdict. Findings with nothing to replay (raw TCP, most post-exploitation) stay `asserted`. Out-of-band proof needs the opt-in callback listener with a public URL. Stored XSS, DOM XSS and credential checks have no check yet. Task archives carry the proof state but not claims or verification history. See [`docs/proof-carrying-findings.md`](docs/proof-carrying-findings.md).
- **A task can count only what the server proved (proof-carrying findings, phase 2)**: phase 1 verified a claim and showed the verdict, and nothing depended on it: a refuted finding still closed a goal, still got a report and was still announced. `finding_proof_mode` now has a third value, `enforce`, and each task has its own proof policy, written when the task is created from the setting at that moment (or from `proof_mode` in the request) and editable on the task's overview page. Switching the setting never changes a task that is already running; a task from before the upgrade or from an archive is `annotate`. In a task that enforces proof a finding counts once the server reproduced it or the operator set its status to `confirmed`, `resolved` or `risk_accepted`, and never while it is marked `false_positive`, `ignored` or `duplicate`. Until then: the planner's `findings_total` leaves it out and `findings_not_counted` and `counts` say so; `prove_goal` refuses it, and refuses a fact for a goal that names a vulnerability class; `goal_met` is refused while such a goal is open; the report writer is not started for a candidate or a refuted finding and starts with the verdict or the acceptance; the notification of a new finding waits for the verdict and carries it, and a refuted finding is not announced; exports mark an unverified finding with a notice written by code and move refuted ones out of the counts into an appendix. The planner is woken with every verdict that arrives outside the reporting call and with the operator's decision. Two oracles are new. `browser_exec` covers reflected, stored and DOM script injection: the claim's payload calls `${XSS_FN}`, the server loads the page in the image's headless Chromium with a function of a fresh name exposed, and the finding is proven only when a frame in the target's own origin called it. Every request of that browser passes a proxy the server opens for the visit, which admits the target's host and nothing else, so what the page loads from elsewhere is never fetched. `auth_check` covers default, weak and reused credentials for SSH, FTP, PostgreSQL, Redis and HTTP Basic: the server logs in itself, then with a random password for the same account, then again, and a service that accepts any password is reported as that and not as the finding. A retest is now bound to the server's check where the finding has a claim: the retest agent gets `run_finding_oracle`, which replays the stored claim (with the same requests recorded afresh in place of the old ones when a session expired; a recording of another host or method is refused), and `record_finding_retest_result` accepts `fixed` only after a run that did not reproduce and only `reproduced` after one that did. The run never changes the finding. Two per-task options: `require_oob` asks for a received callback before a critical finding in a class that can call back counts, and `replay_delete` lets the verifier replay a DELETE whose claim declares it safe (still off by default). The findings list has a proof filter that also applies to exports and bulk actions; CSV gains three proof columns; the settings page has "Enforce proof in new tasks". Limits: a goal without a vulnerability class can still be closed with a fact; `browser_exec` checks payloads that run on load and needs the browser in the image; `auth_check` sends one login with a wrong password, so it is left out where one failed login locks an account, and has no oracle for form logins, SMB or MySQL; an `auth_check` claim stores the password it names with the claim. Existing databases gain one table and four columns; the default mode stays `annotate`. See [`docs/proof-carrying-findings.md`](docs/proof-carrying-findings.md).
- **A firewall's answer is told apart from the application's (passive WAF classification)**: a block page from a web application firewall was recorded like any other response, so an agent read a 403 as "the application validates this input" or "access control works", and the verifier could take a firewall's page for the application's answer. The recording proxy now classifies each response as it stores it. A new package `waf` recognises the refusal pages and action headers of Cloudflare, AWS WAF, Akamai, Imperva, F5 BIG-IP, ModSecurity, Sucuri, Azure WAF, FortiWeb, Wordfence, SafeLine and Alibaba Cloud WAF. It is passive and narrow: it sends nothing, it reads the status, the headers and the first 64 KiB of the body (decoding gzip, deflate, brotli and zstd first), and it classifies only a response that carries a signature of the refusal itself. A vendor's header on an ordinary page, the application's own 403 and a page that names a product do not match; two products serve their block page with HTTP 200 and are recognised by its fixed text on a small page. A classification names the signatures that matched and copies nothing the target wrote. It is stored in a table of its own (`exchange_waf`) next to the exchange, so a store from before needs no migration; an imported HAR file and a restored task archive are classified the same way. `traffic_search` rows carry `waf`, `traffic_get` opens with a note that the response is the firewall's, and the worker prompt says what follows from that: do not conclude that the application filtered the input, do not report the block page as a finding, change the form of the request, and slow down on a rate limit. The traffic page shows the vendor beside the status and, in the detail view, what matched. In the verifier, a response the firewall answered is marked on its trial, and a decision that rests on it is withdrawn with the new reason `blocked_by_firewall`: a refutation (the payload never reached the code the claim is about), a proof by difference (a firewall that passes one variant and blocks the other produces exactly the difference `boolean_differential` looks for) and a denied replay that would otherwise be explained as an expired session. A proof that rests on something a firewall cannot produce stays: a computed marker, a callback, a returned resource, a script that ran. Nothing is blocked or skipped because of a classification. The classifier is a rewrite of the one in the ARTEX-Ultra fork, reviewed in `audit/artex-ultra-audit.md`; the verifier rule, the 200-status pages, the content decoding and five of the vendors are new here. Exchanges recorded before this change are not classified. Tests: `waf` (refusals of every vendor, ten kinds of ordinary response that must not match, no response content in a classification, the scan limit), `traffic` (record, the three queries, each content coding, a block page served with 200, both agent tools, HAR import, archive restore, a store without the table), `verify` (a block is not a refutation, a firewall cannot prove a difference, a computed marker survives, nothing changes without a firewall).
- **Coverage says which kinds of problem have a record on each asset (problem-domain coverage)**: asset coverage counts an asset as tested once any fact is anchored to it, so a login page that was only fingerprinted looked as covered as one tested for injection, access control and session handling, and the planner had no figure that told them apart. `graph_overview` and the coverage card now carry `domain_gaps`: for each in-scope asset, which of nine problem domains apply to it (authentication, access control, injection, XSS, SSRF, files, business logic, exposure, network services; an endpoint, a web service, an app, a name and a bare host each get their own set) and which of those have a record. A record is a fact or finding anchored to the asset that still stands and names the domain; a goal, an intent, the operator's task statement and a dismissed fact are not records, so planning a test does not close its gap. Findings are reached through the node they hang on and through the assets they name, and only the task's own findings and those of its source tasks count. A domain is also marked proven when the server reproduced a finding of it on that asset, read from the class of the finding's claim, which is the one strong statement in the figure. The planner gets the ten assets with the widest gaps, web-facing first, with a note that travels with the data: missing means nobody wrote a result down, not that the asset is vulnerable; recorded means mentioned, not exhausted; record a negative result so the gap closes. It is a planning reference and gates nothing. The idea is from the ARTEX-Ultra fork (`audit/artex-ultra-audit.md`); that version matched keywords in any anchored text, plans included, and knew nothing of proof. Tests: word-boundary matching, every proof class maps to a domain, the applicable set per asset type, and a database test with facts, findings by both routes, a proven and then dismissed finding, an unrelated task's finding and three kinds of node that must not count.
- **Local model runtimes are offered as presets for a new LLM profile**: running the agents on a model on the operator's own machine keeps a client's data on that machine, and setting one up meant knowing each runtime's port and path. `GET /api/llm/local-runtimes` lists eight self-hosted runtimes that serve the OpenAI chat API on a well-known port (Ollama, LM Studio, llama.cpp server and LocalAI, vLLM, LiteLLM Proxy, Jan, KoboldCpp, Text generation web UI) and says which answer now, with the first model names. The new-profile form shows them as buttons that fill in the address, the format and a model. The probe goes to this machine and, when ARTEX runs in a container and `host.docker.internal` resolves to an address that is not public, to the Docker host; it asks only for the model list, sends no credential, uses no proxy, follows no redirect, and accepts only an answer in the model-list form, so another program on the same port is not taken for a model server. Model names are length-limited and must be printable. The list is from the ARTEX-Ultra fork (`audit/artex-ultra-audit.md`) without its hosted relays and its commercial router, and without its acceptance of any 401 as a detection.
- **Hosts that look like a decoy are flagged, and a proof is checked against an emulator (decoy detection)**: a honeypot or a canary token was treated like any other part of the target, so an agent could spend a task on a system that exists to be attacked, report findings that are not the client's risk, and use a planted credential that alerts the defender. The new `decoy` package recognises the defaults honeypot products ship with (Conpot, Dionaea, Cowrie, Kippo, Kojoney, SSHTroll, T-Pot, CitrixHoneypot) in recorded responses and banners, a scanner's own identification of a honeypot, AWS access keys that belong to the accounts that issue canary tokens (decoded offline from the key ID) and canarytokens addresses, a host that serves three or more unrelated kinds of secret with real content, and the port profile of a honeypot platform. The finding verifier adds a decoy control after a proof by `computed_marker` or `content_match`: one more request with the payload moved to a query parameter that does not exist, which an application ignores and an emulator still answers. Signals are stored per host (`decoy_signals`), added up to a level, listed for agents in `graph_overview` and for the operator in a "Possible decoys" card on the task overview, and a new `decoy_check` tool lets an agent check content it read outside the proxy before it uses a credential from it. It is advice throughout: nothing is paused or blocked on a signal, a fired control leaves a finding proven and adds the assumption it now rests on, and only the operator's decision (`decoy_verdicts`, `PUT /api/decoys/verdict`) tells agents to leave a host alone. No signature was checked against a running honeypot and the weights are judgement; `docs/decoy-detection.md` lists each signature with its source, how this differs from the check in ARTEX-Ultra, and the limits.
- **Content that would run code on the tester's machine is recognised (trap detection)**: a target can serve content that attacks whoever uses it in the ordinary way, and nothing looked for it. A tool that rebuilds an exposed repository downloads `.git/config` with everything else and then runs git in the result, so a configuration that sets `core.fsmonitor`, a content filter, an `ext::` remote or `core.sshCommand` to a command runs that command on the tester; a serialized Python object calls whatever it names when it is loaded; compiled Python marked as unchecked runs in place of the source beside it. The `decoy` package now reads all of these (`decoy/artifact.go`, family `trap`): from every response the recording proxy records, and from files through `decoy_check`, which takes a `path` in the agent's working directory in place of content and reports each trap with the file it is in. Nothing is executed, unpickled, imported or parsed by git, and a signal never quotes a value. A pickle is read the way the unpickler frames it, so a string that contains an opcode is data, and a call kept out of sight behind the memo, discarded values, another module's attribute or a lookup by name (`getattr`, `attrgetter`) is still found, also base64-encoded in a cookie or a field. A trap marks the host (`serves a code-execution trap`, a red mark in the "Possible decoys" card) without raising the decoy score, as a canary token does: a real server that was broken into before carries the same content. Agents are told about it even where the operator cleared the host as genuine, and the worker prompt says to treat a file from a target as data. A pickle that the tester sent and the target handed back is not reported. This is recognition of known forms and not a sandbox; `docs/decoy-detection.md` section 3.7 lists the signals and section 10 the limits. The idea comes from the `decoy_detect` tool of `artex-arsenal-kit`, reviewed in `audit/artex-arsenal-kit-audit.md`; no code was taken.
- **Agents can ask which CVEs are published for what they observed (`cve_lookup`)**: an agent that read `Apache/2.4.49` in a header had the model's memory and a web search to turn it into vulnerabilities, so it missed records newer than the model and could not tell a version inside a published range from one next to it. The new `vulnintel` package asks the National Vulnerability Database (CVE API 2.0, by CPE name and version) and FIRST's EPSS service, and the `cve_lookup` tool, for the worker and the main agent, returns candidates in order of urgency: in CISA's catalogue of exploited vulnerabilities, then with a public exploit reference, then by CVSS score, each with its vector, its EPSS probability and whether the published ranges include the version given. A banner is read into up to three products by a table of product names; a product lookup without a version leaves out records that name the product only as a platform. Only product names, versions and CVE IDs leave the server, a query that holds a term of the task's scope (a domain, an address in a scoped network, the client's name) is refused, and the requests use the web-search proxy when one is set. The NVD API key is a server setting (`nvd_api_key`) that is never returned and never shown to an agent; `cve_lookup_enabled` (on by default) removes the tool. Both are on the settings page. Lookups are spaced 6.5 s apart without a key and 0.7 s with one, and cached for twelve hours. Every answer says a candidate is not a finding. See `docs/agent-helper-tools.md`.
- **Four helpers that work on what the agent already holds (`jwt_token`, `hash_identify`, `encode_payload`, `secret_scan`)**: decoding a token, re-signing it, naming a hash, double-encoding a payload and searching a rebuilt repository for keys were each a script the agent wrote again in every task, with the mistakes that brings. The new `offline` package does them in the server and sends nothing. `jwt_token` decodes a token and lists what its form suggests testing, writes the unsigned variants and re-signs with a secret the agent holds (a cracked one, or a public key for key confusion), and tests an HMAC secret against common defaults and a word list. `hash_identify` names the formats a hash can be with the mode numbers cracking programs use, and can test the fast unsalted ones against a word list. `encode_payload` applies a chain of up to twelve conversions. `secret_scan` searches files of the working directory for private keys, cloud and service tokens and passwords in URLs and configuration, shows each hit masked, and marks a canary token as one. A word-list search runs at most 120 s, two at a time on the server. Every path is resolved to its real path and confined to the working directory or the image's word list directory, links included.
- **Fixed first-look checks that end in a claim the server proves (`surface_check`)**: the checks every web assessment starts with (a CORS grant, an open redirect, GraphQL introspection, a bucket that lists itself, a dangling alias, a zone transfer, the TLS versions) were written by hand by each agent, sent from its shell outside the task's pacing, and reported on the agent's word. The new `probe` package runs seven checks through one tool, `surface_check`, for the worker and the main agent. A check opens no connection of its own: the server holds every request to the task's scope rules, paces it with the verifier's requests, stops it when the task is paused, and sends HTTP through the recording proxy with one identity per check, so each step of the answer names its exchange in the traffic store. A result is a finding, a candidate, not found, inconclusive or out of scope, and a finding carries a claim to pass to `report_finding`. Five oracles are added to the finding verifier to prove those claims with values of its own: `cors_grant` (a fresh foreign origin is reflected together with the credentials header; a wildcard, a fixed list and the target's own subdomains are not this flaw), `schema_introspection` (the schema comes back under an alias the server has never seen), `bucket_listing` (a listing without credentials repeats a prefix it has never seen), `zone_transfer` (the zone is handed out and a made-up zone is refused) and `tls_handshake` (a handshake that offers only TLS 1.0 or 1.1 completes), with the classes `cors_misconfiguration`, `graphql_introspection`, `public_bucket_listing`, `dns_zone_transfer` and `deprecated_tls`. `subdomain_takeover` always ends as a candidate and never claims a name on a third party's service. The TLS check and its oracle go around the recording proxy, which would answer the handshake in the target's place, and use the operator's egress without the recording; a zone transfer passes the proxy as a tunnel, so neither is in the traffic store. The alias and name-server lookups use the server's resolver. Every made-up host is a random name under the reserved `example.org`. A check sends at most 24 requests in three minutes, and a transferred zone is written to a file in the working directory with a sample in the answer. Tested against targets that have each flaw and several that do not, with every claim a check produces handed to the real verifier, and end to end through a listening recording proxy. See `docs/agent-helper-tools.md` and `docs/proof-carrying-findings.md` (section 6.3).
- **Nine playbooks that end in a claim the server proves (`playbook-*` skills)**: an agent had the general rule for a claim and no method for the flaw in front of it, so the payload it recorded was often one the verifier could not replay: a fixed `7*7`, a callback that computed nothing, a shell variable in braces that the server reads as a placeholder. Nine skills now give the method for one family of flaws each and end in its claim: `playbook-code-execution`, `playbook-query-injection`, `playbook-ssrf-xxe`, `playbook-file-read`, `playbook-access-control`, `playbook-xss`, `playbook-credentials`, `playbook-exposed-surface` and `playbook-known-cve`. Each says where to look, the steps from a baseline to proof with programs the image holds, what looks like the flaw and is not, and the claim as JSON with the rules that make it pass; where a result has no oracle (an accepted forged token, a login form, a blind stored script) it says so and how to report without a claim. Together they name every class the verifier knows and show a claim for every oracle. They are visible to the worker and the pentest agent, in a new installation and from the first start after an upgrade, and add about 2.8 KB to the skill listing those agents see on every turn; a playbook itself is 5 to 7 KB and is loaded on request. They are the curated set from the review of a third-party toolkit, each written for this tree: its 595 skill files were prompt templates of another framework and none was copied (`audit/artex-arsenal-kit-audit.md`). A new package, `internal/skillcheck`, reads `skills/` the way the server does and fails the tests when a skill does not load or its description is cut in the listing, and for a playbook when a claim it shows is one the verifier rejects, when it holds a fill-in field or a placeholder that is not the verifier's, when running text names a tool, parameter, class or oracle this build does not have, or when a class or an oracle of the verifier has no playbook. `verify.Placeholders` exports the closed set the check reads. See `docs/playbook-skills.md`.
- **Eighteen skills for the work no playbook covers (operational and methodology skills)**: each of the fourteen playbooks ends in a claim the server proves; an engagement also has work that ends in no claim, and there was no method for it here. Eighteen skills are added, on the topics of the skills of `JoasASantos/artex-arsenal-kit` that the first review left out and with none of their text: four route maps (`end-to-end-pentest`, `pentest-web-methodology`, `pentest-internal-network`, `bugbounty-hunter`), recon (`recon-oneliners`), seven areas the verifier has no oracle for (`cloud-infra-security`, `container-security`, `mobile-security`, `code-audit`, `reverse-engineering`, `exploit-development`, `post-exploitation`), AI systems (`ai-redteam`), adversary simulation (`red-team-operations`, `c2-operations`), and three that describe what this tree built in another form (`redirector-operations` for the hop, `stealth-fingerprint`, `decoy-honeypot-detection`). Each names only tools that exist here, sends a finding of a provable class to the playbook that proves it, and for the rest tells the agent to say in the finding that the server could not check it. **They are bound to the worker and the pentest agent**, like the playbooks, in a new installation and on an existing one from the first start after the upgrade; `end-to-end-pentest` plans a whole engagement and goes to the pentest agent only, and the planner gets none. Each description is one short sentence and a trigger, so that the listing of either agent comes to 6.6 to 6.7 KB of the 8 KB the Skill tool lists in full (past that a skill is shown by name only). A test now holds every agent's default listing to 7 KB, which leaves 1 KB for skills the operator adds; it held it to half before. A skill can be switched off for an agent on the Skills page and stays off. A program a skill names that is not in the image (`adb`, `frida`, `jadx`, `apktool`, `trivy`, `syft`, `grype`, `docker`, `kubectl`, `aws`, `az`, `gcloud`, `radare2`, `gdb`, `binwalk`, a C2 server) is first used behind a `command -v` check. `docs/playbook-skills.md`, section 7.
- **Prompt injection is provable (`prompt_injection` class, `playbook-prompt-injection`)**: the AI red-team skill could record a callout and only say verification was not possible, because the verifier had no class for it. The finding verifier now has a `prompt_injection` class (CWE-1427) on the existing `oast_callback` oracle: a payload placed in content the target model reads, which tells it to add two numbers and to call a one-time address with the sum, is proven when the callback arrives and carries the sum of the two numbers the server put into the replayed request. A callback alone is not accepted, as it is for `ssrf` and `xxe`: a link preview, a crawler or a mail gateway that opens every link fetches the same address without any instruction being followed, and such a callback is refuted with `callback_without_marker`. The value is the sum, where the classes that claim execution use the product, because a language model adds two five-digit numbers reliably and multiplies them unreliably; a claim whose template lacks `${A}` or `${B}` is rejected before anything is sent. A new curated playbook, `playbook-prompt-injection`, gives the method (where to look, a baseline, the injected instruction, the claim as JSON with the rules that make it pass) and says how to report what has no oracle: disclosure in the model's own answer, and stored or asynchronous injection the server cannot set off by replaying one recorded request. It is bound to the worker and the pentest agent like the other playbooks.
- **Eight MCP servers of programs used next to this one are offered as catalogue entries (MCP catalogue)**: connecting the MCP server of a disassembler, of Burp, of Metasploit or of Sliver meant knowing each project's transport, port and path, and nothing told the operator what its tools could do once an agent had them. `GET /api/mcp/catalog` lists eight entries (Ghidra, IDA Pro, radare2, Binary Ninja, Frida, Burp Suite, Metasploit Framework and Sliver), each written against the source of the project it names at a recorded commit: the address from this host, the headers, the command that starts the server where its program runs, whether it authenticates, and which of its tools act on a system. The add form of the MCP page shows them as buttons that fill in the form and show the notes; a dot marks an entry whose port accepts a connection now. Nothing of the eight projects is shipped, installed or fetched: every entry is a remote server the operator starts, since the image has none of these programs. A server added from an entry is saved switched off and, like every MCP server, is visible to no agent until agents are ticked for it. Switching on a server that has no tool list yet now asks it for its tools at once, so a wrong address or token shows then and not in the middle of a task; a remote server is no longer saved with an `Authorization` header that ends at `Bearer`. Three built-in approval rules (rule set 11, seeded once) ask the operator before an MCP tool sends a request from another machine (`send_http1_request`, `send_http2_request`, `send_to_intruder`), drives a process or ends a session (attach, resume, the debugger's start, step and write, memory allocation and protection, `terminate_session`, `stop_job`), or changes another program's settings (Burp's project and user options, proxy interception, task engine). With the word rule of set 10 they hold every tool an entry lists as acting, and a test keeps the two lists together; tools that read or annotate an analysis pass. The Burp entry sends the `Host` header Burp's extension insists on, which the client here already puts on the request. Limits, stated in the entries' notes: a request sent through Burp, a module run by Metasploit or an implant tasked through Sliver leaves from another machine, is not held to the task's scope by the server, is not in the traffic record and cannot back a claim. The eighth entry, Sliver (the `schwarztim/sec-sliver-c2-mcp` server, MIT, reviewed at its commit), is the first command-and-control framework in the catalogue: operator-run on another machine behind a gateway with a bearer token, its operator `.cfg` an mTLS credential kept off this host, and every listener start and stop, session-kill and implant tasking an acting tool the operator approves while the tools that read the C2 server (version, operators, sessions, beacons, listeners, builds, profiles, hosts, credentials) pass. Its `execute`, `shell`, `upload` and two kill tools are held by the existing word rule; two more built-in rules, seeded once (`intercept_default_rules_v12`), hold the five listener-start tools and the TCP pivot listener, and the eleven other taskings of an implant (its files, and `sliver_ps`, `sliver_ifconfig`, `sliver_netstat`, `sliver_screenshot` and `sliver_pivot_listeners`), whose names carry no word that rule reads. The entry lists 22 of the project's 31 tools as acting and the tests account for all 31. One reading tool is named in the entry's notes because it is not harmless: `sliver_creds` hands out the credentials the C2 server has collected, and passes as Burp's proxy history does. The `c2-operations` skill now points to it and still notes that a native adapter that would record and pace the channel itself is planned. No connection to any of the catalogue servers was made in testing. See `docs/mcp-catalog.md`.
- **Passive OSINT as a skill, and cloud IAM escalation primitives (`osint-recon`, deeper `cloud-infra-security`)**: the recon skills covered active probing, and nothing gave a method for passive intelligence or named the line it must hold. `osint-recon` is a new skill in three phases, ordered by who learns of the target: footprinting that tips no one (DNS through the engagement's resolver, the material already held); public records asked at third parties (`subfinder`, certificate transparency through crt.sh, whois, public code and paste sites), which need the client's agreement to passive enumeration, the agreement an operator gives by approving the `subfinder` run the built-in rule holds; and the network-space search engines (Shodan, Censys, FOFA, ZoomEye, Quake) and breach-exposure sources, which need the engagement to authorize the service by name, since the skill, like `cve_lookup`, refuses to send a client identifier to one otherwise and prefers the ranges the client owns. It routes a provable surface to `playbook-exposed-surface`, a leaked secret to `secret_scan` and an outdated service to `cve_lookup` and `playbook-known-cve`, and states that passive OSINT has no server-side oracle. It is bound to the worker and the pentest agent by default, like the operational skills; its second and third phases name the target to third parties, which the guard ties to those two bars; the guard is text an agent reads and only the `subfinder` rule enforces any of it, so the operator can switch the skill off per agent. `cloud-infra-security` gains a section of cloud IAM escalation primitives for AWS, Azure and GCP (`iam:PassRole` and assume-role chains, policy self-grant and credential graft; managed-identity token use and role-assignment abuse; service-account impersonation, `setIamPolicy` and metadata SSH-key addition), each to be confirmed by exercising it and recorded with its reversal in the cleanup ledger, since none has an oracle. No program is added to the image: `theHarvester` is named only for a copy an operator installed, behind a `command -v` check, and the tool inventory now knows the name and records it as absent; everything else both skills name is in the inventory. See `docs/playbook-skills.md`.
- **A recovered cloud credential is proven live (`cloud_api_assert` oracle, `exposed_cloud_credentials` class, `playbook-cloud-credentials`)**: the cloud skill could recover an AWS key, an Azure service principal or a GCP service-account key and only assert it, because the finding verifier had no oracle for a cloud login. A new direct oracle authenticates the recovered credential at the provider's own identity endpoint - `sts.amazonaws.com` GetCallerIdentity signed with Signature V4, the Azure AD token endpoint through an OAuth2 client-credentials exchange, the Google token endpoint with a service-account JWT the server signs and exchanges - then does it again with a secret it mints for the same principal, and the credential is proven only when both of the recovered one's attempts are authenticated and the minted one is turned away. An endpoint that authenticates the minted secret too is refuted with `accepts_any_secret` (a mock or a replaying stand-in proves nothing), a credential the provider turns away is refuted with `cloud_credential_rejected`, and a claimed `principal` the provider contradicts is refuted with `principal_mismatch`: the same differential method as `auth_check`. The claimed principal is compared whole with the names the provider confirmed (an AWS ARN, account id, user id or the name at the end of the ARN; an Azure application id or object id; a GCP service-account email) and with nothing else. Only an answer about the secret decides: a request the provider calls too early or too late, a denied call, an unknown tenant or a server error is `unverifiable` with `cloud_no_decision`, and a key whose `region` puts it in GovCloud or the China partition, which are not asked, is `unverifiable` with `cloud_partition_not_supported` before anything is sent. The claim names no host - the agent picks only the `provider` (`aws`, `azure` or `gcp`), which maps to one built-in endpoint - so a claim can never steer the verifier at an address of its own choosing, and a redirect from the endpoint is never followed, since it would carry the secret with it. The task's allow list is not asked about the endpoint, but the rest of the gate is, before each request: nothing is sent once the task was paused or stopped, or to an endpoint a block rule names. The connection goes around the recording proxy, like that of `tls_handshake`: the proxy would answer TLS in the provider's place, and would store the request with the secret in it. Because the call leaves to a third party with the recovered secret, which no task scope lists, the oracle is off unless the operator turned on the global setting `allow_cloud_credential_checks`, a switch under finding verification on the settings page (`PUT /api/settings`); off, a cloud claim is `unverifiable` with `cloud_check_not_enabled`, and the agent is told not to send it again. The fifteenth curated playbook, `playbook-cloud-credentials`, gives the method (where cloud credentials turn up, what to recover per provider, the decoy and canary caution) and ends in the claim, and `cloud-infra-security` now routes a recovered standalone credential to it. Over-broad IAM permissions still have no oracle and stay a finding confirmed by exercising it and recorded with its reversal. The secret in a claim is stored with the finding, as `auth_check`'s password is, and never written to a trial. Tests: `verify` (each provider proven against an in-process provider stand-in that verifies the request's signature, the signer against the signatures botocore computes, the minted-secret and accepts-anything controls, a principal mismatch, the names a principal is and is not compared with, answers that decide nothing, a redirect that is not followed, a key of another partition, the gate, the cloud-off and no-egress paths, and claim validation); `server` (the setting through the API, the gate against block rules and a stopped task, and the connection around a listening recording proxy); `agent` (the reasons that do not ask for another claim); `internal/skillcheck` holds the new playbook and the coverage of the new class and oracle. See `docs/proof-carrying-findings.md` and `docs/playbook-skills.md`.
- **A domain login can be proven, and the Active Directory playbooks are taken (`playbook-ad-*`, `auth_check` for `ldap` and `smb`)**: the image carries the internal-network and AD tools, but the finding verifier had no oracle for a domain login, so an agent that recovered a password or a hash could only assert it, and the kit's six `ad-*` files could not be taken. `auth_check` now covers two more services. `ldap` is a simple bind the domain controller answers (port 389, or 636 for LDAPS), hand-rolled in BER over the connection the recording proxy pays out, as the FTP and Redis authenticators already are, so no module was added for it. `smb` is an NTLM session setup through `go-smb2` that stops at session-setup and connects no tree, so it authenticates and reads no share. The library reads the server's answers in a goroutine of its own and indexes a message before it checks its length, so one malformed answer from a target would end the whole process; `verify/oracle_auth_smbguard.go` reads each message first, hands the library only a negotiate or session-setup answer whose framing it has checked, and hands on nothing after the answer that ends the session setup. The verdict is read from the status in the header of that answer, so a server that sends a failing status with no body is still read. The claim gains `domain` and `nt_hash`, and `nt_hash` proves a recovered hash by passing it, so a dump need not be cracked to end in a claim; the differential method is unchanged (the secret is accepted, a random one for the same account is refused, the secret is accepted again, and a service that accepts anything is reported as that). An answer that names the state of the account (locked, disabled, expired: an NTSTATUS over SMB, an Active Directory sub-code over LDAP) is neither an accepted login nor a rejected one: the run ends `unverifiable` with `account_cannot_log_in` and the finding is not refuted, because a lockout is answered whatever the secret is and a directory says disabled or expired only to the right one. A transport error leaves the trial undecided in the same way. For `smb` a user name written `DOMAIN\user` or `DOMAIN/user` is taken apart, because NTLM sends the two separately and the whole text is the name of no account. Four skills, `playbook-ad-enumeration`, `playbook-ad-password-attacks`, `playbook-ad-credential-access` and `playbook-ad-privilege-escalation`, consolidate the kit's six `ad-*` files, one per phase of a domain engagement; each names only programs the image holds (`nxc`, `certipy`, `secretsdump.py` and the other impacket scripts, `ldapsearch`, `rpcclient`, `smbclient`) and the tools an agent has here, and ends in an `auth_check` claim: `ldap` for a password that enumeration, spraying or cracking recovered, `smb` with `nt_hash` for a hash a dump or a certificate yielded. A `$krb5tgs$`, `$krb5asrep$` or `NetNTLMv2` line the image cannot crack is reported without a claim. They are visible to the worker and the pentest agent, in a new installation and from the first start after an upgrade, and add about 1.0 KB to the skill listing those agents see, which brings it to about 3.9 KB, close to the 4 KB a default listing is held under. `go-smb2` v1.1.0 and its indirect `geoffgarside/ber` v1.1.0 are new module dependencies, pinned in `go.mod` and `go.sum`. Tests: `verify` (a fake LDAP bind server for the accept, reject, accepts-anything and account-state paths; an in-process SMB server that checks the NTLMv2 response, for a password, a passed hash, a guest session, each account state and a lockout the control caused; servers that answer with messages the library cannot read, each of which ended the test binary before the guard was there, and 400 logins against answers damaged at random; an `smb` test against a real server; the claim validation for a domain login; and NT-hash and AD sub-code parsing), with the `smb` path lab-confirmed against Samba and impacket's server; `internal/skillcheck` and `internal/toolinventory` hold the playbooks to the same rules as the rest. See `docs/playbook-skills.md` and `audit/artex-arsenal-kit-audit.md`.
- **Traffic for the targets can leave from another host (egress through a hop)**: a proxy was the only way to send from another address, and a proxy sends anywhere for whoever has its password. `artex-hop` is a forwarder the operator runs on a host of their own. For a caller that shows its token, over TLS 1.3 to a key the caller has pinned, it opens a TCP tunnel to a destination its scope holds, and it does nothing else: it runs no command, answers nothing without the token, and knows of no other hop. The scope is given when the hop starts and is decided on the address it connects to, after it resolved the name itself: a name in scope that resolves to a private address is refused unless a range in the scope holds that address, and loopback, link-local and metadata addresses and the hop's own are reached for nobody, whatever the scope says. A line goes into the hop's record before each connection, and a hop that cannot write it opens nothing. `artex-hop -init` prints the address of the hop once (`https://hop:TOKEN@HOST:PORT/?pin=sha256:...`); entered as the global proxy or as a pool entry it becomes the upstream of the recording proxy, so what leaves through it is recorded, backs claims and is replayed by the finding verifier from the same address. No proxy client in the program is given that address: the recorder's own client checks no certificate of an upstream proxy, so the address goes to the local forwarder, which makes the pinned connection, and the recorder, the agents' tools and the verifier are pointed at the forwarder. A key that is not the pinned one ends the handshake before the token is sent. The proxy test and the pool's health check ask the hop itself and show the scope it reports, because the outside services the other proxies are tested with are in no engagement's scope. A destination the hop refuses is answered 403 and is not counted as a failed proxy, so nothing rotates and no task pauses for it; a hop that is gone, shows another key or does not take the token is. The image holds the program for amd64 and arm64 under `/app/hop/`; it links nothing outside the Go standard library. Limits: TCP only; a tool that opens its own sockets leaves from the installation's address, as with any proxy; an agent's request for anything outside the scope is refused; the address the test shows is the one the hop was reached at. Tests: the scope rules as a table of names and addresses, a hop on a loopback port whose way out is a table of documentation addresses, callers without the token, a caller that pinned another key, and requests through the real recording proxy, the forwarder and the hop to a plain and a TLS target. See `docs/hop-egress.md`.

### Changed

- **The features that v0.4.0 and this tree both took from ARTEX-Ultra have one implementation each**: v0.4.0 added passive WAF classification, problem-domain coverage, local model gateway presets and a honeypot assessment in the form the ARTEX-Ultra fork had them, after this tree had written the same four again (the entries above). This tree keeps its own: the classifier in `waf/` with `traffic/waf.go`, `domain_gaps` from `db/domain_coverage.go`, `GET /api/llm/local-runtimes` from `server/local_runtimes.go`, and decoy detection in `decoy/`. It does not carry the v0.4.0 forms of them (`AssessWAF` in `traffic/waf.go`, `class_coverage` from `db/class_coverage.go`, `GET /api/llm/local-gateways` from `server/local_gateways.go`, `guard/honeypot.go` with `honeypot_warnings` on `insert_assets`), so an agent and an operator see each of them once. Everything else in v0.4.0 and v0.5.0 is here as released. A traffic store written by v0.4.0 or v0.5.0 is upgraded when it is opened: its `exchange_waf` table gains the `vendor` column, and the classifications already in it stay readable.
- **A PoC bundle and the findings API carry the verdict of the proof layer**: the `verification_status` that v0.5.0 added says whether text quoted in the evidence appears in the bound traffic, which an agent can arrange by quoting what it saw. Where the server has itself proven or refuted the claim of a finding, that verdict now decides the status: a proven finding is `verified`, a refuted one is `unverified` whatever its evidence quotes, and the note says why. The bundle gains a `proof` section with the state, level, class and reason. A finding without a verdict keeps the status of the quote check.
- **`redirect_target` accepts a redirect to a name under the host it rendered**: the oracle proved an open redirect only when the `Location` or `Refresh` header named exactly the random host, so a payload that passes a check of how the address starts, such as `https://app.example.com.${REDIRECT_HOST}/`, could not be proven although the browser leaves the site all the same. A name under the rendered host now counts. The rendered host as a label of another domain, or as user info, still does not.

### Fixed

- **A task archive written before a findings column existed restores again**: restoring an archive inserts each finding with `json_populate_recordset`, which writes NULL for a column the archive does not have and never applies the column default. v0.5.0 added three NOT NULL columns to findings (`cwe_id`, `cvss_vector`, `verification_status`) and the proof layer had added `report_held`; none of the four was filled in, so an archive from before them that held a finding failed to restore with a not-null violation. Every NOT NULL column that findings gained after the table was created is now filled in with its default, and a test reads the list of such columns from `schema.sql`, so the next one fails that test until it is handled.
- **A task's allow list no longer opens when its rules expire (`db/asset_intercept_match.go`)**: a task with one time-boxed `allow` rule accepted every host once that rule ran out, because the gate took "no active allow rule" for "no allow list". An enabled allow rule that has expired now matches nothing and the list stays a list: the task allows nothing until the operator renews a rule, and the rejection says that the scope expired. A rule the operator disabled is still no allow list.
- **Partial-domain rules end on a label, so `.int` and `.mil` stop rejecting internal hosts**: the built-in `.int` and `.mil` rows are `fuzzy_domain` rules and were matched as bare substrings, which rejected `dc01.corp.internal`, `host.docker.internal`, `*.ec2.internal`, `api.integration.example.com` and `shop.milano.example` as assets. A pattern that starts with a dot now has to end where a label ends (`.gov` still matches `service.gov.uk`, and no longer `data.governance.example`). A host with a label that is exactly `int` or `mil` (`host.int.example.org`) still matches; disable the row for an engagement that uses such names. Patterns without a leading dot are substrings as before.
- **A rule keeps its expiry (`server/rule_expiry.go`)**: rules entered when a task is created lost `expires_at`; any update that did not send the field cleared it, which is what the task rule card of the console does, so editing a note made a time-boxed rule permanent; and a template turned `ttl_minutes` into a fixed moment when it was saved, not when a task was created from it. An update that leaves `expires_at` out now keeps the stored expiry and `null` removes it, task creation stores it, and a template keeps the TTL as a length of time. `ttl_minutes` is bounded (1 to 527040; a larger value wrapped around and produced a rule that had already expired) and a new rule cannot be created with an expiry in the past.
- **`verify_graphql` and `race_http` pass the same checks as any other request the agent sends**: neither tool was in the intercept rule system, so the rules, the judge and the taint guard never saw their calls, although they send a URL, headers and a body the agent chose. Both are now intercepted by default (a saved tool list that covers `WebFetch` covers them too), are held for the operator after tainted output, and have their output scanned. Their asset gate refuses the request when the rules cannot be read where it used to carry on, a recording-proxy address that does not parse is an error and no longer a direct request, and `verify_graphql` is registered as a write tool.
- **`race_http` works with a noise profile on (`internal/egress/governor.go`)**: the governor paced the requests of a race one slot apart (a second under `quiet`), so they never arrived together and the tool reported no race. A race now takes one slot for the whole burst and the wait after it covers all of its requests.
- **One Bash call can no longer exhaust the server's memory (`intercept/shell_decode.go`)**: the shell decoder carried out brace expansions while preparing a command for the rules, with no bound: `echo {1..4000000}` cost 3.6 s and 1.4 GiB inside the server, growing linearly, before any rule had decided. A word with a brace expansion is now kept as written. No detection is lost, since a word that expands to several fields was never taken from the expander.
- **Task archives and backups made before or beyond the v0.5.0 limits restore again**: an archive written before v0.5.0 that held a finding failed to restore with a not-null violation, because the three columns v0.5.0 added to findings were not filled in for it (a test now reads the columns from `schema.sql`). And the 16 GiB / 200,000-entry extraction ceiling applied to the server's own archives and to whole-instance backups with no matching limit when they were written, so a large task could be archived, compacted and then not restored. A task archive whose checksum matches its record is now held to the size recorded with it and to 1,000,000 entries, which the writer enforces too; a backup upload is bounded by the free space of the volume less 1 GiB. A package without a checksum keeps the fixed ceiling.
- **Host-protection rules: one bypass closed, and an approval path where a refusal blocked ordinary tests (`db/intercept_hostile_rules.go`)**: `/proc/*/environ` and `/proc/$PPID/environ` were not matched; the environment of any process now is. The escape-primitive rule changes from `deny` to `ask`: a file-inclusion payload with `/proc/self/environ`, or `ls -la /var/run/docker.sock` in a shell on a compromised container, carries the same text as an attempt on the operator's host, and refused outright those steps could not be run at all. `/app/config.json` counts as a runtime secret only as a local path, not as the tail of a target URL. Databases seeded by v0.4.0 or v0.5.0 are upgraded once, and only rows the operator has not edited.
- **Smaller fixes**: deleting the workspace root is refused when the data directory is reached through a symlink (`server/workspace.go`); a password change stores the new hash and the token revocation in one transaction, so a failed write can no longer bring revoked tokens back after a restart, and the console keeps its session by taking the new token the server returns; `SanitizeUntrustedData` no longer cuts text at positions taken from a lowercased copy, which let a forged marker through behind runes that change length and could slice out of range; a finding's `verification_status` is decided by the target's responses only and is no longer kept as "verified by retest verdict" when no retest exists; the empty HAR export names the current version; the compose file no longer suggests publishing a proxy port that is bound to the container's loopback.
- **A flagged tool output holds the agent that read it, and an allow rule no longer lifts the hold (`guard/`)**: the mark a suspected prompt injection leaves was kept per task, so one worker that read a hostile page held every other worker of the task. The hold applied only where no rule matched, which let any `allow` rule pass a call of the marked agent, and the first approval cleared the mark, after which the agent ran unchecked again. The mark is now on the agent (`task:<id>/<agent>`) and stands for its 15 minutes whatever is approved in between. It turns "no match" and a matched `allow` into a request for approval, while deny and ask rules stand, and the request names the tool whose output was flagged, the reason, the flagged text and the time left. Output of `web_search`, `deepseek_search`, `deepseek_fetch`, `oast_poll` and `diff_identity` is scanned as well, `WebFetch` and `deepseek_fetch` calls are held like shell and file-write calls, a `### System:` heading is recognized, and the name of a `.pub` key file no longer counts as a credential lure. Held calls are listed in the intercept log under the decision source `guard`. The guard still follows the per-tool intercept switch: a tool the operator took out of interception is not held.
- **Text typed into an open shell is decoded like a command, and an allow rule covers a command line only as written (`intercept/`)**: `shell_send` was matched as raw text, so `r'm' -rf` typed into a shell that was already open passed every rule the same text in a `Bash` call would have hit. Its text is now decoded the same way; text that is no shell syntax, such as an answer to a prompt, is matched as written. The decoded views of a command line, each command of a chain on its own, were also offered to `allow` rules, so an anchored rule that allows `^nmap\b` matched the `nmap` part of `curl … | sh; nmap -sV 10.0.0.5` and passed the whole line. An `allow` rule is now tried against the call as the agent wrote it; deny and ask rules still see every command of the chain.
- **`.gov`, `.edu`, `.mil` and `.int` match where a registry puts them (`db/asset_intercept_match.go`)**: after the label-boundary fix these built-in rules still rejected `host.int.example.org` and `data.gov.example.com`, where the word is a label of somebody's own domain. The four patterns now match as the last label of a name or, except `.int`, as the label before a two-letter country code (`service.gov.uk`, `army.mil.kr`). Every other dot pattern, such as `.gov.cn` or one the operator wrote, keeps matching on any label boundary.
- **Only an allow rule can expire**: v0.4.0 let every rule carry `expires_at`, so a deny or ask rule, a global asset block and a task's block rule opened what they guarded when their time ran out, with nothing on screen to say so. An expiry on such a rule is now refused (`400`), and saving one clears an expiry it had, which is what turns a time-boxed allow rule into a plain deny rule. The matcher does not honor an expiry that a row of this kind still carries, and startup migrates those rows: a rule that had already run out is switched off, so that it shows as off instead of coming back into force, and one that had not stays in force without its end date. The console offers the expiry control on allow rules only. **This changes behavior**: a block that should end at a set time has to be switched off by hand.
- **`verify_graphql` and `race_http` do not reach the ARTEX host itself (`agent/verifiers.go`)**: the verifier tools send from the server process, not from the sandbox the agent's shell runs in. From there loopback is the console API, the database and the recording proxy, and the link-local range holds a cloud host's metadata service. A target on a loopback, link-local, unspecified, multicast or metadata address, a `localhost` name, or a name that resolves to such an address is now refused unless an allow rule of the task names the address itself (an IP, CIDR or exact URL rule). The name being in scope is not enough, because it is the target that decides where its names point. A numeric host form such as `2130706433` or `0x7f.1` is refused outright. One limit remains: the name is resolved once for the check and again when the request is sent, so a name that answers differently the second time is not caught.
- **A finding's verification status is kept current, and a GET no longer writes it (`server/finding_verification_refresh.go`)**: `verification_status` was computed in one place, the PoC bundle download, and stored from there. A finding list showed `unverified` for every finding nobody had exported yet, and a read request changed the database. The status is now recomputed when exchanges are bound, edited, reordered or removed and when the evidence text is changed, once at startup for the findings that exist, and the bundle only reports it. As before, the check reads the full response where the traffic store still has the exchange and the recorded response head otherwise.
- **Failed logins from a shared address no longer lock the operator out (`server/auth.go`)**: failures are counted per address, and an address is often shared: behind Docker's bridge every client arrives from the gateway address, and on a bare install the agent's own shell shares `127.0.0.1` with the operator. Twenty bad passwords from anything there refused the operator as well, for as long as they kept coming. A browser that has signed in now receives a device token (90 days, signed with a key derived from the JWT key, of no use as a session) and sends it with its next login; its attempts are counted on their own, under the same limit of 20 in 5 minutes. A token that does not verify gets no bucket of its own. The login page says when the address is throttled instead of reporting a wrong password.
- **The setup page asks for the setup token (`ARTEX_SETUP_TOKEN`)**: an instance started with a setup token could not be set up from the console: the page had no field for the token, and the API answered `403`. `GET /api/auth/status` now reports `setup_token_required` while no password is set, and the setup page shows the field and sends the token.
- **A default skill an operator switched off stays off**: the default bindings of the shipped skills were made again at every start with an insert that skips an existing row, and switching a skill off for an agent deletes the row, so `api-recon` came back for the agents it is bound to by default after each restart. Each binding of a skill to an agent is now made once and recorded in the setting `builtin_skill_visibility_seeded`. A skill a later version adds is bound at the next start, and a binding for an agent that does not exist yet is tried again. On the first start after this change the bindings are made one more time, as before; from then on a removal holds.
- **An agent held for a flagged tool output is held on custom tools and MCP tools too, and the output of a deferred tool is scanned (`guard/guard.go`)**: the hold covered the built-in tools that run a command, write a file or send a request. A custom tool is a script and an MCP tool acts through another program, so a held agent could do through them what it was kept from doing in Bash. Both are held now, as are the tools that define one; the built-in browser is not. The output of a tool called through the dispatcher of deferred tools came back under the dispatcher's name and was not scanned, and every MCP tool is called that way. It is scanned as the output of the tool that ran, and so is the output of a custom tool.

### Security

- **Custom tools and MCP tools go through the approval rules**: the rules and the optional reviewing model applied to a tool only if its name was in the scope list, and a deferred tool is never called by its name. The model calls the SDK's dispatcher, `ExecuteExtraTool`, which names the tool in its input and runs it without another check. Every MCP tool is called that way, and so is every custom tool marked deferred, so the guard saw only the dispatcher: such a tool could not be put into the scope, no rule on a tool name could match it, and a command given to an MCP shell tool met none of the rules the same command meets through Bash. The guard now applies the rules to the tool that will run and to its parameters, and logs and asks under that tool's name. The scope has two classes, `@custom` and `@mcp` ("Tool classes" in the scope dialog), which stand for every custom tool and every tool of an MCP server, including ones defined later; the built-in browser server stays outside, and an agent can no longer change that server or give its name to another. `create_custom_tool`, `update_custom_tool`, `create_mcp` and `update_mcp` are in the default scope, so a definition an agent writes is checked when it is written. **What changes on upgrade:** a scope saved earlier gets the two classes and the four tools added once, after which a class the operator switches off stays off (an empty scope is left empty). Tools in the scope that are called through the dispatcher now meet the rules they were always listed for. With the reviewing model switched on, every custom and MCP tool call that no rule matches is reviewed, which costs a model call each; take `@mcp` or `@custom` out of the scope to return to the old behaviour.
- **Fetching third-party code, using a file from a target, and MCP tools that run commands wait for the operator**: the runtime-install rules hold a package manager and a download piped into a shell, and did not see the two steps that come to the same thing: `git clone` followed by running what was cloned, and `curl -O` of a script from a code host. Six built-in rules are added, all of them `ask` with the 300 second wait of the other built-in rules (`db/intercept_artifact_rules.go`, seeded once under `intercept_default_rules_v10`): `git clone` and `gh repo clone`; `curl` or `wget` of a raw file, archive or release from GitHub, GitLab, Bitbucket, a paste site or an exploit archive (the page of a repository or advisory is not matched); the tools that rebuild an exposed `.git` directory, because they end by running git in what they downloaded; loading a serialized object (pickle, marshal, dill, joblib, `torch.load`, `allow_pickle=True`, the unsafe YAML loaders; writing one is not matched, since that is how a payload is made); running a `.pyc`; and an MCP tool whose name says it runs a command, uploads, ends a process or handles a payload, a session or a listener. The last one is by name and will hold tools that only read (`run_query`); an operator who trusts a server adds an allow rule for its tools or disables the rule. An unattended task gets a refusal after the wait, as with the other rules. They are ordinary rows: edit, disable or delete them under Intercept rules.

## [v0.5.0-failsafe.1] - 2026-12-31

### Added

- **Deterministic Go protocol verifiers (`agent/verifiers.go`)**: adds four worker tools — `verify_jwt` (offline header/claim audit, `alg=none`, empty signature, risky `jwk`/`jku`/`x5u`/`kid` headers, weak HMAC secret verification), `verify_graphql` (introspection, root types, custom type count, field-suggestion leakage), `race_http` (2–20 barrier-synchronized concurrent HTTP requests grouped by status/hash/size), and `ingest_openapi_surface` (workspace-confined OpenAPI 3.x / Swagger 2.0 JSON ingestion into `AssetStore`) — all respecting asset intercept rules, recording proxy routing, and the target noise governor.
- **FIRST CVSS v3.1 scoring, CWE metadata, verified findings & Proof-Carrying PoC Bundles (`cvss/`, `server/finding_poc_bundle.go`)**: adds a zero-dependency CVSS v3.1 base-vector parser/scorer and CWE normalizer (`cvss/`), adds `cwe_id`/`cvss_vector`/`cvss_score`/`verification_status` columns and `PATCH /api/exploration/findings/{id}` validation, deterministically evaluates finding proof strength (`verified`/`partial`/`unverified`) against bound HTTP traffic, and adds `GET /api/exploration/findings/{id}/poc-bundle` (JSON or `?format=zip` with `bundle.json`, `exchanges/*.http`, `reproduce.sh`, and `MANIFEST.sha256`) plus Finding Detail UI controls.
- **OAST Phase 2 — Native loopback UDP+TCP DNS callback listener (`oast/dns.go`)**: setting `ARTEX_OAST=1` and `ARTEX_OAST_DNS_BIND=127.0.0.1:<port>` starts a loopback UDP+TCP DNS listener (using `github.com/miekg/dns`, zero new dependencies) that correlates `<token>.<zone>` and `<exfil>.<token>.<zone>` queries in the shared `oast_interactions` table polled by `oast_poll`.
- **Opt-in Target Noise Governor (`internal/egress/governor.go`)**: shared per-host token bucket + jitter + concurrency caps + automatic `429`/`503` backoff (`off` default strict passthrough, `quiet`, `balanced`, `aggressive`), configurable via `ARTEX_NOISE_PROFILE` or at runtime via `GET/PUT /api/settings/noise` and **System → Settings**.
- **Readiness probe (`GET /api/ready`)**: unauthenticated database connectivity check separated from `/api/health`.
- **Security audit & ecosystem parity report (`audit/artex-v0.5.0-audit.md`)**: documents all eight `F1`–`F8` fixes and the adversarial comparison against `BaaRai/ARTEX v0.7.3` and `ARTEX-Ultra`.

### Security

- **F1 & F8 — Workspace file manager symlink confinement (`server/workspace.go`)**: `wsResolve` now resolves symlinks strictly inside `s.m.dir` (including dangling symlinks via `os.Lstat` + `os.Readlink` bounded at 40 hops), rejects `..` segments, omits external symlinks in `wsList`, and removes redundant absolute-path acceptance in `wsPreview`.
- **F2 — Bounded archive extraction ceiling (`server/task_archive_package.go`)**: drops `maxArchiveBytes` from 128 TiB to 16 GiB and `maxArchiveFiles` from 1,000,000 to 200,000.
- **F3 — Chat attachment path validation (`server/chatupload.go`)**: validates `a.Path` strictly under `uploads/<filename>` inside the session base directory with symlink confinement before composing agent prompts.
- **F4 — HTTP server keep-alive & header caps (`cmd/artex/main.go`)**: sets `IdleTimeout: 120s` and `MaxHeaderBytes: 1 MiB` while preserving long-lived SSE streams.
- **F5 — Loopback-only container recording proxy (`Dockerfile.safe`)**: changes default `CMD` from `-proxy :8788` to `-proxy 127.0.0.1:8788`.
- **F6 — Auth hardening (`server/auth.go`, `server/env_scrub.go`)**: adds monotonic `auth.password_version` JWT revocation on password change, IPv4 `/32` + IPv6 `/64` failed-login rate limiting (20 failures / 5 min → `429`), and optional `ARTEX_SETUP_TOKEN` first-run guard (scrubbed from `os.Environ()` at startup).
- **F7 — Loopback-default `/mcp` allowlist (`server/mcp_server_access.go`)**: empty `allowed_ips` now permits loopback callers (`127.0.0.1`, `::1`) only; remote callers require explicit IPs/CIDRs.
- **AST shell-decoded intercept matching (`intercept/shell_decode.go`)**: decodes quoted/escaped/ANSI-C shell commands (`r'm' -rf`, `c\url | s\h`, `$'rm'`) and clustered `curl -XDELETE` flags via `mvdan.cc/sh/v3` before rule evaluation.
- **Randomized untrusted data envelopes (`agent/data_envelope.go`)**: adds 128-bit crypto/rand nonce framing with zero-width rune stripping and case-insensitive marker neutralization.
- **Wildcard `/0` CIDR rejection (`db/task_scope.go`)**: rejects `0.0.0.0/0` and `::/0` task scopes.
- **Console security headers & Markdown same-origin CSP (`server/static_files.go`)**: emits `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, and `Content-Security-Policy: frame-ancestors 'self'; img-src 'self' data: blob:` on HTML console responses.

## [v0.4.0-failsafe.1] - 2026-12-31

### Added

- **Per-asset problem-domain coverage & gap-driven planning (`db/class_coverage.go`)**: tracks 9 canonical vulnerability domains (`auth`, `authz`, `injection`, `xss`, `ssrf`, `file`, `logic`, `exposure`, `service`) per in-scope asset from anchored facts and findings (counting negative results), surfaces `class_coverage` in the Planner's `graph_overview` so follow-up intents target genuine untested gaps, and renders the domain coverage summary on the Task Overview tab. No extra database tables required.
- **Passive WAF classification on captured & imported HTTP traffic (`traffic/waf.go`)**: zero-I/O, bounded (64 KiB) passive fingerprinting of blocking/challenge/rate-limit responses across Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity/CRS, SafeLine WAF, and Alibaba Cloud WAF (ordinary CDN 200s and generic application 403s are ignored). Persisted in SQLite `exchange_waf`, exposed in `traffic_search` and `TrafficExchangeDTO`, and displayed with badges and signal details in the Traffic console.
- **Time-boxed allow/block intercept rules (`expires_at`)**: adds nullable `expires_at` (`TIMESTAMPTZ`) and `ttl_minutes` support to `intercept_rules`, `asset_intercept_rules`, and `task_intercept_rules` (with duration presets and status badges in System → Intercept and Asset Intercept). Expired rules stop matching immediately without cache flush or restart, pairing cleanly with temporary operator approvals.
- **Hostile-target defenses (`guard/content.go`, `guard/taint.go`, `guard/honeypot.go`, `db/intercept_hostile_rules.go`)**:
  - Built-in host-protection intercept rules (`intercept_default_rules_v9`) deny container/host-escape primitives (`/var/run/docker.sock`, `/proc/1/root|ns|fd|environ`, `/proc/*/environ`, `nsenter`, `chroot /`, `mount --bind`) and ARTEX container secrets (`/app/keys/jwt.key`, `/app/config.json`, `.env.safe`).
  - Built-in asset blocklist defaults (`asset_intercept_default_rules_v2`) add operator-editable `.mil` and `.int` entries alongside `.gov` and `.edu`.
  - Passive honeypot assessment (`guard.AssessHoneypot`) evaluates structured technology/service fingerprints (Cowrie, OpenCanary, ArtexPot, T-Pot, Dionaea, Conpot, Beelzebub, Kippo, Honeytrap, Glastopf) and corroborated lure paths/hidden trap fields on `insert_assets`, persisting metadata in `assets.extra->'honeypot'` and returning a non-blocking advisory warning on high-risk targets.
  - Post-tool untrusted-content prompt-injection scanner (`guard.ScanUntrustedJSON`) inspects JSON-decoded tool outputs for narrow, agent-directed prompt-injection directives (`instruction_override`, `role_spoof`, `credential_lure`, `exfil_request`, `execute_untrusted`, `hidden_instructions`) and taints the task/session for 15 minutes so subsequent risky shell/file-write tool calls escalate for operator approval (clearing taint once approved).
- **Local model gateway presets & safe loopback discovery (`server/local_gateways.go`)**: adds `GET /api/llm/local-gateways` (`?probe=1` probes only fixed `127.0.0.1` endpoints with a 400 ms timeout and no redirects or credential imports) and one-click presets for Ollama, LM Studio, vLLM, LiteLLM, LocalAI, llama.cpp, One API/New API, and Jan in System → LLM, plus a neutral OpenAI-compatible gateway example in `.env.safe.example` (closes #40).
- **The image holds the tools its own prompts name, pinned and verified (#38)**: the approval policy, the Bash tool description and the built-in rules name `sqlmap`, `hydra` with `rockyou.txt`, `mysql`, `psql` and interactive `ssh`, and agents write Python against `requests`, but the image had none of them. An agent that followed its instructions got "command not found" and then tried to install the tool at run time from whatever source it could reach. The image now ships `openssh-client`, `sshpass`, the MySQL and PostgreSQL clients and `hydra` (Debian packages from a recorded snapshot.debian.org timestamp), `ffuf` and the ProjectDiscovery `httpx` probe (built from source at exact versions), `sqlmap` in its own virtual environment and `requests` in the default interpreter (lockfiles with hashes, wheels only), and ten wordlists under `/usr/share/wordlists` including `rockyou.txt` (one SecLists commit, SHA-256 per file checked at build). `image/tool-inventory.txt` states what the image holds and what it deliberately does not; `artex-verify-tools` asserts it inside the image at the end of the build and from `make verify`, and a repository-wide test (`internal/toolinventory`) fails when shipped text names a known tool that has no line there. Text that named tools the image does not carry was reworded: `medusa` and `ncrack` are gone from the approval policy and `msfconsole` from the interactive-shell note. No approval rule changes in this step, so the new tools run under the existing policy. The image grows by about 500 MB (2.43 GB to 2.93 GB), of which `hydra` and its 70 dependencies are 148 MB and `rockyou.txt` 134 MB. Pins and how to move them are in `UPSTREAM.md`.
- **The image holds the tools for an internal network and Active Directory**: an agent given domain credentials had nothing to use them with beyond `ssh` and the database clients. The image now ships `impacket` 0.13.1 in the default interpreter, so `import impacket` works in an agent's own script and its 70 example scripts are on `PATH` under both names in use (`secretsdump.py` and `impacket-secretsdump`); NetExec 1.5.1 as `nxc` and `netexec`; `certipy-ad` 5.1.0 as `certipy` and `certipy-ad`; and `smbclient` with `rpcclient`, `ldapsearch` and the net-snmp clients from the Debian snapshot. NetExec and certipy-ad each have their own virtual environment under `/opt/tools`, since they pin versions of `impacket` and `cryptography` that conflict with each other, and certipy-ad's environment holds a command named `httpx` that must not shadow the probe. NetExec is not on PyPI and names four dependencies by git URL with no revision, so the image installs exactly what NetExec's own `poetry.lock` resolved at the pinned commit: 82 wheels from PyPI by hash, and ten wheels built in a separate builder stage (NetExec, its four git dependencies at the locked commits, and five packages with no wheel for Python 3.12) from sources checked against a recorded hash or tree digest. The build regenerates the requirement files from the fetched lock and fails if they differ from the committed ones. NetExec's database of hosts and credentials goes to `.nxc` in each agent run's own directory (`NXC_PATH`), not to a home directory every task shares. `make verify` starts each tool by every name linked onto `PATH`. Relay (`ntlmrelayx`, `certipy relay`) is installed with its package but cannot work as deployed: no target can connect in to the container. Poisoning tools (Responder, mitm6) and offline cracking stay out. The image grows by about 410 MB, to 3.54 GB. Pins and how to move them are in `UPSTREAM.md`.
- **The image holds the tools for the external surface**: TLS configuration could not be assessed at all, and bulk DNS work meant a loop around `dig`. The image now ships `testssl.sh` 3.0.8 (as `testssl` and `testssl.sh`) and `sslscan` 2.0.7 from the Debian snapshot, and `dnsx` v1.3.1 and `subfinder` v2.17.0 built from source in the pinned Go image like `ffuf`, `httpx` and `nuclei`. `dnsx` and `subfinder` run through the tool wrapper. Left alone, `dnsx` sends every name it is given to eight public resolvers and never to the system's; here it runs as `dnsx -duc -t 10 -rl 50 -r @resolvers`, and the wrapper replaces `@resolvers` on every run with the name servers of the container's `/etc/resolv.conf`. A `-r` the agent passes still replaces it, so the target's own DNS server can be asked. `make verify` runs both TLS scanners against a server on loopback and `dnsx` against a resolver on loopback, with no network. The image grows by about 64 MB, to 3.60 GB.

### Fixed

- **`api-recon` `preload.js` URL regex dropping paths containing `'s'` (#37)**: fixes `[^"'`\\s]` to `[^"'`\s]` in `skills/api-recon/scripts/preload.js` with an offline Node/unittest regression test so paths such as `/api/users` and `/api/assets` are no longer discarded.

### Changed

- **Every Debian package in the image comes from a fixed archive snapshot**: `Dockerfile.safe` points apt at snapshot.debian.org at the timestamp the Python base image was built from, and fails if a new base image names another. This covers the packages the image already installed and the libraries Playwright installs for Chromium, which used to come from the live mirror, so two builds of one commit could differ. A Debian security update published after the snapshot date reaches the image only when the snapshot is moved (`DEBIAN_SNAPSHOT`, together with the base image digest).
- **`UPSTREAM.md` lists every pin of the image build, and `README.md` says what the bare binary leaves out**: `UPSTREAM.md` now has one table for what the build starts from (the three base images by digest, the Debian snapshot, the Playwright versions and the Chromium build they name) and one for what it installs, with the versions read from the built image. It also lists what is pinned by version only, with no hash in the repository: the Dockerfile frontend, the Playwright packages, Chromium and the Go tools. It records the size of each layer and a verification run of the tool set. `README.md` spells out what a build without Docker does not have: the browser runtime, the assessment tools and wordlists, the inventory agents are given, the tool wrapper with its lowered limits (on a host `nuclei` fetches its own templates and `dnsx` uses public resolvers), and the container around agent commands. The disk requirement is corrected to what a first build used, 12.5 GB.

### Security

- **Installing software at run time needs the operator's approval, and agents are told what the image holds**: the container runs as root with network access, so an agent that lacked a tool installed it mid-engagement (`apt-get install`, `pip install`, `curl ... | sh`) from whatever a registry served that day, and nothing gated it: no rule matched an install command and the approval model allows what it cannot classify. Four `[Built-in]` rules now ask first: system packages (`apt`, `apt-get`, `aptitude`, `dpkg -i`), Python packages (`pip` under any name, `pipx`), `npm install -g` / `npm exec` / `npm init <name>` / `npx` / `go install` / `gem install` / `cargo install`, and a download piped into a shell or interpreter. They ask and do not deny, wait 300 seconds and then refuse, sit below the built-in deny rules, and are ordinary rules that can be edited, disabled or deleted. They are seeded once on existing databases too (`intercept_default_rules_v4`). So that an agent does not reach for an install in the first place, the Bash tool description of every agent now ends with what the image holds, read at startup from the same `tool-inventory.txt` the image build asserts: the commands on `PATH`, the Python modules, the wordlists and their directory, and that installing software is held for approval. A binary run outside the image has no inventory file and adds nothing. Limits: a rule sees the input of every tool in the rule system, so writing a file that contains an install command, or searching for one, also asks; `npx` asks unless its first argument starts with `--no` (as in `npx --no-install`), because a pattern cannot tell a local binary from a download; a local `npm install`, and a download that is saved and run as two commands, are not matched and are left to the approval model.
- **The assessment tools in the image run at lowered defaults, and built-in rules put a ceiling on them**: the tools added to the image can lock accounts, saturate a service or write to a target, and nothing bounded them: `ffuf` runs 40 threads with no rate limit unless told otherwise, `hydra` opens 16 connections per target, and the approval model allows what it cannot classify. A rule cannot match a flag that was left out, so there are two parts. `hydra`, `ffuf` and `httpx` on `PATH` are now a wrapper that puts the image's defaults in front of the caller's arguments (`hydra -t 4`, `ffuf -t 10 -rate 50`, `httpx -duc -t 10 -rl 50`, from `image/tool-defaults.txt`); a flag the agent passes replaces the default, and the wrapper refuses to run a tool whose defaults are missing. Eleven `[Built-in]` rules then deny a limit raised above a ceiling (`hydra -t` above 16 or `-T` above 64, `ffuf -t` above 40 or `-rate` above 200 or 0, `httpx -t` above 50 or `-rl` above 150, `nmap -T5` or `--min-rate` above 1000, `masscan --rate` above 1000), deny the `sqlmap` options that run commands on the database host, write files to it or change its registry (`--os-*`, `--file-write`, `--file-dest`, `--priv-esc`, `--udf-inject`, `--shared-lib`, `--reg-add`, `--reg-del`), deny `sqlmap --eval`, `--update` and `-g` (targets taken from a search engine) and `httpx -up`, and hold `sqlmap --sql-query` / `--sql-shell` / `--sql-file` and `--risk 3` for the operator for 300 seconds before refusing. `sqlmap` accepts abbreviated options (`--os-sh`), so the patterns match from each option's shortest unique prefix. The rules are seeded once on existing databases too (`intercept_default_rules_v5`) and are ordinary rules that can be edited, disabled or deleted; the ceilings are constants in `db/intercept_tool_rules.go`. A refusal reaches the agent without a reason, so the Bash tool description now also states the defaults and the `sqlmap` rules. `make verify` checks that the three tools resolve to the wrapper and that `hydra` and `ffuf` report the default, and an overriding flag, in their own start-up output. Limits: the numbers are a starting point to be set for the estate under test; a limit set in a tool's own configuration file (`ffuf -config`, `httpx -config`, `sqlmap -c`) and a tool run by its real path are not seen; like every rule these match the input of all tools, so writing a file or a search query that contains such a command line is caught too.
- **`nuclei` is in the image with a fixed template set, and cannot fetch another**: left alone, nuclei downloads its templates on first use, checks for a newer engine and newer templates on every run, sends out-of-band callbacks to its vendor's public servers and downloads a browser for headless templates, so what a scan ran depended on the day it ran. The image now builds `nuclei` v3.11.1 from source and bakes one commit of `projectdiscovery/nuclei-templates` (release v10.5.3, 14,178 templates) at `/opt/nuclei-templates`, checked at build against one SHA-256 over the tree (`image/nuclei/templates.sha256`); `.github/` and the `code/` templates are left out. `nuclei` on `PATH` is the wrapper: it sets the template directory, the configuration directory and the no-download switch for every run and adds `-duc -ni -rl 50 -c 10 -bs 10`, and `-sc` (the image's Chromium) on a run with `-headless`. The configuration directory holds the template set's ignore list. nuclei reads that list from there and nowhere else, and without it runs the templates tagged `dos`, `fuzz` and `bruteforce` in every scan; the image check asserts the list is in force. Eight `[Built-in]` rules deny `-rl` above 150 and `-c` / `-bs` above 25; `-code`; updating the engine or the templates (`-up`, `-ut`, `-ud`, `-reset`); templates from a URL or an AI service (`-turl`, `-wurl`, `-ai`); uploading results to the vendor cloud (`-pd`, `-pdu`, `-cup`, `-tid`, `-sid`, `-auth`); targets from a search engine (`-uc`, `-uq`, `-ue`); switching the image defaults off (`-duc=false`, `-ni=false`, `-sc=false`); and the `dos` tag. They are seeded once on existing databases (`intercept_default_rules_v6`) and can be edited, disabled or deleted. The Bash tool description states where the templates are and what is refused. `make verify` lists the templates, runs an HTTP and a headless self-test against a page on loopback, and takes the tree digest again, all with no network. Limits: there is no rule for a template the agent writes and runs with `-t`, since without `-code` a template can do nothing the agent cannot do from Bash; settings in a file (`-config`, `-tp`) are not seen; out-of-band templates are off until the callback fabric can serve them. The image grows by about 190 MB, to 3.13 GB; the `nuclei` binary is 143 MB of that. Pins and how to move them are in `UPSTREAM.md`.
- **Relay, credential spraying and directory changes with the internal-network tools wait for the operator**: `impacket`, NetExec and `certipy-ad` exist to authenticate, enumerate and execute with credentials, and that stays with the approval model. Three things a client would want to agree to first are now held by four `[Built-in]` rules that ask, wait 300 seconds and then refuse: NTLM relay (`ntlmrelayx.py` / `impacket-ntlmrelayx`, `certipy relay`); NetExec given a list of users and a list of passwords or hashes, which tries every password against every account and is how a domain gets locked out; and changes to directory objects (`certipy template -write-configuration` / `-write-default-configuration`, `certipy shadow add|remove|clear|auto`, `certipy account create|update|delete`, and impacket `addcomputer`, `changepasswd` and `-action` write, remove, flush, restore, add, delete or modify on `rbcd`, `dacledit`, `owneredit` and `badsuccessor`). Reading with the same commands is not held. The rules are seeded once on existing databases (`intercept_default_rules_v7`) and can be edited, disabled or deleted, and the Bash tool description tells agents what is held and that an empty relay is not a negative result. Limits: a "list" is a value with a slash or a list extension, or two values in a row, so a file named `users` in the working directory is not seen; one password against a list of users is not held, and an agent that repeats it sprays one command at a time; `nxc --no-bruteforce` is held like the unpaired form, because an allow rule above the ask would exempt the whole command, `-x` included, from every other rule and from the approval model; NetExec modules and execution flags, impacket's execution scripts and `certipy ca` are left to the approval model.
- **`subfinder` waits for the operator, and `dnsx` has a ceiling**: `subfinder` finds subdomains by asking third-party services (certificate logs, passive DNS, search APIs) about a domain, so a run tells them which domain is being assessed. A `[Built-in]` rule now holds a run for the operator, 300 seconds, then refuses it; a run is one given a domain with `-d` or `-dL` or on standard input, and `-ls`, `-version` and `-h` are not held. Two more rules deny `dnsx` above 100 threads or 500 queries per second, or with the rate limit removed (`-rl 0`, `-rl -1`), and `-up` / `-update` on either tool. They are seeded once on existing databases (`intercept_default_rules_v8`) and can be edited, disabled or deleted. Limits: a resolver the agent names with `-r` is not held, on `dnsx` as on `dig`; the server's own enrichment of imported assets still resolves through dnsx's public resolvers, as upstream does.
- **A tool fed from a pipe no longer runs at its own defaults**: the tool wrapper ran `hydra`, `ffuf`, `httpx` and `nuclei` with no flags at all when called with no arguments, so that the bare command printed its usage. `cat hosts.txt | httpx` and `cat hosts.txt | nuclei` are also calls with no arguments, and went out at the tool's own rate with its update check and, for nuclei, the vendor's interactsh servers. The wrapper now leaves the flags out only when there are no arguments and standard input is a terminal. `ARTEX_TOOL_SHOW=1 <tool>` prints the command line the wrapper would run.

## [v0.3.32-failsafe.3] - 2026-12-09

### Security

- **Local workspace file-tool confinement hardening (`agent/local_file_tools.go`)**: normalizes and matches `file_path`/`path` JSON keys case-insensitively (rejecting duplicate case variants, non-string values, and malformed JSON fail-closed), and inspects dangling symlinks via `os.Lstat` + `os.Readlink` (with a 40-hop cap) so dangling file/directory symlinks pointing outside the task workspace cannot be followed on `Write`.
- **Expanded startup secret scrubbing (`server/env_scrub.go`)**: also unsets `GOOGLE_API_KEY` and `ARTEX_LLM_PROXY` on startup so agent shells, custom tools, and stdio MCP clients never inherit Gemini fallback keys or authenticated proxy credentials.
- **Task-scoped HAR export isolation (`server/traffic_har.go`)**: `GET /api/traffic/export/har?task_id=<id>` now short-circuits to an empty HAR 1.2 document when a task has zero recorded hosts (and fails closed with 503 if the asset store is unavailable), preventing accidental export of global traffic across engagements.
- **LLM saved-key proxy pinning (`server/env_scrub.go`, `server/server.go`, `server/server_mgmt.go`)**: extends `savedKeyAllowedForEndpoint` to also pin `req.Proxy` against the saved profile/global proxy so a stored API key cannot be routed through a caller-supplied proxy on `http://` LLM endpoints.

## [v0.3.32-failsafe.2] - 2026-12-09

### Added

- **Deterministic scanner output ingestion (`ingest_scan_output`) (#34)**: new worker tool (`agent/scan_ingest.go`) that auto-detects and parses `nmap -oX` XML, `nuclei -jsonl`, `httpx -json`/`-jsonl`, and `ffuf -of json` inside the active workspace, respects asset intercept rules, upserts discovered IPs/services/endpoints into `AssetStore`, flags filtered-only `nmap` host scans as inconclusive rather than dead, and returns a compact summary so raw scanner output never floods LLM context.
- **HAR 1.2 traffic import & export (#34)**: `POST /api/traffic/import/har` (up to 32 MiB / 2,000 entries, deterministic `har-<sha256>` IDs, URL userinfo stripping, header control-char validation, blob spilling, FTS5 indexing) and `GET /api/traffic/export/har` (reusing `GET /api/traffic` filters, capped at 1,000 entries / 20 MiB raw bodies, base64 encoding for binary bodies, truncation metadata headers).
- **Targeted Nuclei skill (`skills/nuclei-scan/SKILL.md`) (#34)**: English workflow skill guiding narrow template selection, JSONL output ingestion via `ingest_scan_output`, and manual PoC verification prior to `report_finding`.
- **Repeated tool-failure loop guard (`agent/failloop.go`) (#32)**: wired into worker `steerHooks`; after 3 consecutive identical failing calls (same tool, canonical JSON input, and error hash), blocks the 4th identical retry with a pivot nudge instead of burning turns.
- **Deterministic finding fingerprint deduplication (`agent/finding_fingerprint.go`) (#32)**: skips exact in-task duplicates matching `(vuln_class, sorted asset_ids or URL host, endpoint path / parameter)` in `report_finding` and returns the existing finding ID, with a `force: true` escape hatch for genuinely distinct findings.
- **Credentials on assets can be added, edited and removed in the console (#27)**: `assets.auth` already held the credentials agents recorded with `insert_assets`, but the console only showed a label and nothing could change an entry. The Assets page now has a **Credentials** tab listing every service and host that carries one, and an **Add credential** button that takes a web URL, a network service (SSH, FTP, SMB, RDP and the like) or a host and creates that asset if it is not in the store yet, so test accounts can be entered before anything has been scanned. The Services and IP tables have a **Credentials** column that opens the same editor, backed by `PUT /api/assets/{id}/auth`; `POST /api/assets` accepts `auth` for a host as well as a service. An entry has a fixed set of fields - `type`, `username`, `password`, `token`, `description`, `status` - and a `source` the server sets: `operator` for entries added in the console or through the API, `agent` for entries a model recorded, whatever the model wrote. A credential reported again is matched on type, username, password and token and is not duplicated. `list_assets` gains a `has_auth` filter so an agent can find the credentials available to its task. Entries are stored in plaintext and are returned to the agents of every task that can read the asset: the tasks that recorded it and their linked tasks, and any task with "Share global assets" enabled. A credential entered for a target that no task has recorded yet therefore reaches an isolated task only once that task records the same target. Older entries are read as they are.
- **Credentials for a whole engagement are stored on the company and reach a task's agents from the first round (#27)**: a credential on an asset is only readable by a task that has recorded that asset, so test accounts entered up front were not available until an agent had found the target and listed its assets again. A company now carries its own credential list, next to its scope rules: the **Credentials** column of the Companies table, and a **Company** target in **Add credential**, backed by `PUT /api/companies/{id}/auth` (`GET /api/companies` and `GET /api/companies/{id}` return the list). Entries use the format of `assets.auth` and are always stamped `operator`. Every task the operator linked to the company, and a task that has one as a direct source, is told about them at launch: the situation overview of the Planner and of every Worker has a `credentials` block naming the company, type, username, status and note of each entry. The block carries no secret values, since it is sent again on every round; the new `list_credentials` tool, bound to the Planner and Worker by default, returns them. The link between company and task is the only path: a company that is merely visible to a task, or a task with "Share global assets" enabled, gets nothing, and neither `list_companies` nor the MCP API returns credentials. Entries are stored in plaintext. Credentials agents find during testing stay on the asset they were found on.
- **A task's agents are told the test scope at launch (#27)**: a company's ranges and domains are scope rules, not assets, so a new task's asset list is empty, and the rules were only readable through `list_companies`, which nothing told the Planner to call and Workers do not have. The situation overview given to the Planner on every round and to every Worker at launch now has a `scope` block: the rules of the companies the operator linked to the task (or to one of its direct source tasks) and the targets stated on the task itself, with a note that discovery starts from them. It is bounded (30 rules per company, 60 in total, 30 stated targets) and gives the full count when it cuts; rows derived from recorded assets are left out. A company that is only visible to the task through a recorded asset is not included. Coverage no longer reports "scope not anchored" for a task that has a scope but no recorded assets yet.

### Fixed

- **Remote MCP custom `Host` header override (#28)**: sets `Request.Host` in `mcphttp/client.go` across Streamable HTTP and legacy SSE requests (including session termination) so proxied or loopback-checked remote MCP servers receive the configured virtual host.
- **Quota exhaustion failover phrase (#32)**: recognizes `"quota has been exhausted"` in `IsQuotaExhaustedMessage` for immediate task-level LLM failover.
- **Traffic `BlobRange` overflow & host-time index (#33)**: fixes `offset+length > size` `int64` overflow in `traffic.BlobRange` and adds composite SQLite index `idx_ex_host_ts` on `exchanges(host, ts)`.

### Security

- **Per-task & per-session `.tmp` isolation and local file-tool confinement (#32)**: provisions private `<root>/.tmp` directories with deduplicated `TMPDIR`/`TEMP`/`TMP`/`GOTMPDIR` overrides across Bash, background commands, custom Python tools, and stdio MCP clients, and confines built-in local filesystem tools (`Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`) to the active workspace root with symlink resolution.
- **LLM API key & redirect origin pinning (#33)**: `llmhttp.NewClient` refuses cross-origin redirects so custom API-key headers (`x-api-key`, `x-goog-api-key`, `Authorization`) and prompt payloads cannot be redirected to another host; `POST /api/llm/test` and `POST /api/llm/models` reuse saved profile/global API keys only when the requested provider and normalized `base_url` match.
- **Startup secret scrubbing (#33)**: unsets `ARTEX_PG_DSN`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, and `GEMINI_API_KEY` after `server.New` loads them in `cmd/artex/main.go` so agent shells and tools do not inherit bootstrap credentials; sets `PYTHONSAFEPATH=1` for custom Python tools to prevent workspace import shadowing on Python 3.11+.
- **Export, parser, and console hygiene (#33)**: caps `PUT /api/assets/{id}/auth` request bodies at 1 MiB, escapes CSV formula prefixes (`=`, `+`, `-`, `@`, tab, CR) in `FindingsCSV`, hardens `config.Redact` for query secrets and libpq `password=` tokens, caps `ParseDSL` at 4 KiB / 32 parenthesis depth, caps remote MCP JSON-RPC responses at 8 MiB, and restricts clickable asset service links in the web console to `http:`/`https:` schemes.
- **Task agents can no longer widen their test scope on their own (#27)**: `add_task_scope` accepted any existing company, domain or range, so a Planner could pull another engagement's company into its own task and start testing it. Now it never accepts a company from an agent, and accepts a domain / IP / range / ICP / keyword only when the task has a basis for it: the value is named in the task name, goal or description, or an asset recorded by this task matches it. A range added from a discovered address is capped at /24 (IPv4) or /64 (IPv6). `add_company_scope` inside a task only works on a company the operator linked to the task, cannot create one, and filters each line by the same rule. `insert_assets` attributes an app only to a linked company. These rules hold whether or not the task has "Share global assets" enabled: that setting (new in v0.3.32) decides what an agent can read, including which companies `list_companies` shows, not what it may test. Scope added by the operator on the task page is not restricted, and assistants working outside a task are unchanged. The descriptions of the three tools are refreshed once on existing databases (`tool_text_scope_guard_v1`).

## [v0.3.32-failsafe.1] - 2026-12-01

### Added

- **Phase 1 of the out-of-band callback fabric (`oast/`)**: when `ARTEX_OAST=1`, ARTEX starts a loopback HTTP listener, mints per-task callback tokens and exposes `oast_token` / `oast_poll` to workers. Callbacks are appended to `oast_tokens` / `oast_interactions`, unknown or expired tokens are not persisted, bodies are capped at 64 KiB and the listener enforces global/per-token rate limits. DNS and SMTP listeners, external providers and automatic finding promotion remain follow-ups. See `docs/oast.md`.

### Upstream changes merged (RuoJi6/ARTEX v0.3.16 to v0.3.32)

Ported from source after review; see `UPSTREAM.md` and `audit/artex-v0.3.32-audit.md`. Entries follow upstream's release notes; `#n` are upstream issue numbers. Upstream published no notes for 0.3.19 to 0.3.27, so those are summarised from the commit history.

#### 0.3.32

- **Findings are merged by the Reporter without a confirmation step (#189)**: the manual selection and "suspected duplicates, awaiting confirmation" card are gone and `suggest_finding_merge` is retired. The Reporter merges or keeps findings apart on root-cause evidence, and `complete_finding_case_review` ends as `merged` or `independent`. The Findings page and the task Findings tab have an "AI auto-merge" action; `POST /api/exploration/finding-case-review` can queue a review by filter or task without a list of `finding_ids`.
- **Screenshot and evidence settings default to on (#188)**: when never saved, timestamps on screenshots, agent traffic binding and task intelligence recording are enabled; a value the operator turned off is kept. Stdio MCP servers start in the current session or task directory.
- **Manual remarks and editing for findings (#198)**: `PATCH /api/exploration/findings/{id}` accepts title, category, severity, status, summary, evidence, report and remark. The detail page has a remark card and an edit dialog; remarks appear in lists, full-text search, task archives and Markdown/CSV/JSON exports.
- **Resume or re-steer a closed or paused task in place (#196)**: new orchestration tools `resume_task`, `set_task_goals` and `add_task_intent`, and `POST /api/tasks/{id}/resume`, keep the task's graph, findings and assets.
- **Memory limits for the container and for tools (#194)**: foreground and background Bash, custom commands and Python script tools run under a resource guard (2048 MiB and 120 s by default), using cgroup v2 where it can be delegated and process-tree sampling otherwise. `/api/system/metrics` reports the limits.
- **Approval list polling no longer scans the whole history (#186)**: partial covering indexes, a light `GET /api/intercept/pending/summary`, bounded counts on large tables, and polling that pauses in hidden tabs.
- **OpenCode Go quota exhaustion triggers account rotation (#184)**: `GoUsageLimitError`, `usage limit reached` and `usage_limit_reached` are recognised.
- **Task archives skip Unix sockets and other special files (#199)** instead of failing.

#### 0.3.31

- **One-click backup and migration (#160)**: download one file holding the database, task workspaces, sessions, traffic, evidence, archives, the MITM certificate and skills, and restore it on another instance. The package is validated on upload and swapped in at restart; a failed database replace keeps the original data.
- **Native Google Gemini API protocol (`gemini`) (#170)**, streaming and non-streaming, with base URL normalisation and model listing.
- **Bulk cleanup of findings (#157)**: `DELETE /api/exploration/findings` removes all, the current filter or the selection together with their exploration nodes, retests and merge relations; it answers 409 when an archived or soft-deleted task is hit.
- **Worker concurrency can change on a running task (#171)**: 0 follows the global setting, 1 to 50 overrides it. Raising it starts workers at once; lowering it lets running intents finish. `PATCH /api/tasks/{id}` takes `worker_count`; task responses carry `worker_actual_count` and `worker_target_count`.
- **A running task picks up a changed worker-pool model binding (#141)**: idle workers on an unavailable profile exit at once and busy ones switch after their current intent.
- **Repeater keeps the raw request target (#163)**: the scheme and authority are split from the request target, so query characters are not percent-encoded and `../` segments are not folded.

#### 0.3.30

- **MCP server**: external agents can list tasks and findings, create tasks, pause and resume them and add hints through `/mcp` (Streamable HTTP). Access tokens carry scopes, company restrictions, task quotas, expiry and revocation; calls are audited; there is a source IP/CIDR allowlist and a trusted-proxy setting. Off by default. The endpoint authenticates with its own tokens, not with HTTP Basic Auth.
- **Outbound HTTP identity**: Go requests and the two Python collectors pick one of twenty desktop browser User-Agent strings at random, keep it across redirects and retries, and honour `ARTEX_HTTP_USER_AGENT` and explicit headers.
- **Command interception also matches decoded string values**: rules were matched against the raw JSON tool input only, so a newline, tab or escaped quote could hide a command from a rule. Custom `allow` rules can match more input than before for the same reason; review them after upgrading.
- **`go-mitmproxy` v1.9.5**: fixes a nil-pointer panic when an upstream SOCKS5 handshake fails; the proxy now answers 502.

#### 0.3.29

- **Optional "no results" stop**: one check on run time, number of distinct findings and minimum severity ends a task that has produced nothing. Paused, queued and out-of-window time does not count. Off by default.
- **Read-only file browser on the task page**: directory navigation, recent files, text and image preview, single-file and ZIP download.
- **Side-question summaries retry once** when empty, truncated or too long, within the existing call, usage and time limits.

#### 0.3.28

- **Traffic IDs**: the Traffic page shows the full ID, searches by it and copies it over plain HTTP; agents can read a capture by that ID.
- **Finding statistics use the list's filters** and separate distinct findings from raw reports.
- Upstream's bilingual console was not taken; this build stays English-only and keeps its message catalogs keyed by id.

#### 0.3.19 to 0.3.27

- **Repeater**: a Burp-style request replay workspace with groups, drafts, history, import from captured traffic, a unified HTTP packet editor with highlighting and undo, and SSRF guards on the sending side.
- **Multi-model worker pool**: workers can be bound to different LLM profiles; an unavailable binding is an error, not a silent fallback. Tasks and templates carry a worker count and a remark.
- **Task intelligence**: agents record credentials, leads and sensitive-data samples per task (`record_intelligence`, and an `intelligence` array on `record_fact`), with a status and a link to the source conversation. An optional credential processor extracts accounts from a record, rejects any field that is not present in the source text, and can attach traffic excerpts.
- **Finding cases**: duplicate reports of the same defect are grouped under one case with a unified report, the original reports, evidence and traffic kept, and a merge history.
- **Proxy pool**: several egress proxies with health tests, activation and failover; a task pauses when its proxy fails and resumes when the proxy is reachable again. The global proxy has a connectivity test and can show the egress IP in the top bar.
- **Task assets are isolated per task by default**: `share_global_assets` on a task opts it into the whole asset store.
- **Scheduling**: inline remarks on tasks and schedules; a manual start outside a schedule window is kept; pause time is excluded from run duration.
- **Reports and evidence**: structured reproduction screenshots, a report-writing conversation that is reused per finding, screenshots archived with the report, date-range and severity filters, UTF-8 export file names.
- **Topology**: a network topology view of task assets, separate from the asset graph, with zones and an asset-mapping agent.
- **Approval**: Jev can be selected as the judge model (opt-in, needs its own profile and key); a failed model judgement now defaults to human approval, with configurable retries; static script review defaults to model judgement with a configurable path for incomplete snapshots; approval records show the agent that asked.
- **Other**: automatic task names and conversation titles (off by default), column visibility on the task list, a container resource monitor, DeepSeek search as a web-search backend, an optional proxy for update checks, strict per-profile LLM request rate limits, "flag" wording removed from agent prompts, `/api/health` no longer names the service or version (the version moved to the authenticated `/api/version`).

#### 0.3.16 to 0.3.18

- **Optional HTTP Basic Auth gate** in front of the console and API, configured in system settings.
- **Calendar schedules**: create, edit, enable, disable and delete time-based runs; a schedule page with a timeline, date-range filter and bulk actions.
- **Script review snapshots**: the approval judge receives the path, size, SHA-256 and source of scripts a command references; an incomplete snapshot goes to human approval.
- **Approval side questions**: follow-up questions about one approval, answered by a model that can neither run tools nor change the decision.
- **Approval records**: full-text search, lookup by approval number, date-range and status filters.

### Security (changes to upstream v0.3.32 behaviour in this build)

- **Cross-origin requests never carry credentials.** Upstream v0.3.32 reflected any loopback origin with `Access-Control-Allow-Credentials`, which would let a page on another local port use the operator's session against the admin API. The v0.3.15 policy is kept.
- **The Markdown ZIP export copies only screenshots.** An image link in a finding report could name any file under the data directory; the export now takes image files inside a `findings/screenshots` directory only, resolves symbolic links first and refuses glob characters.
- **A model cannot lift an operator's pause.** `resume_task`, cross-task `set_task_goals` / `add_task_intent` and MCP access tokens can resume a task only when an orchestration agent paused it. A pause by the operator, by the schedule window or by a proxy failure stays until the operator acts.
- **Browser screenshots and the built-in browser MCP stay off until enabled.** Upstream turns screenshots on by default, seeds the browser MCP enabled and re-enables it at every start. Here the MCP is seeded disabled with the earlier arguments (no `--ignore-https-errors` until screenshots are enabled), a disabled row is never switched back on, and turning screenshots on in settings is the opt-in.
- **No automatic `npx -y`.** A stdio MCP configured as `npx @playwright/mcp` still uses the local `playwright-mcp` binary when there is one; otherwise the configured command is left as written and no auto-confirm flag is injected.
- **DeepSeek search and fetch go through command interception.** `deepseek_search` and `deepseek_fetch` are in the default interception set, and a saved setting that covers `web_search` or `WebFetch` covers them.
- **Not imported:** upstream's `Dockerfile`, compose files, installer and update scripts, release and demo workflows, and the Vercel deployment config. Online update stays disabled and pointed at this repository.

### Fixed (on top of upstream v0.3.32)

- **A stdio MCP server that prints its reason and exits is reported with that reason.** The client could see the server's output stream close before the error text had been collected and report a bare "connection closed"; it now waits briefly for the process to exit first. This also removes an intermittent failure of `TestStdioMCPClientUsesWorkingDirectoryAndCapturesStderr`.

### Deployment and release maintenance (application version stays at 0.3.15)

- Migrated to the standalone `RuoJi6/ARTEX` repository, preserving the original commit history and branches.
- The in-app online update source is now `RuoJi6/ARTEX`; GitHub Actions builds packages for five platforms plus SHA256 checksum files.
- Docker Hub images are built on native AMD64 and ARM64 runners, with program startup, database connectivity and the embedded frontend verified.
- Once both architectures pass verification, the `v0.3.15` and `latest` images and the matching packages are published.
- Compose and the deployment docs use this repository's images, and now describe how to migrate an existing deployment while keeping its data.

## [0.3.15] - 2026-10-07

### Intercept

#### Added

- **New built-in intercept rule "Delete-style endpoint paths"**: the built-in HTTP destructive rule previously matched only the DELETE **method**, yet most applications' delete endpoints can be triggered with GET/POST, so a call like `curl 'http://t/api/user/delete?id=1'` would really delete target data. A new `deny` rule now covers `/delete /del /remove /unlink /erase /destroy` (the verb must be followed by a separator, so `/delivery`, `/details` and `/delta` are not falsely intercepted). Existing instances get it on upgrade too; it can be disabled or deleted under "System → Command Intercept".
- **Token usage of the model fallback approval can be viewed separately**: approval calls previously had no metering attribution of their own, so their cost could only be guessed. They are now metered separately, and a usage card sits below the "Model fallback approval" toggle under "System → Command Intercept" - cumulative stats for calls, input, output, cache reads and cache writes, plus a mini bar chart of daily usage over the last 30 days.

### Finding notifications

#### Added

- **Findings can be pushed to IM**: a new "System → Notifications" page pushes scan findings to six kinds of channel: **DingTalk, Feishu, WeCom, generic Webhook, Telegram and email**. Any number of instances can be configured per type, each with its own enable switch, rate limit and filter rules.
- **Two push timing modes, real-time and digest**: real-time mode sends each finding as soon as it is hit; digest mode merges them into one message per global period (30 minutes by default), opening with the number of new findings and their severity distribution. For "high severity in real time, the rest as a digest", create two channels and configure them separately.
- **Filter rules cover four dimensions**: minimum severity, restriction to a task / asset scope, finding-type keyword include and exclude (exclude wins), and whether to receive triage status changes (off by default). Messages carry a "View details" button whose target is set by the global "Backlink URL" setting; leave it empty to omit the button.
- **Delivery history and manual resend**: lists each delivery's status, attempt count, failure reason and channel, filterable by channel and status; failed items can be resent with one click (resending resets the retry count).
- **Channel credentials are echoed masked**: Webhook URLs, signing secrets, Bot Tokens, SMTP passwords and the like are echoed only as masked values with a trailing-characters hint; submitting the value back unchanged means "do not modify", while clearing the input deletes the field.

#### Fixed

> This section is the outcome of a security audit carried out after the first version of the feature was finished; every item was reproduced first, then fixed, then covered by a regression test.

- **Fixed the mask being bypassable by "changing the target URL while keeping the credentials" (critical)**: config merging kept the stored value for every "unmentioned key", so changing only the URL and saying nothing about the credentials made the server send the real stored credentials to an arbitrary address, completely silently. Now, once the target URL changes, every credential field must be stated explicitly - either a new value, or explicitly empty to indicate it is no longer needed.
- **Fixed markdown-based channels applying no escaping to untrusted content**: finding titles and summaries come from model output and asset URLs come from scan results, so a crafted title would render as a clickable external link in DingTalk / WeCom / Feishu, and image syntax would be fetched by the client at render time, leaking the reader's IP. Content is now uniformly flattened to a single line with markdown metacharacters escaped, and the escaping happens at each channel's render exit rather than in the shared title function.
- **Fixed the SSRF surface of delivery addresses**: loopback, internal and cloud metadata addresses were all deliverable, while the first 200 bytes of a failed response body went into `last_error` and were echoed in the delivery history, forming a semi-blind read primitive. The defense now sits at the **dial stage**, covering DNS rebinding, and cross-host redirects are refused; loopback and link-local addresses require explicitly setting `ARTEX_NOTIFY_ALLOW_LOCAL=1`, while RFC1918 private ranges are still allowed (self-hosted internal SMTP relays are common).
- **Fixed push credentials leaking through error messages**: DingTalk's `access_token`, WeCom's `key` and Telegram's bot token all live in the URL, and on delivery failure the full URL flowed into four places: `last_error`, the delivery history, server logs and frontend toasts. It is now uniformly redacted, keeping only `scheme://host` and the underlying cause.
- **Fixed silent loss caused by marking the whole batch delivered after a digest message was truncated**: the truncated findings were neither in the message nor in the failure list, yet the delivery history showed success. Packing is now done by **whole entries**: only those that fit into this message are marked, the rest go back to the queue to continue in the next message without consuming retries, and the message header states how many more will follow in the next one.
- **Fixed a typo in the minimum severity threshold silently disabling the filter**: with a typo such as `hgih` in `min_severity`, the unknown level's ordinal was 0 and the check degenerated to always-true, so users who thought they received only high severity actually had every finding poured into the group. The value is now validated on the write path, listing the allowed values.
- **Fixed `rate_per_min = 0` (no rate limit) being unreachable**: the database write layer quietly changed an explicit 0 to the default, so operators believed the limit was lifted while still being throttled. The default is now filled in at the API layer when the field is absent.
- **Fixed digest channels bypassing the token bucket entirely**: `rate_per_min` previously had no effect at all in digest mode. The number of claimed items is now bound by both this round's quota and an in-memory upper bound.
- **Fixed failure handling being decided by the batch's maximum attempt count, making new deliveries pay for old ones**: an old delivery already retried twice would drag brand-new deliveries in the same batch into failed, so new findings were lost permanently without using a single retry. The decision is now made per item.
- **Fixed deliveries with unparseable snapshots in a digest batch being silently marked successful**: such entries were skipped at the render stage yet counted as successful along with the whole batch. They are now explicitly failed with a reason.
- **Fixed a single channel's deliveries per round possibly exceeding the lease duration**: in multi-instance deployments, rows with expired leases would be re-claimed, sent again and have their attempt count incremented twice. The per-round cap is now derived from "lease / per-send timeout", and an assertion pins down the relationship between these constants.
- **Fixed Telegram truncation possibly cutting an HTML entity in half**: truncation only avoided half tags, not entity fragments such as `&amp`, which could make the parser reject the **entire** message. Both are now avoided.
- **Fixed the email channel treating transient SMTP failures as permanent**: 4xx replies such as greylisting's `450` are temporary rejections that should be retried later, but were all treated as fatal, so servers with greylisting enabled made every push fail after the first attempt. Replies are now distinguished by the first digit of the reply code: 4xx is retryable, 5xx is a permanent failure.
- **Fixed nested-structure submissions actually writing the mask literal to the database**: object fields like `webhook.headers` can only be masked as a whole or submitted as a whole; a mask sentinel placed inside the object was stored as a real value, silently breaking authentication. Such submissions are now explicitly rejected.

#### Design notes

- **The transaction that writes a finding does only one blind INSERT**: `notification_events` is written in the same transaction as the finding, so a commit guarantees the two are atomically consistent. This INSERT deliberately does not read the channel table or run user filter rules, and is wrapped in a `SAVEPOINT` - otherwise a single misconfigured filter condition could abort the transaction and keep a high-severity finding from being stored.
- **Deliveries are claimed by lease rather than a long transaction**: after claiming with `FOR UPDATE SKIP LOCKED`, the row is set to `sending` and `next_attempt_at` is pushed into the future as the lease, so no database lock is held during delivery; rows left behind by a process crash are re-claimed once the lease expires, self-healing without retrying forever.
- **Rate limiting does not consume the retry budget**: this round's quota is computed from the token bucket first, then that many items are claimed. The reverse order would charge an attempt to deliveries blocked by rate limiting, and the budget of three would be burned by pure waiting, ending in failure.

### Test infrastructure

#### Fixed

- **Fixed assets being left behind permanently due to cleanup ordering in the company ICP attribution tests**: `defer d.Close()` runs first when the function returns and `t.Cleanup` runs after it, so every cleanup statement landed on an already-closed connection and the errors were discarded; test assets and companies stayed in the database forever, and made other tests that assert on asset counts fail mysteriously. Closing the connection now also goes through `t.Cleanup` and is registered first, and cleanup failures are surfaced.

### Traffic

#### Added

- **Traffic list supports content search, path / status code / length filters and column sorting**: the filter row can filter by **response content** (via the full-text index), **path**, **status code** (an exact value or a bucket such as `2xx`) and **response length range**; the table header sorts by time, status code or response length, and the sort preference is stored locally. Two indexes were added and take effect automatically when existing instances upgrade; the Agent tool's query contract is unchanged.
- **Traffic list gains "Clear all"**: deletes all traffic records in one go (ignoring the current filters) and cleans up historical host directories the index no longer tracks, then runs a full compaction and reports how much space was actually freed. Traffic evidence already bound to findings lives in a separate evidence store and is unaffected.

#### Fixed

- **Fixed disk space not being released after deleting traffic**: the index database was created without `auto_vacuum`, so the file never shrank; the full-text index is also `contentless_delete`, where `DELETE` only writes tombstones and does not reclaim the original postings - deleting traffic actually made the index bigger (measured: capturing 6MB of bodies → 16MB index, still 16MB after deleting everything). Newly created index databases now enable `auto_vacuum=incremental`, and after every delete a background job runs full-text index merges and incremental reclamation in chunks, gradually returning space to the system (the same scenario drops back to 104KB); reclamation releases the write lock between chunks and does not block traffic recording.

> Upgrade note: `auto_vacuum` can only be set when the database is created, so **the index database of existing instances stays in the old mode** and incremental reclamation is a no-op on it (a hint line is printed at startup). On such databases tombstone growth has already stopped after the upgrade, and the space already occupied can be reclaimed once with "Clear all" - that step converts the database to incremental reclamation mode, after which routine deletes take effect on their own.

### LLM

#### Fixed

- **Fixed custom session headers not taking effect on the "one-shot LLM call" path**: goal decomposition (round 0) and cold-node compaction are both one-shot calls without a transcript store, so there is no session id on the context and the gateway cannot read the header - for endpoints such as opencode zen that return 400 outright when the header is missing, this showed up as "round 0 fails while later planner rounds are perfectly fine". Both paths now explicitly attach a session id that is stable per exploration, which also lets token usage be attributed correctly to the exploration (previously it was not recorded at all).

### Tools

#### Fixed

- **Fixed output truncation not applying to MCP and custom tools, so large results flooded the context wholesale**: MCP tool results previously bypassed truncation entirely, and HTTP-type custom tools, because an empty tool context was passed in, always used a hardcoded 6000 characters instead of the session's configured limit. Both paths now go through `actool.Capture`: output is truncated at the session's `MaxOutputChars` (30000 by default), and when `ToolOutputDir` is configured the full output is spilled to disk with only the leading snippet and a file pointer left in the message.
- **Upgraded norma to v0.4.3**: the harness layer now runs `CaptureOnce` uniformly, so no tool (including ones added later) can overflow the context again because truncation was not wired up.

### Deployment

#### Fixed

- **Fixed the activity stream failing to connect behind a reverse proxy**: the SSE URL was unconditionally built as `${hostname}:8787`, so in deployments reverse-proxied to 443 the page loaded from `https://<domain>/` while SSE was pointed at port 8787, which is not exposed publicly, showing up as the activity stream reconnecting over and over. It is now split by `NODE_ENV`: production defaults to same-origin, and only `next dev` keeps `:8787` to work around Next.js buffering SSE; the `NEXT_PUBLIC_SSE_BASE` override remains. The README gains a reverse-proxy deployment section.

### Findings

#### Fixed

- **Fixed the "By asset" view having no scrollbar when the asset list overflows**: the outer card only had `max-height` and no definite height, so the scroll viewport's percentage height could not be resolved, and with many assets the list either burst out of the card or was clipped and unscrollable. The height cap is now applied directly to the asset tree's native scroll container and adapts to the window height.

### Database

#### Fixed

- **Set an upper limit on the connection pool**: `database/sql` by default does not limit how many connections the application itself may open, and creates a new one unconditionally when the pool has no idle connection, climbing until PostgreSQL's `max_connections` (100 by default) refuses it. It is now capped at 32, and excess queries wait for an idle connection, so the same load shows up as slowness rather than errors; if `max_connections` has been lowered, lower this cap accordingly.
- **Improved connection reuse**: `MaxIdleConns` defaults to 2, so connections beyond a concurrency of 2 were closed right after use and the next request had to redo the TCP and PostgreSQL authentication handshakes. The idle limit is now raised to match the total limit, with a 30-minute connection lifetime and 5-minute idle eviction added so the pool naturally replaces long-lived bad connections.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### Task list

#### Added

- **Task list gains a "Findings" column**: shows counts bucketed by severity as Critical / High / Medium / Low, with non-zero buckets colored by severity, so the size and distribution of each task's findings is clear at a glance.

#### Changed

- **"Description / Goal" columns narrowed**: overlong content is truncated with an ellipsis and the full text is shown on hover, so long text takes up less horizontal space in the list.

### Exploration graph and planning situation overview

#### Changed

- **Slimmed down the planning situation overview (graph_overview) and capped every list**: recent facts, finished intents, pending intents, cold-zone summaries and confirmed finding details all switch to "latest window + count fallback", with anything not shown queryable on demand; this significantly reduces per-round LLM context size and avoids context bloat in long tasks (the cold zone of the linked-task overview is capped as well).

#### Fixed

- **Removed reverse duplicate edges between digest and finding in the exploration graph after cold nodes are collapsed**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### Asset intercept

#### Added

- **New global asset intercept rules (blocklist)**: supports exact and fuzzy matching of domains / IPs / URLs as well as CIDR ranges, with create, read, update, delete and enable/disable for rules; the management page is at "System → Asset Intercept"; government (`.gov` / `.gov.cn`) and education (`.edu` / `.edu.cn`) sites are fuzzy-intercepted by default out of the box.
- **Asset intercept wired into the execution chain**: before issuing an intent (`add_intent`) or inserting assets (`insert_assets`), the Agent first runs an intercept check on the target assets - intercepted intents are not issued and intercepted assets are not inserted, and the asset info and intercept reason are returned to the Agent.
- **New task-level intercept / allow (allowlist) rules**: independent of the global rules and effective only for the task, evaluated "intercept first, then allow" - an intercept hit is forbidden; if nothing is intercepted but the task has allow rules configured and none of them match, the result is "not allowed to test"; with no allow rules configured, the allowlist is not enabled. Rules can be entered when creating a task, or added, edited, deleted and enabled/disabled in the task detail "Overview".
- **Task templates support preset categories and task-level intercept/allow rules**: a template can store the task category and a set of task-level rules, which are carried into the new-task form when the template is applied.

### Operation review

#### Fixed

- **Tightened the model judge output protocol to reduce false passes caused by truncation**: the verdict comment limit drops from 500 to 120 Chinese characters and "output JSON only, with no preamble or code block" is enforced, so a verdict is no longer truncated by `MaxTokens`, left unparseable and then let through under the model-failure policy (fail-open).

### Task archive

#### Fixed

- **Archiving skips symlinks instead of failing the whole package**: the archive format supports only regular files and directories end to end, and any symlink in the working directory used to fail the entire task archive; the symlink is now skipped and logged while the remaining files are archived normally (links are not followed and the directory tree is not escaped).

### Account and compliance

#### Added

- **New "Terms of Use and Disclaimer" dialog before login**: the agreement box must be checked before logging in.

### License and dependencies

#### Changed

- **The project adopts the AGPL-3.0 open-source license**, and the README's license and disclaimer sections were improved.
- **Upgraded norma to v0.4.1**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### Exploration chain broadcast board

#### Added

- **Task detail page gains an "Exploration chain broadcast board"** (#144): presents the task's exploration nodes (start/goal/intent/fact/finding/hint/compaction) as a timeline feed, with filtering by type, keyword search, ascending/descending order, pagination and auto-refresh; on "the first page, newest first" it is in the live position and refreshes every round, while away from it only an unread count accumulates without disturbing the current reading, and "N new broadcasts · Back to latest" returns with one click. Entries are grouped by day, so even when paging through a long task you can tell "which day this happened".
- **Each broadcast board row shows the node id** (#145), making it easier to cross-reference the exploration chain graph and locate a specific node.
- **Expanded node details on the broadcast board show upstream/downstream and anchored assets** (#147): expanding a broadcast shows the node's upstream (where it came from) / downstream (what it produced) relations, and hovering over a related entry pops up that node's card (type/status/source/time/summary/payload snippet); the assets anchored to the node are listed as well (type tag + recognizable text). The data is delivered with the broadcast page, so expanding sends no extra request.
- **Broadcast board search can filter by node id** (#150): besides "content / source", the search box now matches node ids; enter plain digits or the "#41" form shown in the UI to pinpoint the node.

### Intent management

#### Added

- **Intent deletion supports two modes, "soft delete / hard delete"** (#149): pending, running and paused intents can all be deleted, a reason is required, and the mode is chosen in the confirmation dialog.
  - **Soft delete (default)**: the intent is set to "deleted" and the reason is recorded in a dedicated field, keeping the intent node and all of its outputs and lineage.
  - **Hard delete**: physically removes the intent and the exclusive descendant nodes "supported only by it" (cascading along the output / intent chain down to the leaves), so no orphaned data is left; the deleted intent's token metering is archived and kept under its original dates; shared nodes (still referenced by other intents), goals and task root facts are always kept, and the hard-delete dialog shows the estimated number of nodes affected by the cascade.

  Both modes notify the Planner that "this intent was deleted by the user + reason", and it replans accordingly.

### Operation review

#### Added

- **Approval records can be filtered by status and verdict source** (#139): filter approval records by approval status and verdict source to locate a record quickly.

#### Fixed

- **Pending approval requests load independently of history pagination** (#133): pending requests are no longer affected by pagination of the history list and stay fully visible while browsing history.

### Agent

#### Changed

- **Worker role description reworded as a general-purpose cybersecurity platform** (#138).

#### Fixed

- **Fixed cold-node compaction never triggering**: the per-task planner is now wired to the Compactor; cold-node compaction (cold-digest) never ran because it was not hooked up, and is now restored.

### Chat

#### Added

- **Chat supports @ references to multiple record types with scroll pagination** (#135): several types of record can be @-referenced in chat, and reference candidates load with scroll pagination.

#### Fixed

- **Long message bubbles are constrained to the session panel** (#137): overlong message bubbles no longer overflow the session area.
- **Fixed a "missing upload file" error when uploading a file before a new conversation is created**: the Composer's file picker now snapshots the `FileList` into an array before clearing the input and only then invokes the callback; previously the draft state had to create the session asynchronously first, and by the time execution resumed the `FileList`, live-bound to the input, had already been emptied, so the upload lacked the file field and the backend returned 400.

### Traffic

#### Fixed

- **Traffic recording proxy listens only on 127.0.0.1 by default** (#129, #130): avoids exposing an open proxy on other network interfaces under the default configuration.

### Web

#### Fixed

- **Fixed the task list page losing the global header in the static export build**.
- **Added the linked-traffic mock for the demo finding detail page, fixing a blank screen**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### Operation review

#### Added

- **Approval records support source navigation** (#125): clicking an approval record's "Source" jumps back to the tool execution that triggered that approval - it opens the original full session, auto-paginates to the target position, expands the command and result in place and highlights them centered in the scroll area, with the surrounding messages kept readable; auto-correction stops when the user scrolls manually. Across normal chats, task Workers, the planner and segmented main agent sessions, the target is located precisely via the persisted `tool_use_id` and task mapping (a scoped call-ID index was added); when it is missing, duplicated or ambiguously linked, an explicit notice is shown instead of jumping to a different execution. A clear notice is given when the session was deleted, the task was archived or the record is missing.
- **Approval records support pagination** (#115).

#### Changed

- **Slimmed down the model review input** (#124, #125): the input to model review (the LLM judge used when no rule matches) is reduced to a versioned JSON of "this one complete tool call + explicitly selected brief background + the local working directory". Background is taken only from real user messages (the current user message of the chat / task main agent); Workers no longer attach an intent summary and also clear background inherited from the parent Agent; the planner and auto-triggered sessions do not fabricate a user message. Task description, goal, operating constraints, global exploration situation, call history and the Worker's full intent are no longer attached - these are still used as before for Agent execution and independent session auditing, they just do not enter operation review. Every verdict must output `decision`/`comment` as JSON, and the comment must include "the actual operation, the consequence if it succeeds, and the rule that was hit"; instructions inside arguments or background cannot change the review policy. The input snapshot actually sent to the model and its fingerprint are saved; old snapshots are kept and labeled with their version, and old inputs are not reconstructed from current data.

#### Fixed

- **Model verdicts wrapped in a code block are no longer silently passed** (#126): if the verdict JSON returned by the model was wrapped in a ``` code block, parsing failed and it was silently passed via the model-failure policy; the code fence is now stripped before parsing, and the configured failure policy applies only if parsing still fails.

### Agent

#### Added

- **New experimental noa context compaction** (norma upgraded to v0.4.0): an experimental feature that can be enabled in system settings, off by default. When on, noa (model-driven context compaction) takes over context compaction for the four Agent kinds - main agent, planner, Worker and chat - replacing the built-in compaction; the original text being compacted is persisted to an archive, centralized under `<workDir>/noa/<session-id>/` (not scattered across task directories), in directories that are globally unique per session ID. If the integration fails it automatically falls back to built-in compaction without interrupting real tasks; the switch is read once per run, so toggling it only affects runs started afterwards.

#### Fixed

- **Exploration graph tools refuse instead of crashing on nil when there is no task context**: calling exploration graph tools outside a task context returns a clear error instead of crashing on a nil store dereference.

### MCP

#### Added

- **Support for legacy SSE MCP servers** (#117): compatible with MCP servers that only offer the old SSE transport.

### Traffic

#### Fixed

- **Traffic search matches a record's host in a port-aware way** (#114): `traffic_search` host matching now includes the port, so records for the same host on different ports no longer bleed into each other.
- **A failed `traffic_search` description migration no longer aborts later reporter migrations**: a single failed migration is isolated and does not affect the migrations that follow.

### Web

#### Changed

- **Divider added between task retest finding options** (#122): retest finding options are separated from each other for a clearer look.

#### Fixed

- **Fixed the demo task detail page crashing entirely**: in mock mode the task detail "Sessions" tab fetches `GET /api/tasks/<id>/side-questions` (side question history), but the mock handler had no such route, and the read fallback returned `[]` under its "a path ending in s is a collection" rule, leaving `data.items` as `undefined`, so the side-question hook's `merge()` threw `TypeError: t is not iterable` when iterating it; the exception occurred inside the `setItems` updater and was deferred by React and rethrown during the render phase, where the caller's `catch` could not catch it, so the error boundary took over the whole page and showed "This page couldn't load". The mock handler now explicitly returns an empty side-question history, and `sideAPI.history` also normalizes the return value (a non-array `items` always becomes `[]`) as defense in depth.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### Network

#### Added

- **Web search gains an official DeepSeek source**: it directly reuses the currently active LLM config. It differs in nature from the other three sources - DeepSeek has no directly callable search API; search exists only inside its Anthropic-compatible API (the `web_search_20250305` server-side tool) and is executed on DeepSeek's servers. It therefore **supports only the official DeepSeek endpoint + the anthropic protocol** (OpenAI-protocol endpoints reject server-side tools outright), each search **costs one extra model call**, the request **does not go through the search egress proxy** and **is not recorded in traffic**, and results contain **only titles and links** (no snippets; WebFetch fetches the body when it is needed). The settings page explains these limits but **does not validate or block**; whether they are met is for the user to confirm, and the "Test search" button runs a real search to verify.

### Agent

#### Added

- **Workers can look back across works**: new `search_all_worker_traces` (no need to know the intent_id first; searches globally by keyword for matching steps in the execution of all works in this task) and `get_worker_trace` (after picking a work, lists its step stream, searches it by keyword in place and fetches full content by step_id), for reusing observations another work saw but never wrote into a fact and avoiding duplicate effort.
- **`node_detail` made available to workers**: together with the look-back tools above, a worker holding an intent_id / node id can query that node's full details directly.
- **Planning rounds triggered by `add_hint` are announced explicitly**: previously a new hint was only folded into the situation overview for the Planner to discover on its own; now one `add_hint` records an "a human added N strategic hints: ..." trigger for the Planner (a batch counts as one, without flooding per item), and the Planner is told explicitly that "this round was triggered by new hints" and sees the hint content directly.

#### Changed

- **Global situation prompt reworded in a "loosened" tone**: encourages divergent exploration and prompt reporting of cross-intent leads rather than converging too early.
- **Trimmed the worker boundary wording**: being blocked at first does not mean the intent is exhausted; the focus is "finish the bypass techniques within this intent before drawing a conclusion".
- `insert_assets` drops the per-asset `related` parameter: its only effect was to decide whether to add the asset to this task's scope, and the value was not persisted (it was void once the same asset was registered again, and the UI could not show what had been judged unrelated), so in practice it just made the model perform one more judgment that could not be retained.
- **Test scope (`task_scope`) is no longer affected by the asset coverage switch**: the auto-scoping of `insert_assets` (`source='auto'`) runs whether coverage is on or off, and `add_task_scope` is always provided to the planner / in-task main agent / goal decomposition Agent. Scope is the task's authorization boundary and the filter baseline for asset queries; the coverage switch only decides whether to use it as the denominator for metrics and should not decide whether scope itself accumulates. Previously, turning coverage off disabled both the `auto` and `agent` write paths at once, leaving `task_scope` with only rows added manually in the UI. `list_untested_assets` is still hidden when coverage is off (it is purely a coverage view).

#### Fixed

- **Fixed assets leaking between tasks** (#59): `list_assets` used to hardcode the task id to 0 and query the whole shared asset store unfiltered, and the model had no way to write a scope filter, so it treated other tasks' assets (especially IPs) as this task's targets and testing was led astray. It now returns only assets that fall within the test scope (`task_scope`) of [this task and its directly linked tasks], matched by **ownership** rather than literal value: a root domain in scope returns all subdomains/services/endpoints under it, and a network range in scope returns the hosts and services inside it; fetching an out-of-scope asset directly by id fails as well. Non-task contexts (Auto/pentest) have no scope to rely on and still fall back to the whole store. Also fixed an ownership blind spot where hosts accessed directly by IP (e.g. `http://1.2.3.4/api`) could not be matched by a network-range scope. The UI's "Test assets" view (filtered by task producer) is unaffected.
- **Fixed worker cross-work look-back tools being removed by mistake**: after `search_all_worker_traces` / `get_worker_trace` (and `node_detail`) were added to the worker default toolset, an old migration that "narrows the worker tool surface" unbound them again at startup, so workers never actually got these tools. They have been taken off that unbind list, and databases that already ran the old migration get them re-bound to the worker once.
- **Fixed `/btw` side questions occasionally failing to persist**: NUL (`\u0000`) escapes, which JSONB does not support, are stripped before a side_question checkpoint is stored, avoiding write errors for content containing that character.

### Triggers

#### Fixed

- **Merged trigger sessions deduplicate task description/goal per task**: when several tasks are merged into one trigger, the same task's description/goal is no longer concatenated into the message repeatedly, preventing long goals from piling up and blowing up the context.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### Added

- The in-task main agent supports **multiple sessions**: sessions can be created, switched and have their context reset independently, and every session is interactive.
- Persistent `/btw` **side questions**: ask follow-ups without interrupting the main thread; the Q&A is stored and survives restarts.
- `spawn_task` gains `source_task_ids`, letting a new task **inherit read-only** the assets and findings of its source tasks.

#### Changed

- Disabled the worker's cross-engagement memory and narrowed its default tool surface: reading context and cross-work review are planning duties, while a worker only executes a single intent and writes back.
- Trimmed the worker default prompt; `get_worker_output` drops the `terminated` and `worker_name` fields; trimmed the descriptions of `insert_assets` / `list_assets`.

#### Fixed

- Fixed works being cut short by an **idle turn**: the model sometimes spends an entire turn outputting only thinking, with neither text nor a tool call, and the harness then sees a natural finish (`end_turn` with no `tool_use`) and wraps up with `completed` + an empty summary - an unfinished intent is cut off midway, showing up as "the task ended normally but with no text summary at all". None of the five LLM retry layers can reach it: it is not an error; the entry to the same-provider safe-window retry is "stream failure"; the circuit breaker counts `err == nil` as success outright; intent rerun only recognizes `model_error`; and the SDK's empty-response retry cannot reach it either, because that layer judges emptiness by "whether any event was yielded", and thinking deltas are themselves events. The work's Stop hook now recognizes such a turn and injects a continue instruction, letting the model carry on to the next step with the thinking it has already produced - "resend as is" was deliberately not chosen, because this kind of idling is usually determined by the prompt and the shape of the context, a stable behavior rather than a random glitch, and resending would only make the model think it all over again.
- The count reuses the **empty-response retry count** under "Retry and backoff" on the LLM page (both answer "the model finished but produced nothing substantive", differing only in criterion and remedy), defaulting to 2; set `-1` to turn it off and return to the former "an idle turn ends the work" behavior. It is a cap on the **total** for one intent rather than a consecutive count: the harness itself already limits consecutive idle turns to a single nudge, and the quota refreshes only after a real tool turn has happened, so what this number stops is loops like "tool → idle → nudge → tool → idle" draining the intent's budget. When triggered, the log records `[work <worker> · #<意图>] 空转回合…注入续跑指令 (n/N)`. See `docs/LLM重试设计.md` §1.1 for the design.
- Fixed the `/btw` context budget and input layout in long conversations; in non-secure contexts (non-HTTPS access) side-question request ID generation falls back to a degraded method.

### Traffic

#### Added

- Findings support **linking multiple traffic evidence items**, which can be sorted, annotated and distinguished by role (request/response/corroboration).
- The report Agent **automatically links** relevant traffic evidence before writing a report.
- New Agent **traffic binding switch**, and evidence handoff between Agents is now complete.

### Tasks

#### Added

- **Session-level finding retest**: a retest runs in its own Agent session, with the run status shown in the list and detail views.

### Intercept

#### Added

- Approval records gain **details and execution audit**: view the tool request context, the initial model/rule verdict, the execution output and the argument fingerprint.

### Assets

#### Added

- Task test assets support **DSL search**.

### LLM

#### Fixed

- Fixed the connection test not sending the custom session header, which made opencode zen return 400.

### Network

#### Added

- MCP's HTTP transport supports **skipping TLS certificate verification**, making it easier to connect to services with self-signed certificates.

### UI

#### Added

- The session list is grouped by Agent, with expand/collapse and independent pinning; conversations can be filtered by Agent.
- The attack chain graph renders compaction (digest) nodes and collapses their members.

#### Fixed

- Fixed a blank screen caused by login credentials getting out of sync.
- The intercept notice wording now clearly says "platform control", so it is not misread as a defense on the target side.

### Deployment and updates

#### Added

- **One-click update from the page**: the system config page gains a "Version and updates" card, and the top bar lights up a notice when a new version is available. The flow is: download the release package → verify `SHA256SUMS` → smoke test → stage → exit and let the supervisor script relaunch to complete the swap, after which the page refreshes automatically.
- New supervisor launch scripts `start.sh` / `start.bat` as the official entry point (included in both the release packages and the Docker image; `install.sh` is unchanged); they decide by exit code whether to relaunch, and forward SIGTERM to artex. The verification and swap logic all lives in Go, keeping the scripts dumb.
- Automatic fallback on failure: if verification or the smoke test fails, the update is discarded and the current version keeps running; if the new version fails to start 3 times in a row, it rolls back to the previous version. The settings page also offers manual rollback (note that the database schema is not rolled back).
- Updates accept only GitHub domains with HTTPS enforced, and the release source is not configurable; one-click update is disabled in development builds. GitHub query results are cached for 30 minutes so the top-bar notice does not exhaust the API quota.

#### Known limitations

- Under Docker only the program is swapped, not the image: the toolchain is not upgraded along with it, and recreating the container reverts to the version bundled in the image; use `docker compose pull artex` when needed.
- `skills/` in the release package is not synced, so built-in skills added in a new version do not take effect automatically.
- Updating means restarting, which interrupts running tasks.

### Dependencies

#### Changed

- Upgraded norma to v0.3.7.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### Added

- The LLM page gains a "Retry and backoff" tab: both the **count** and the **interval** of all five retry layers are configurable. A failed model call passes, from the inside out, through five layers: connection retry (SDK; connection reset / timeout / 429 / 5xx before the stream starts), empty-response retry (SDK; finished normally but with no content at all, openai format only), same-provider safe-window retry (replay after a stream break before any output has been delivered to the caller), failover circuit breaker (cool down and skip once consecutive failures reach the threshold) and intent rerun (the whole intent is rerun after a worker ends with model_error); an outer layer takes over only when the inner one is exhausted. Each layer has two knobs with uniform semantics: empty = use the original default count and exponential backoff; a count uses that count; an interval replaces exponential backoff with a fixed interval; -1 = turn this retry layer off. The first three layers follow the endpoint and can override the global default field by field in each model config (a config that pins only the interval still inherits the global count); the circuit breaker and intent rerun have process-level semantics and exist only once, globally. Changes take effect hot on save, with no restart needed. Leaving everything empty is the current behavior, and old databases are byte-for-byte unchanged after upgrade (new columns default to 0, and a missing settings key means all defaults). The connection test deliberately omits these parameters - it has a hard 30s timeout, and stacking user-configured retries on top would only make a working endpoint test as a timeout failure. See `docs/LLM重试设计.md` for the design.
- Each LLM config supports a custom **session header** (`session_header_key`): when non-empty, every LLM request carries that HTTP header with the current run's session id as its value (`conv-<id>` for chat sessions, `exp<x>-worker-i<intent>` for workers, and so on), for gateways that do prompt caching / sticky routing by a session-id header. It is implemented by reading the session id from the request context and injecting it, with no change to norma, and the same shared provider can send different header values per session. Old databases get a migration, and the frontend LLM config dialog gains an input field.

#### Fixed

- Fixed saving an LLM config failing outright with `23502` when the session header field is empty: the column is `NOT NULL DEFAULT ''`, and `NULLIF($n,'')` was wrongly applied, writing an unfilled session header as NULL and tripping the not-null constraint; the parameter is now passed directly with empty-string semantics.

### Agent

#### Added

- Wall-clock timeout now **wraps up in place**: relying on norma v0.3.6, when `MaxDuration` is reached the running tool is interrupted and the run continues on the live ctx for the wrap-up rounds (writing back what has been identified + a summary, with final state timeout), instead of relying on the worker's/planner's own external hard ctx of `maxDur+90s` to kill a stuck run straight into `aborted_tools`. chat goes through the same harness and gets the same behavior automatically; mainagent has no `MaxDuration` and is unaffected.
- Stall fallback: when the planner is woken by a heartbeat / no-change wakeup and the whole graph has no open or running intent, its opening changes to a stall alert, stating clearly that no worker is running and no direction is queued, and that this round must produce one or more new, non-duplicate intents (producing 0 intents is not allowed).

#### Changed

- Worker prompt restructured: the intent / launch instruction / raw JSON of anchored assets move into the system prompt, rebuilt every round and never squeezed out by compaction, and resuming no longer depends on the first transcript message surviving; the launch user message is slimmed down to just the global situation overview (degradable, tolerates stale). The cost is that system mixes in per-intent data and loses cross-intent cache reuse - a deliberate trade-off for "never lose the intent".
- Trimmed the planner / worker default prompt bodies and fixed several real-world issues: the planner distinguishes `recent_done` by status (for blocked/exhausted, check the trace before deciding - neither treat it as a dead end nor rerun blindly), negative conclusions become "observation / in doubt, not final" with evidence checked before accepting them, intents must be produced when the goal is unmet and there is no open/running intent (hard floor), and depth takes priority over coverage; for negative conclusions the worker writes only "observation + tentative reading" and the verdict belongs to the planner, and cross-intent leads go into the fact's summary for the Planner rather than being chased by the worker itself. reseed appends the new default as a new version and switches to it, while user customizations / old versions stay in history and can be rolled back.
- Narrowed the work agent default toolset and the asset write-back prompt: a worker only executes a single intent and writes back, while reading context / cross-work review are planning duties, so `list_facts` / `node_detail` / `list_companies` and cross-work search (`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`) are removed from its default tools, leaving only `list_findings` (duplicate check before reporting a finding) + `add_finding` / `record_fact` + `insert_assets` / `list_assets`; the prompt drops stale field descriptions that conflicted with the `insert_assets` schema (`type=tech`/`on_url`/`props`). Old databases get a one-off migration that strips the corresponding bindings; the same-named bindings of planner/main are untouched.

### Exploration graph

#### Added

- **Exploration graph cold-node compaction (cold-digest)**: folds old, long-inactive intents / facts into digest nodes shown in `graph_overview`, while the original nodes are kept forever and can be fully restored by id (storage is lossless, only presentation is compacted, and folding is reversible). Hot/cold is decided by reverse reachability + any live branch means hot, with R=6 rounds of debounce and grouping by connected component; background compaction (minor folds uncovered cold blocks, major re-compacts from source to merge fragments) has an activity recheck and cooldown mutual exclusion, never runs on the hot path and never overwrites revived nodes. The overview side provides `cold_digests` and the asset-indexed `cold_index`, with `expand_digest` / `expand_index` doing the restoring. Overviews of linked / inherited tasks likewise reuse their own folded view, and `expand_digest` supports cross-task read-only restore. `expand_digest` / `expand_index` are given only to planner and main agent, not to worker. All come with migrations for old databases.
- `graph_overview` outputs the full `finding_list`: findings are a task's highest-value output and a single task usually has few of them, so they are now carried in full in the overview (unlike facts, which get only a recent window), letting planner/worker see every confirmed finding each round without calling `list_findings`. Each entry is trimmed to `{id, summary, evidence?, from_intent?, assets?}`, where affected assets are given as readable content (url / domain / ip:port) rather than bare ids.

#### Changed

- `graph_overview` no longer flattens `hosts`: the coverage block drops the host list (in large-scope tasks each round carried up to 500 host strings, of limited value for planning decisions), keeping only `host_count`; specific hosts are looked up via `list_assets` as needed. A new top-level `done_intents_total` (total number of finished intents) sits alongside `recent_done_intents`, which is truncated to ≤15, so the planner knows when deduplicating whether anything was cut.

### Tools

#### Changed

- `add_company_scope` default binding moves from worker to planner: defining a company's asset scope is a duty of planning / main control / Auto, and worker only executes exploration. New databases seed the default binding as mainagent/planner/auto, and old databases get a one-off migration.
- planner binds `list_assets` by default: it now has both `list_assets` (DSL search over the whole store) and `list_untested_assets` (untested within scope); old databases are backfilled once without overriding user unbinds.

### Tasks

#### Added

- Task list gains a "Running Workers" column: counts the intent nodes with `state='running'` under the task, using exactly the same definition as "Running Workers" in the task detail overview, and shows 0 when no Worker is running.

### Network

#### Added

- New **global egress proxy** setting: all target traffic can leave through a single global proxy (http/https/socks5, with `user:pass` support). With traffic capture on, it acts as the upstream of the MITM recording proxy (traffic is recorded as usual and then leaves through the proxy; both the intercept and passthrough paths go upstream without leaking the source IP); with capture off, it is injected directly into the agent's bash environment and WebFetch (`proxyEnv` adds `ALL_PROXY` for socks5 support). The setting is stored in the settings KV table (no migration needed), and the frontend system config page gains a "Global proxy" card, independent of the web search proxy and the LLM proxy.

### UI

#### Fixed

- Corrected semantic errors in the intent status labels: `exhausted` "已穷尽" (exhausted) → "预算耗尽" (budget exhausted) (it actually means the step / time budget was hit and the work was cut off midway with only partial results written back, not that the direction has been fully explored), `blocked` "被拦截" (intercepted) → "执行出错" (execution error) (it actually means model / API / network failures ran out of retries and the intent was barely explored at all, not that the target / WAF blocked it), and added the previously missing `stopped` "已停止" (stopped) (a work stopped manually by the user).

### Dependencies

#### Changed

- Upgraded norma to v0.3.4: MCP tool output gains truncation and spill-to-disk (see `651b961`); the later v0.3.6 underpins the wall-clock in-place wrap-up.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### Added

- Model configs gain an "Output limit", with a choice of which request field name the limit uses: the limit caps how many tokens a single reply may generate and is sent with every request; 0 (default) = do not send the field and let the server default decide. It is a different thing from the "Context window" - the latter is the model's total capacity, used only locally to compute the compaction threshold, and never appears in requests. The field-name switch only matters for the `openai` (Chat Completions) format: empty (default) sends `max_tokens`, the only one the vast majority of compatible gateways accept; OpenAI's official reasoning models (o-series / GPT-5) conversely accept only `max_completion_tokens` and return `unsupported_parameter` outright on `max_tokens`, so such endpoints must be switched to the new field manually. The other two formats each hardwire their field name (`max_tokens` for Anthropic, `max_output_tokens` for the Responses API), so for non-openai formats the switch is grayed out and cleared on save. This also connects a path that had never been wired up: none of planner / worker / chat / main agent / goal decomposition ever set an output limit - the openai family sent nothing at all and Anthropic fell back to the SDK's 8192 - so adding the config option without wiring this up would have left the number without any effect; the value is now resolved from the config every round, like "Streaming output", and takes effect on the next round after a failover switch. Behavior is completely unchanged for old databases after upgrade (the new columns default to 0 and an empty field name).
- Clicking "Test" in the admin console now writes the status code and the gateway's raw response body of every HTTP attempt to the server log (body trimmed to 4K), making it easier to diagnose 401s, quota messages, empty frames, HTML pages being returned and the like, instead of seeing only the ok / err collapsed by the UI. This log does not depend on the "LLM records" switch.

#### Changed

- A task's LLM config chain can now be modified in any state, no longer limited to "running / paused / config chain exhausted": after a task ends (done / failed / timeout) the main agent conversation still uses this chain, and when a model on the chain had problems it previously could not be changed, so interaction could not continue. The terminal-state blocks in both the backend HTTP layer and the DB transaction are removed, and the frontend dialog also allows editing and saving for terminal-state tasks. Saving for a terminal-state task no longer reopens quota-blocked intents (those intents would be moved to open, with no worker to execute them and no longer meeting the conditions for "rerun intent"); to keep running, still use rerun intent / add goal, which pull the task back into the running state.

### Agent

#### Changed

- "Message a running Worker to redirect it" now reuses the existing pause / resume + transcript resume mechanism, behaving the same as the main agent conversation: it previously used a home-grown intervention persistence protocol that touched the scheduling barrier, the recovery flow and more than ten activity query filters. Messages are now injected via the next round's input, and the intent runs directly in a dedicated goroutine, not limited by the 3-slot worker pool and running as soon as the message is sent; the frontend keeps the message box and restores the "Continue directly" button, and sending is now carried over SSE. No DB schema change. Trade-offs: messages live only in memory with no crash recovery, and when a message is sent the task may momentarily exceed its concurrency by one worker (a low-frequency case, acceptable).

### Tasks

#### Fixed

- Fixed an out-of-memory (OOM) crash when archiving large tasks: archiving now writes the snapshot as a stream instead of reading the whole task into memory at once; three recovery gaps on the cold-archive path are closed as well - in modern installs traffic lives only in SQLite, and a crash between the PostgreSQL commit and the SQLite commit used to leave an archived task's traffic stranded in hot storage with no way to recover it; a staging journal is now written whether or not a legacy directory exists, and a missing `journal.json` is treated as discardable.
- Fixed the system becoming sluggish with many tasks: loading conversations and loading the UI had noticeable delays. Queries for the task list, task context and exploration records were optimized together, and the frontend dashboard, conversation page and task detail page now make fewer duplicate requests.

### Assets

#### Changed

- Removed the "at most 256 rules" limit on company asset scope: companies whose scope is entered IP by IP / domain by domain easily hit this cap, after which the only option was to split into several companies, while scope itself does not get slower with more entries. The cap is removed in all three places - frontend, backend and demo mock; a single rule is still limited to 1024 characters, and the 2 MiB request body limit remains as a backstop (roughly forty to fifty thousand rules).

### Skills

#### Fixed

- Fixed uploading a skill archive failing with "Upload failed: zip: unsupported compression": the Go standard library ships only the Store / Deflate decompressors, so bzip2 and Zstandard archives written by archivers at non-default levels could not be extracted at all. These two decompressors are now added (pure Go implementations, no new external dependency); methods that truly cannot be extracted, such as Deflate64 / LZMA / XZ / PPMd, as well as encrypted archives, now produce a Chinese-language message before extraction that names which file uses which compression method and how to repackage it, instead of throwing the low-level English error at the user.
- Fixed filename validation inside skills rejecting Chinese filenames as illegal: path validation used to be an ASCII allowlist of `[A-Za-z0-9-_./]`, so a single Chinese-named file in the archive (such as `参考/说明.md`) made the whole upload fail with "archive contains an illegal path". It is now a Unicode blocklist: filenames in any language and spaces are allowed, while control characters, invalid UTF-8, zero-width and bidirectional control characters (RLO filename spoofing), `\ % # ? * : " < > |` and `..` / absolute paths / empty path segments are still rejected, and directory traversal protection is unchanged. Skill names are relaxed likewise - ASCII is still limited to lowercase letters, digits and hyphens (the agentskills.io spec), and non-ASCII letters such as Chinese can be used directly as skill names, but spaces, dots and path separators are not accepted.
- Fixed Chinese archives produced by Windows archivers extracting with garbled filenames or being rejected wholesale: such zips do not set the UTF-8 flag and write filenames in GBK; they are now decoded as GBK as a fallback before path validation. Quoted frontmatter such as `name: "中文技能"` now also yields the skill name correctly.

### UI

#### Added

- The Findings page gains an "All findings" flat view, set as the default and switchable with the original "Grouped by task" view via page-header tabs: the grouped view requires expanding tasks one by one to see findings, which is a detour when you just want to scan the list across tasks. The flat view is one large cross-task table (10/20/50/100 per page) that behaves exactly like the grouped view - select to export, expand a row inline for evidence and the detailed report, edit name/category/severity inline, change triage status, dig deeper, delete. The two views share the stat cards and filter bar, switching does not lose filters, and the current view and filters are stored locally; polling hits only the current view, and inline edits are written to both caches, so switching over never shows stale data.
- The Findings page gains a "By asset" view: an asset tree on the left (company → root domain / IP → subdomain → service → endpoint; the company level appears only when an asset really has an owner) and, on the right, the findings under the entire subtree of the selected node, sharing the same table and the same filters as the other two views. The tree includes only assets that have findings, with ancestor chains filled in as needed (when a finding hangs only on the deepest endpoint, the levels above are still assembled), and node counts are subtree aggregates deduplicated by finding; findings whose asset was deleted or that never had a linked asset go into an "Unlinked assets" bucket. Unlike the other two views, the asset view does not poll - it queries only on entering the view, changing filters, adding/editing/deleting findings in the page, or clicking the refresh button on the tree; the left tree is a navigation structure and need not be recomputed every 5 seconds. Each tree level shows only the delta relative to the level above (subdomains drop the root-domain suffix, services show `https :443`, endpoints show only the path), with the full value in the hover tooltip and breadcrumb; when there are too many nodes, the endpoint/service levels are dropped wholesale with a notice, and their counts still roll up into the upper levels.

#### Fixed

- Fixed session records being squeezed and not fully visible in session details on mobile: on narrow screens the session list collapses, giving the width to the records themselves.

### Dependencies

#### Changed

- Upgraded norma v0.3.2 → v0.3.3: adds `Config.MaxTokensField`, letting the OpenAI Chat Completions output limit be sent as `max_completion_tokens` instead (the only key reasoning models accept). The two keys are mutually exclusive and only one is sent; the default is still `max_tokens`.
- Upgraded `golang.org/x/mod` v0.37.0 → v0.40.0, fixing two dependency security alerts.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### Fixed

- Fixed the "non-streaming" switch reverting to "streaming" when reopened after saving (#69): the DTO of the config list endpoint was missing the `streaming` field, so the response never returned it and the frontend, reading `undefined`, always fell back to the streaming default; the actual write and DB storage were fine, the value just could not be read back. The field is restored in the DTO (without `omitempty`; `false` must also appear in the response).
- The connection test now verifies that the model actually replies, and tests in the config's real send/receive mode (#65): previously it only checked whether HTTP succeeded, so a request that went through but got zero reply from the model (thinking burned the budget / the body was swallowed by a safety policy / the compatibility layer dropped `content`) still reported "Connection successful", at odds with the "no reply" behavior seen in sessions; and the test always used streaming, so a non-streaming config was really testing a different path. An empty reply now fails outright, a success shows the model's reply in the notice, and the current streaming switch is carried into the test, so "test passed" and "sessions work" stay consistent.

### Agent

#### Changed

- `list_facts` now paginates with keyword filtering, so a single call no longer blows up the context when there are many facts (#74): it returns the latest 20 by default and supports `limit` (max 100) / a `before` cursor / a `q` summary keyword, returning `{facts, total, has_more, next_before}`; an overlong summary is truncated by character count (the full text is still available via `node_detail`). The worker / planner prompts are updated to pagination semantics. Old databases get a one-off migration that flushes the new parameter schema into the tool catalog table (`SeedTool` is first-insert only, otherwise the tool management page shows "No parameters").

### Tools

#### Added

- The "Tool executions" page gains tool call count statistics (#72): the toolbar "Statistics" button opens a dialog showing call count, share and failure count per tool (sorted by count, descending); it reuses the list's task / keyword filters, covers the whole result set rather than the current page, and fetches only when the dialog opens.

### Dependencies

#### Changed

- Upgraded norma v0.3.1 → v0.3.2: fixes reasoning/refusal being silently dropped from OpenAI-family responses (Responses adds `reasoning_text`), deduplication across the three reasoning field names, bounded retry on empty responses (zero content blocks), and gateway 400s caused by compaction boundaries cutting tool pairs apart (also repairing existing orphans already baked into transcripts).

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### Added

- Each LLM config supports switching between streaming and non-streaming (streaming by default): on uses streaming SSE; off uses true non-streaming (`stream:false`, returning the complete JSON in one shot), which sidesteps some gateways' poor SSE implementations (empty frames, dropped thinking-field frames) at the cost of losing live progress and live token counts during a run. worker / planner / mainagent / chat / goals all read the value dynamically from the currently active config; the three Provider wrapper layers `llmpool` / `llmrec` / task runtime are all compatible with non-streaming; `llm_profiles` gains a `streaming` column, with `ALTER` backfilling old databases (default `true`, transparent to old configs).
- Support for LLM configs in the OpenAI Responses API format: each config gains a third format, `openai-responses` (calling `POST /v1/responses`), alongside Chat Completions / Anthropic; `BaseURL` is normalized and the default model is `gpt-5`; the `format` constraint on `llm_profiles` adds `openai-responses`, with an idempotent migration for old databases; the frontend format dropdown gains "OpenAI (Responses API)". Dependency upgraded to norma v0.3.1 (including the `reasoning_content` round-trip fix).
- Recording of raw LLM request/response HTTP: the real wire body is captured at the HTTP transport layer, preserving the tool schemas, `tool_use` blocks and raw SSE frames that the normalized view cannot show; the multiple attempts of norma's internal retries are kept one by one; `llm_records` gains `raw_request` / `raw_response` columns, with `ALTER` backfilling old databases; the recording page's detail panel adds a "Raw" view toggle and request/response copy buttons (with an `execCommand` fallback for non-secure contexts).

### Conversations

#### Changed

- Session list multi-select becomes a "Multi-select" mode toggle: the default list no longer shows a permanent checkbox on every row (a cleaner look), and the header becomes an "N total + Multi-select" button; clicking "Multi-select" enters selection mode (checkboxes, select all, batch delete), "Done" exits and clears the selection, and the mode exits automatically once a batch delete fully succeeds (staying in selection mode if anything failed, for easy retry); single-item rename / pin / delete still go through each row's ⋯ menu.

### UI

#### Changed

- Improved the task management, session operations and traffic viewing experience (#57): the task list's column sort preference is persisted, inline rename is triggered directly by an icon (no longer via the menu), and drawer (sheet) interactions and traffic viewing details were polished.

#### Fixed

- Worker asset tags show only domains and IPs, and the empty-tag case is handled correctly.

### Agent

#### Added

- The planner gains a "quantitative acceptance check" when judging goals: when a goal contains quantifiable acceptance criteria (asset test coverage reaches X%, N flags captured, a certain privilege obtained), the measured values in `graph_overview` (`coverage.pct`, findings count, etc.) must be checked before `prove_goal`; if the measured value falls short, `prove_goal` is forbidden and intents are dispatched to close the gap instead, and the goal may not be marked met early on the grounds that "the main part is done / it is broadly achieved". This fixes a goal requiring 100% coverage being judged complete with only 40% measured.

#### Changed

- Rewrote the criteria for "0 intents this round" in the planner prompt: the original text described 0 intents as "the most common and most important principle", which made the Planner stop too early while the goal was unmet and untested surface remained in scope. It now says 0 intents should be produced only in two specific cases - ① every direction that comes to mind is already covered by open/running/recent_done intents; ② the next step depends on the output of a currently running work and that output has not appeared yet (wait for it to finish and plan on the next wakeup after the graph updates). A reverse constraint is added as well: when there really is a new direction that is uncovered and does not depend on a running work, or the goal is unmet and untested surface remains, do not stop just because "0 intents is common".
- Strengthened the "evidence threshold for negative conclusions" in the worker prompt: for negative conclusions such as "not injectable / port closed / no login entry" that could make the Planner abandon a whole direction, the reasonable techniques within the intent (other encodings/parameters/paths/methods) must be exhausted before concluding; if they are not exhausted or the evidence is weak, the conclusion must be marked `confidence=inferred`, so that a careless `observed` negative does not weld an entire route shut (a wrong negative early in a task is especially likely to lead the direction astray and is hard to self-heal).
- The planner / worker default prompt changes above are appended as a new version and made current via one-off migrations (`reseedPlannerPrompt` / `reseedWorkerPrompt`, each guarded by a settings flag); old versions stay in the version history, and users who customized their prompts can restore them from the version records.

### Operations

#### Added

- New `reset-password.sh` to reset the administrator password (username fixed as `ARTEX`): supports both local and docker deployments, with connection info specified explicitly or read automatically from `--dsn`/`$ARTEX_PG_DSN`/`config.json`; it generates a bcrypt hash compatible with backend login inside the database using `pgcrypto` and writes it back to `settings.auth.password_hash`, with no service restart needed after the reset. The password is passed via an environment variable, never enters the process argv, and is escaped to prevent injection.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### Added

- After selecting multiple tasks in the task list, their category can be changed in bulk; the target category supports "Uncategorized" to move tasks out of their current category; the whole batch is written in one transaction, and the only possible failures are tasks deleted after being selected.

#### Changed

- "Task category" for new tasks changes from a dropdown to a searchable input: typing filters existing categories, pressing Enter on a name not in the database (or clicking "Create" in the dropdown) creates and selects it instantly, and the selection is shown as a removable tag; still limited to a single category.

### Conversations

#### Fixed

- Fixed sending a message being blocked by "LLM not configured, cannot chat" when the session has an LLM config selected but there is no globally active config. The pre-send check looked only at the globally active config, while actual execution prefers the session's selected config, so the two resolution paths were inconsistent; they are now unified into one (session/Agent binding first, global as fallback).
- The cannot-chat notice is now broken down by state: with no config at all it says "Add a config", with configs but none active it says "Activate one or assign a config to this session", instead of always showing "Not configured", making the cause easier to locate.

### Agent

#### Added

- For tasks whose goals are all met, intents issued by the main agent via `add_intent` can be claimed and executed directly by a Worker and stop when done: the Planner no longer runs at this point (a task with no open goal does not enter planning), which avoids it re-judging the goals as met and canceling the intent just issued; once the frontier drains, the task returns to completed. Before issuing an intent, the main agent asks the user, based on the intent's content, whether to register it as a formal goal; if registered, the task resumes regular autonomous planning.

#### Changed

- When `step_ids` for `get_worker_trace` / `get_task_worker_trace` exceeds the per-call limit (5), it no longer errors out but returns the full content of the first 5 steps, with `returned_step_ids` / `omitted_step_ids` / `notice` in the result stating which were fetched and which remain, plus a hint that "if this is enough, there is no need to fetch more". Duplicate and invalid ids passed in are deduplicated and dropped before counting.

#### Fixed

- The task list is now sorted by task id descending (newest first), replacing the former sort by creation time. Tasks created at the same instant share a timestamp and sort unstably; combined with the 10-second polling and random iteration of the in-memory map, they kept swapping positions in the list.

### Assets

#### Fixed

- Fixed company attribution recalculation being brought down by a single dirty row: when `assets.ip` held a hostname (written by an Agent or the asset API), `a.ip::inet` threw `22P02`, so adding/editing a company asset scope and deleting a company all failed and rolled back. The safe conversion `try_inet()` is now used, skipping invalid values instead of aborting the whole statement.
- An unparseable `ip` is no longer skipped silently: after a company scope is saved, a clear notice states how many assets have an `ip` that is not a valid IP (with the specific ids and values), warning that these assets will not be attributed by IP/CIDR rules; the same information is written to the server log to cover paths with no frontend response (deleting a company, scopesentry sync, Agent writes).
- IP/CIDR matching for task test scope also switches to `try_inet()`, replacing the former regex guard that only checked the character set (hostnames made up entirely of hex letters, such as `abc.def`, still slipped through and triggered the same error).

#### Changed

- The `ip` field of `ip`, `service` and `endpoint` assets no longer accepts hostnames: `insert_assets` and the asset API return per-item errors with an `index` and state the fix directly (use `type=subdomain` with `domain`, or resolve the A/AAAA records first), so an Agent can correct itself and re-insert. Other assets in the same batch are unaffected and are stored as usual.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### Added

- A running Worker can be paused, resumed and canceled individually; pausing keeps intents, facts and findings, while canceling transactionally cleans up the current intent and its direct outputs after execution exits.
- Added the `paused` intent state, an execution fence and named termination reasons to prevent late blackboard writes after a pause, cancel or task deletion.
- Added an optional task concurrency limit; new tasks, resumes, finding deep-dives and queue backfill all go through a single persistent FIFO admission path.

#### Changed

- The default wall-clock duration of a single Worker run changes from 600 to 1200 seconds; a timed-out task that is revived restarts its timer on the next real execution.
- The real execution state of the Worker, Planner and main agent now uniformly drives the task status badge, fixing "Idle" still being shown while a Worker is running.
- Worker sessions keep per-item controls and the current session's token summary, and the model name moves to the right of the current session title.

#### Removed

- Removed the Worker multi-select, select-all and batch pause/resume UI, along with the Worker batch control API and mock contract.
- Removed the token badge and tooltip from Worker list rows; the underlying full token ledger and task aggregation endpoint remain.

### LLM

#### Added

- Tasks support an ordered LLM config chain; when a provider quota shortfall is clearly identified, the next config is switched to automatically, and the current config, exhaustion state and error summary are persisted.
- Running and paused tasks support editing the full config chain, reordering it and manually switching the current config, effective from the next LLM call.
- Automatic switches, manual switches and whole-chain exhaustion are written as structured system activity and pop up deduplicable alerts via the task activity stream.
- Added a task role model resolution endpoint that uniformly resolves the config and model the Main Agent, Planner and Worker will use on their next call.
- Added an optional global LLM Pool supporting a configurable call order, fallback on failure for a specified model, health status, cooldown recovery and manual reset.
- Added an always-on LLM usage ledger aggregating input, output and cache tokens by task, session, model and config.

#### Changed

- Goal decomposition, Planner, Worker and main agent share a task-level LLM runtime (see below for the resolution priority).
- Failover responds only to explicit quota, balance or billing errors; ordinary rate limiting, auth, network, server-side and context errors do not trigger a wrong switch.
- The LLM config page becomes a list of config cards with a right-side drawer for editing, and offers the Pool failover order, priority, exclusions, health status and recovery actions.
- Config chain exhaustion info wraps on narrow screens; the current model changes from an icon in the session list to a text label next to the current session title with a full tooltip.
- The order in which roles within a task resolve their LLM changes to "Agent binding → task config chain → global": roles with an explicitly bound model always run on that model, unbound roles fall to the task chain, and only when the task chain is empty do they fall to global.
- An empty outbound proxy means a direct connection, no longer falling back to the `HTTP_PROXY`/`HTTPS_PROXY` environment variables (an explicit `ARTEX_LLM_PROXY` is unaffected); the proxy input supports `socks5://user:pass@host:port` with credentials.

#### Fixed

- Transient streaming failures before commit (before any output has been produced) are retried on the same provider with safe backoff, significantly reducing cases of "interrupted after only one or two tools, no summary, final state `model_error`"; quota exhaustion, overlong context and deterministic 4xx errors are not retried and are still handled by failover and compaction recovery respectively.

#### Removed

- Removed the LLM icon marker from the session list to avoid confusion with the Worker status icon.

### UI

#### Added

- Tasks support creating, renaming, deleting and filtering by global categories; a category can be chosen directly when creating a task.
- Added global task template CRUD and a right-side management drawer; a new task can load a preset description and goal, and the current content can be saved as a template.
- A new task can link multiple source tasks and multiple company asset scopes; company scope is entered in a single multi-line text box that automatically recognizes domains, URLs, IPs, CIDRs, ICP filings and company keywords.
- Task test assets can be added and removed in real time, recording sources such as manual, company, inherited or Agent-discovered; the current test assets and a source summary are shown next to the Worker session title.
- The Findings page groups by task with independent pagination within each group, and supports writing a description for a finding and creating a high-priority deep-dive intent.
- Conversations support rename, pin, unpin and delete; the task list supports batch pause and resume for the current page.
- Traffic details and tool execution details move to a right-side drawer; HTTP messages get a completed `Host` and highlighting for the request line, status code, headers, JSON and markup-language bodies.
- The task list's actions column gains "Details" and "Pause/Resume" buttons; the session send key is configurable in system settings (`Enter` / `Cmd+Enter`, etc.), and the Web search section gains a proxy input.
- The badge to the right of the session title now shows the LLM config name, with the model ID moved to a hover tooltip; tasks can be given an optional name, and the task list gains a name column and search (falling back to the description when empty).
- The Skills page adds usage count, last-used time and missing-dependency stats, making it easier to spot skills that are not taking effect or not installed.

#### Changed

- Task titles become focusable detail links; task assets, company assets, finding task groups and findings within groups use real server-side pagination, stable sorting and exact totals.
- Adding a company now uses a right-side drawer, with scope entry unified as multi-line text offering live recognition, validation and type preview.
- The main agent input box supports auto-grow, `Enter` to send and `Shift+Enter` for a newline, and avoids accidental sends while a Chinese IME is composing.
- Agent preview, task reports and related details uniformly use shared Markdown rendering; delete confirmations, long errors and mobile drawer width were fixed together.
- The task template selector displays and searches by template name and submits the template ID; the system's original font size is restored, and the application version is uniformly shown as `0.3.3`.
- Task totals and current-session tokens highlight only the input, cache read and output values; the send button uses a simpler up-arrow icon.
- The test scope in the task overview shows company names instead of IDs.

#### Fixed

- Plain text containing dots is no longer misidentified as an ICP filing number.
- Fixed duplicate keys being rendered in the Agent editor's variable list when a name in the variable catalog collided with a global runtime variable (such as `{{.Now}}`).

#### Removed

- Removed the standalone "Enter" button on task cards; clicking the task title is now the single way into details.
- Removed the dashboard "New task" button, the Logo URL input when adding a company, and the finding count badges at the top of the Findings page and in task groups.
- Reverted the style that enlarged the global font by 10%, and removed the Worker checkbox, model icon and row-level token stats from the session list.

### Agent

#### Added

- A new task can link directly to multiple existing tasks, inheriting live and read-only the goals, facts, findings, completed intents, asset scope and blackboard context of its direct source tasks.
- Blackboard read tools support on-demand queries of source task nodes, facts, findings and execution traces; inherited nodes carry a source marker and all write tools refuse to modify them.
- Company scope tools support domains, URLs, IPs, CIDRs, ICP filings and company keywords; keywords serve only as scope hints for the Agent and take no part in automatic asset attribution.
- The finding deep-dive action creates, in the original task, a high-priority manual Worker intent with asset anchors and a `derived_from` edge.
- The overview gains a "Goal management" card for manually viewing, adding, editing and deleting goals; adding or editing notifies the Planner and revives the task, while deleting hard-deletes the goal node (cascading to its edges and anchors) without reviving the task.
- The main agent gets the `steer_work` tool by default, which injects corrective instructions into a running Worker in real time without interrupting it or losing progress (the intent's ownership by this task is still verified).

#### Changed

- Source task intents do not enter the new task's frontier; the new task keeps using its own exploration, execution queue, working directory and conversation history.
- Deleting a running intent no longer destroys data: it is stopped into `stopped`, a deletion reason is required, the reason is attached to the intent as a fact and written into the payload, and the Planner is made aware via a `cancelled` trigger (the intent content and reason are kept).
- The main agent conversation is now driven by the server-side activity stream, and the input can be recovered when sending fails; opening a session sticks to the bottom automatically and keeps the last reply visible after details lazy-load.
- Pausing a task terminates the current Main Agent, Planner and Worker calls, but does not prevent the user from starting a new main agent orchestration session during the pause.
- Cancel, close and stream interruption uniformly preserve the real termination reason, generated content, rounds run, elapsed time, tokens and unreturned tool calls.

#### Removed

- Removed the main agent's client-side optimistic message echo to avoid duplicate messages and cross-session stream bleed under pause, failure or concurrent activity.

### Constraints

#### Added

- The goal decomposition stage extracts operating constraints (allow/deny) before decomposing goals, and the main agent can add more at runtime; constraints are injected into the Planner and Worker system prompts at the highest priority, and post-debiasing diversity and surface-expanding exploration explicitly yield to the constraints.
- The overview gains a "Constraint management" card and create/update/delete endpoints; the constraint injection scope can be toggled separately for Planner / Worker (both on by default, read every round, effective immediately). The new table `task_constraints` uses `CREATE TABLE IF NOT EXISTS`, so old databases get it created automatically.

### Intercept

#### Added

- Command intercept gains model fallback approval on top of regex/string rules: when no rule matches at all, the model makes an `ALLOW`/`ASK`/`DENY` semantic decision, with a configurable failure fallback action and approval timeout action; the intercept page is split into two tabs, "Intercept rules / Model config", and model verdicts are labeled with the `[模型]` (model) prefix and a rationale.

#### Fixed

- Hardened judge output parsing so that a correct `DENY` verdict is no longer mistaken for a pass.

### Traffic

#### Changed

- Traffic recording now stores each whole exchange in SQLite (large bodies overflow into a blob bucket deduplicated by hash), with a trigram full-text index on text bodies supporting arbitrary substring and Chinese search; deletion reduces to a single SQL transaction, dropping from hours to milliseconds without stalling recording in the meantime. Added streaming download of large bodies and a full-text parameter for `traffic_search`; legacy file-tree data needs no migration and remains readable, searchable and deletable.

### Tasks and assets

#### Added

- Task creation gains an "Asset coverage feature" switch (on by default): when off, coverage is not computed or displayed, the situation graph shows only assets, `task_scope` is not accumulated automatically, and the related tools are removed from the Planner / main agent; company linking is unaffected by this switch.
- `insert_assets` gains a per-asset `related` flag (default `true`): it takes effect only when coverage is on, and `false` adds the asset only to the shared asset store without counting it toward this task's coverage (e.g. sibling sites or unrelated assets found in passing).
- Company scope and task test assets uniformly support text recognition of domains, URLs, IPs, CIDRs, ICP filings and keywords; domains/IPs can create or reuse global assets, while CIDRs/ICP filings/keywords are kept as task scope context.

### Build

- `build.sh --release` builds Linux amd64/arm64, macOS amd64/arm64 and Windows amd64 in one go and produces zip release packages containing `skills/`, config examples and the README.
- Debug info is stripped with the Go linker and zip release packages are generated; UPX becomes explicitly opt-in, because its self-extracting ELF segfaults at startup in some Linux environments.
- The Release Workflow runs a startup smoke test on the Linux amd64 binary and ships `SHA256SUMS` with the release packages.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- A new task can link to multiple existing tasks, inheriting live and read-only the facts, findings, completed intents, asset scope and blackboard context of its direct source tasks; the new task still uses its own execution queue, working directory and session history.
- Tasks support an ordered LLM config chain. When a provider quota shortfall is clearly identified, the next config is switched to automatically, and the current config, exhaustion state and structured audit activity are persisted.
- Running and paused tasks support editing the LLM config chain, reordering it and manually switching the current config; automatic switches, manual switches and whole-chain exhaustion are announced on the task detail page.
- A running Worker can be paused, resumed and canceled. Pausing keeps the blackboard data, while canceling transactionally cleans up the intent and the facts, findings and execution records it directly produced once the Worker has stopped writing.
- Deleting a task can optionally also clean up linked assets, traffic, findings and the task's on-disk files, with a deletion barrier, concurrency protection and auditable deletion stats added.
- Added an optional task concurrency limit; new tasks beyond the limit queue FIFO and start automatically once a run slot is released.
- Added task asset pagination, company asset pagination, task category stats and a paginated intent mock contract.
- Added the `build.sh` single-binary build script, supporting static frontend export, resource embedding, cross-platform targets and build version injection.

### Changed

- The task-level explicit LLM config chain coexists with the existing global LLM Pool; an explicit chain keeps strict quota-failover semantics, and without one the Agent binding and global config rules apply as before.
- The main agent input box supports auto-growing multi-line input, `Enter` to send and `Shift+Enter` for a newline, and avoids accidental sends while a Chinese IME is composing.
- Planner, Worker and main agent share a task-level LLM runtime; a task chain uses the smallest context window among its candidate models as the safe compaction threshold.
- The task detail page shows running, idle and paused states according to the real LLM call state; facts, findings, intents, asset references and graph nodes from source tasks are uniformly marked with their source and kept read-only.
- Agent preview, task reports and related detail views uniformly use the shared Markdown rendering component.
- LLM model configuration uses card and drawer interactions, and the model list scrolls independently inside the drawer.
- Pausing a task no longer blocks the main agent conversation: main agent orchestration sessions are independent of task pause, and new messages can still be sent while paused (pausing only terminates the round currently in progress).
- The default wall-clock duration of a single Worker run changes from 600 to 1200 seconds.

### Fixed

- Removed optimistic echo from the main agent console in favor of rendering purely from server data, fixing garbled messages and content from other sessions bleeding in after a pause, a failed send and similar cases.
- Opening a main agent session scrolls to the bottom by default and shows the last reply in full: once the last reply's full content lazy-loads and expands, the view sticks to the bottom automatically instead of being pushed off screen.
- Fixed the main agent session continuing to run after a task was paused, and the main agent not being stopped in sync when the orchestration Agent paused a task.
- Fixed the task status badge and action button states being out of sync when a task completes or while the Planner, Worker or main agent is actually running.
- Fixed late blackboard writes or leftover files that could arise between Worker cancellation, task deletion and concurrent writes.
- Fixed broken Markdown preview, long-text overflow in delete confirmations, mobile width, and misaligned buttons on parts of the task detail page.
- Added named termination reasons to all Agent cancellation paths; activity details can show who canceled, the final state, rounds run, elapsed time, token usage and unreturned tool calls.
- Fixed a race at backend shutdown where the parent context could preempt and overwrite the named `shutdown` reason, and garbled text caused by truncating Chinese activity summaries by bytes.
- Fixed cancellation events with partial streaming output losing the real termination reason, while keeping the content generated before the cancel.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/Autumn-27/ARTEX/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2
