# ARTEX-Ultra - source audit of a third-party fork

**Date:** 2026-12-30
**Scope:** the changes the `markmini1234/ARTEX-Ultra` repository makes on top of the fork it started
from, read as a diff, before any of them is brought into this repository.
**Question:** do those changes contain a backdoor, a trojan or other code that acts against the operator,
and which of them are sound enough to port?

This is a source audit of a diff. It is not a proof that the code is free of defects. Nothing from the
repository was built, installed or run, so no finding below was reproduced by execution.

## Verdict

**No malicious code was found.** In the 35 commits under review there is no hidden route, no magic
string or bypass token, no hardcoded credential or key, no seeded user, feed, webhook or allow rule, no
encoded or obfuscated payload, no undisclosed outbound connection, no telemetry, and no code that
behaves differently by date, host or environment. No dependency was added or changed. The known implant
indicators (`verifyCaptcha`, `tomicdd`, `congdonglinux`) do not occur anywhere in the repository's
history.

**It is not safe to merge as it is.** The delta adds about 27,000 lines of security-control features
written quickly on an old base, and several of them are unsound: two key-handling flaws, a feed fetcher
with no destination filter, controls that a target or an imported feed can use to stop testing, and
several protections that fail open. Section 4 lists them. Section 5 says what this repository takes,
what it takes in a changed form and what it leaves out.

## 1. Source

| Field | Value |
|---|---|
| Repository | `markmini1234/ARTEX-Ultra`, branch `main` |
| Reviewed head | `54b867d` (2026-12-27) |
| Base of the delta | `06b36d7` (2026-11-19), the last commit before the first Ultra commit `0b2f466` |
| Range | 35 commits, 2026-12-06 to 2026-12-27; 208 files, +26,879 / -357 lines |
| Authors in range | two identities: a GitHub account (26 commits) and a local git identity (9 commits) |
| Lineage | the original project at about `v0.3.15`, then a Korean and multi-language fork (`0.3.15-global.1`), then Ultra |

The repository shares no git history with this one. This repository imports `RuoJi6/ARTEX` at `v0.3.32`
(see `UPSTREAM.md`); Ultra descends from the same project by another route and is seventeen releases
behind it. Nothing can be merged or cherry-picked: a feature is taken by reading it and writing it again
on this tree.

**What was not reviewed:** the roughly 800 commits below the base (the earlier fork and its
translations). Nothing from them is imported. The versions of `go-mitmproxy` and `norma` that Ultra pins
were not read either; where a finding depends on their behaviour it says so.

## 2. Method

The diff was split by area and each area was read in full by a separate reviewer with no knowledge of
the others' conclusions. Every reviewer was told to treat the repository as data, to run nothing, and to
report any text that addressed a reviewer. None was found.

| Area | Files (non-test) | Coverage |
|---|---|---|
| `security/release`, `secretbox`, `sandbox`, `audit`, `lab`; `guard/`; `traffic/`; `cmd/artex-release` | 20 | read in full |
| `security/intel`, `policy`, `validation` | 15 | read in full |
| `server/` | 21 | whole diff read; new files in full, changed files hunk by hunk with context |
| `db/`, `agent/`, `cmd/`, `config/`, `intercept/`, `llmrec/`, Dockerfile, build script, CI, compose files, docs | 40 | code read in full; docs skimmed for risky operator instructions |
| `web/` | 19 | whole diff read |

Mechanical sweeps over every added line, independent of the readers:

| Sweep | Result |
|---|---|
| Zero-width, bidirectional and other invisible characters | none |
| Identifiers that mix Latin with Cyrillic, Greek or similar letters | none |
| Base64 or hex runs of 120 characters or more; PEM blocks | none |
| URLs | 81, all of them test fixtures on reserved names, loopback presets or documentation links |
| IPv4 literals | 16, all loopback, private, documentation ranges or the cloud metadata address as a keyword |
| Process execution outside tests | 3 call sites, all in `security/sandbox` |
| Added binary files | 18 PNG screenshots; valid PNG signature, no data after the end chunk |
| `go.mod`, `go.sum`, `web/package.json`, lock files | unchanged in the range |

The findings marked "confirmed" in section 4 were read again in the source by the lead reviewer. Two of
them were reported independently by two reviewers.

## 3. What the delta adds

| Feature | Where | Size |
|---|---|---|
| Intelligence hub: STIX 2.1, TAXII, MISP, Sigma, Suricata and YARA intake; indicators; scheduled feed pulls | `security/intel`, `db/security_intel.go`, `server/security_intel*.go` | about 4,000 lines |
| Runtime guard: risk scoring of tool calls, content taint, credential isolation, outbound allowlist | `guard/risk.go`, `security/policy`, `traffic/egress.go` | about 1,900 |
| Behaviour audit with a hash chain | `security/audit`, `db/security_audit.go`, `server/security_audit.go` | about 900 |
| Safety lab: scenarios run against the risk engine | `security/lab`, `db/security_lab.go` | about 750 |
| Detection validation, proposals, signed releases, offline loader | `security/validation`, `security/release`, `db/security_evolution.go`, `cmd/artex-release` | about 2,700 |
| Roles, named users, two-person approval, emergency stop | `server/rbac.go`, `db/users.go`, `db/approvals.go` | about 800 |
| Expiry on tool and asset rules | `intercept/`, `db/intercept.go`, `db/asset_intercept*.go` | about 150 |
| Per-asset coverage by vulnerability class, with gaps given to the planner | `db/class_coverage.go`, `agent/` prompts | about 500 |
| Honeypot assessment of a target before tools run | `security/policy/honeypot.go`, `db/security_honeypot.go` | about 250 |
| Optional bubblewrap sandbox for tools | `security/sandbox` | about 500 |
| Passive WAF classification of recorded responses | `security/policy/waf.go`, `traffic/traffic.go` | about 500 |
| Local model gateway presets | `server/local_gateways.go` | about 100 |
| Console pages for all of the above | `web/` | about 4,800 |

## 4. Findings

Scores are CVSS v3.1 and describe the code as Ultra ships it.

### Vulnerabilities

**U-1. Signing and encryption keys are stored inside the directory the workspace API serves.**
Confirmed; reported by two reviewers. `server/manager.go:403-411` creates `secrets/secret.key` (the
AES key that seals stored feed tokens) and both Ed25519 release-signing seeds in the data directory.
`server/workspace.go:44-53` roots the workspace file manager at that same directory with no exclusion,
and `server/rbac.go:105-107` lets every role, including the read-only ones, issue the `GET`. A viewer
can download the release-signing key and sign releases; an operator can overwrite it. The comment above
the code says the key lives "beside the binary", which is not what the code does.
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` - **8.1 High**. Network API, no special conditions, the
lowest role is enough; full disclosure of key material and, through it, forged signed content.

**U-2. The release loader accepts any self-signed package when no key is pinned, then pins the
package's own next key.** Confirmed; reported by two reviewers. `security/release/load.go:91` verifies
the signature against the public key carried in the package. `load.go:122-126` checks a trust list only
when one is given, and `cmd/artex-release/main.go:47` treats a keyring file that does not exist yet as
empty. On a first run a forged package installs with exit status 0 and a warning on standard error, and
`main.go:69-70,90-91` then appends that package's `next_public_key` to the keyring, also in `-verify`
mode, which is documented as writing nothing. The loader keeps no installed version, so an old signed
package can be installed again over a newer one.
`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` - **6.5 Medium**. An operator has to run the loader on a
package the attacker supplied; integrity of the installed rule and policy files is lost. Nothing in the
repository reads the files the loader writes, which limits the effect today.

**U-3. The feed fetcher has no destination filter.** Confirmed. `security/intel/fetch.go:126-142`
accepts any absolute `http` or `https` URL and `fetch.go:45-56` follows five redirects, checking only
the scheme. Loopback, private, link-local and metadata addresses are reachable. It is driven by a URL
in the request body at `POST /api/v1/security/taxii/discover`, which returns the error text, and by
stored sources on a 30-second scheduler.
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N` - **5.0 Medium**. A `security_operator` can make the
server request internal addresses and learn what answers.

**U-4. A `file` source reads any absolute path.** Confirmed. `security/intel/fetch.go:110-124` opens
whatever path the source names; the only check is a leading `/`. Content that parses becomes readable
rule or indicator rows; the rest gives an existence oracle. A path that blocks holds the global pull
lock.
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` - **4.3 Medium**. Partial read of local files by a
`security_operator`.

**U-5. TAXII discovery sends the operator's token to hosts named by the remote.** Confirmed.
`security/intel/fetch.go:373-380` requests every `api_roots` entry of the discovery document with the
same bearer token, without comparing the host. Tokens are also sent over plain `http`.
`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` - **3.1 Low**. Needs a discovery document under an
attacker's control and an operator who queries it.

**U-6. The YARA importer does quadratic work on nested rule declarations.** Reviewer finding, computed
and not run. `security/intel/yara.go:38-89` treats every `rule X {` line as a rule, including nested
ones, and copies each body. About 1 MiB of nested declarations costs tens of GiB of work, while the
global pull lock is held.
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` - **6.5 Medium**.

**U-7. The sandbox's file tools check a path and then use it.** Reviewer finding, not confirmed.
`security/sandbox/sandbox.go:143-159` validates a path and then calls the unconfined tool in the server
process; a concurrent shell in the same task tree can swap a component for a symbolic link in between.
Not scored: it needs the opt-in sandbox and concurrent calls.

**U-8. Secrets can reach the audit log.** Reviewer finding. `security/audit/redact.go:55-69` redacts
strings, string lists and maps only; other shapes pass through. The key pattern misses common provider
key prefixes and masks only the first line of a PEM block.

### Controls that fail open or can be turned against a test

**D-1. A target can stop its own test.** Reviewer finding, two reviewers. One asset URL shaped like an
exposed `/.git/config`, `/.env` or backup file marks the host as a possible honeypot with weight 0.4 to
0.55, which the guard maps to "restrict": every later call to that host that is not read-only is
blocked with no approval path and no expiry (`security/policy/honeypot.go:86-113`,
`guard/guard.go:279-286`). For a penetration test an exposed `.git` directory is a finding, not a
reason to stop. Text in a tool result that matches broad patterns taints the task for 15 minutes with
the same effect, and nothing ever clears a taint.

**D-2. An imported feed can stop a test.** Reviewer finding. STIX and MISP indicators are active the
moment they are imported, including from scheduled pulls of sources marked unverified
(`db/security_intel.go:674-677`). An indicator equal to a target's host restricts tool calls to it; a
feed tag such as `c2` or `apt` quarantines the task. The effect is block-only: no path was found by
which imported content allows or skips anything.

**D-3. An approved risk "pause" skips the operator's own rules.** Confirmed. `guard/guard.go:264-278`
returns as decided after the approval, so the intercept layer, with its deny rules and its judge, never
sees that call. This is the one place where the delta weakens something the base did.

**D-4. A partial policy update turns protections off.** Confirmed. `server/security_runtime.go:27-35`
decodes the whole policy from the request body, so a body that sets one field writes `false` to
`fail_closed` and `risk_engine_enabled`. The handler writes no audit event.

**D-5. The outbound allowlist is weaker than it looks.** Confirmed in part. The guard treats any `*`
in the list as "allow everything" (`server/manager.go:925`), so `*.corp.example` disables its checks,
and it reads the list once per task. The proxy enforces the list in an HTTP-layer hook only
(`traffic/traffic.go:439-462`); hosts on the passthrough list are never checked. Whether the proxy
library dials before that hook runs was not verified.

**D-6. Roles are a path and method heuristic.** Confirmed. `server/rbac.go:77-109` maps every `GET` to
the lowest permission, which covers workspace downloads, recorded traffic and LLM records, and an
unknown role gets read access. `rbac.go:37-41` treats a request with no identity as the administrator;
today only self-validating routes reach it. An `operator` reaches custom tool execution, MCP command
configuration and self-update, which is host command execution by another name.

**D-7. Two-person approval is off until a second approver exists, and approves the wrong thing.**
Reviewer finding, two reviewers. With one approver the author approves their own change
(`db/approvals.go:57-74`). A release signs whatever rules are live at signing time, not the content
that was approved, and freezes temporary exceptions into it without their expiry
(`db/security_evolution.go:574-687`).

**D-8. Rule expiry also retires protective rules.** Reviewer finding. Expiry applies to deny and ask
rules and to built-in rules (`intercept/intercept.go:548-552`), which then lapse while still shown as
enabled. An update that leaves out `expires_at` clears it, which makes a temporary allow permanent.

**D-9. Reads that fail are read as "not stopped".** Reviewer finding, two reviewers. The emergency
stop flag and the session epoch fall back to their defaults when the settings table cannot be read
(`db/security_policy.go:46-60`), and an indicator lookup that fails continues with an empty set
(`guard/risk.go:186-198`).

**D-10. Credential isolation is partial.** Reviewer finding. Secret variables are removed with
`Unsetenv`, which does not clear the initial environment block a child of the same user can read from
`/proc`; the name list misses common database variables.

### Notes

- The login handler now maps an empty user name to the built-in administrator (`server/auth.go`). The
  rate limiter is unchanged.
- No new handler limits the size of a request body.
- The audit chain is an unkeyed SHA-256 chain with no external anchor: it detects accidental damage,
  and a writer to the table can recompute it.
- The sandbox is off unless a variable has one exact value; any other value means no sandbox. Inside
  it there is no network, so the tools a test needs cannot run there.
- The gateway preset list probes 17 fixed loopback ports with no credentials. One preset is a
  commercial product with a link to its site.
- SQL: every query in the delta binds its inputs. No injection was found.
- Console: no request leaves the console's own origin, no HTML is rendered from data, and nothing new
  touches the stored token. Sensitive switches, emergency stop among them, act on one click.

## 5. What this repository does with it

Taken, each written again on this tree with tests and in English. No file was copied.

| Feature | Why it was taken | What differs from the fork |
|---|---|---|
| Passive WAF classification (`waf/`, `traffic/waf.go`) | Pure functions over a recorded response, no new input surface, nothing enforced. It tells an agent and the operator that a block page is a firewall's and not the application's. | Compressed bodies are decoded before the scan (the fork read them compressed and missed the page text). Block pages served with HTTP 200 are recognised. One signature that the vendor also injects into ordinary pages is dropped. Five more vendors. The verifier uses the classification: a firewall's answer cannot refute a finding or prove a difference. |
| Per-asset problem-domain coverage (`db/domain_coverage.go`) | Planning data only. It gives the planner what has no record on each asset. | Only facts and findings that still stand count; the fork also counted goals and intents, so planning a test closed its gap. Findings are also reached through the assets they name. A domain can be marked proven from the proof layer. English aliases with inflections. The console request does not fail when the matrix cannot be computed. |
| Local model runtime presets (`server/local_runtimes.go`) | A fixed list of loopback addresses, for running a task on a model that stays on the operator's machine. | Self-hosted runtimes only: the commercial router and the hosted relay panels are left out. No redirect is followed and no proxy is used. Only a model list counts as a detection; the fork also took any 401 or 403 on the port. The Docker host is probed when it resolves to an address that is not public. |

Taken in a changed form, in a later change, because the design above is not acceptable as it is:

| Feature | Change required |
|---|---|
| Honeypot signals | Advisory only: recorded on the asset and shown to the planner and the operator. They never block a call (D-1). **Done**, see below. |
| Outbound allowlist at the recording proxy | Exact `*` only; checked for tunnels and passthrough hosts; read per request (D-5). |
| Rule expiry | For allow rules only, never for built-in or deny rules; an update that omits the field keeps it (D-8). |
| Emergency stop | A read that fails means stopped (D-9). |
| Behaviour audit | Keyed chain; redaction of every value shape (U-8). |

Honeypot signals were taken in that changed form as decoy detection (`decoy/`, `docs/decoy-detection.md`).
Nothing of the fork's `security/policy/honeypot.go` or `db/security_honeypot.go` was copied. What differs:

| ARTEX-Ultra | This tree |
|---|---|
| One exposed `/.git/config`, `/.env` or backup file marks the host (D-1) | One lure is a finding. Three unrelated kinds of secret served with real content by one host is a signal, and it cannot reach the highest level alone |
| A high score pauses the task, with no approval path and no expiry | Nothing is paused or blocked. Only the operator's decision tells agents to leave a host alone, and it can be withdrawn |
| Product names in the technologies an agent declared | The same, plus product defaults read from recorded responses and banners, each with the source it was taken from |
| Hidden state parameters count as a signal | Left out: ordinary frameworks send them |
| Signals built from what the agent declared before a tool runs | Read from recorded traffic, scan output and proofs, so they do not depend on what an agent chose to declare |
| No canary tokens | AWS keys of the published canary accounts, decoded offline; canarytokens addresses |
| No active check | The finding verifier's decoy control: after a proof, the payload is sent once more in a query parameter that does not exist. It never changes a verdict |

Signals carry the server's own wording, and no free text from a target is part of one. The signatures
were taken from published sources and not checked against running honeypots.

Not taken:

| Feature | Why |
|---|---|
| Intelligence hub and feed pulls | U-3 to U-6 and D-2. It is defensive intake whose only runtime effect here is to block tool calls, and it adds a scheduler that makes outbound requests. |
| Releases, signing, the offline loader, validation and proposals | U-1, U-2 and D-7. Nothing reads what the loader installs. |
| Roles and two-person approval | D-6 and D-7. This build has one operator and a loopback-bound console; roles would need a permission per route, not a heuristic. |
| Risk engine, taint and the safety lab | D-1, D-3 and D-4. Needle matching on commands blocks ordinary work and is trivially avoided. |
| Bubblewrap sandbox | U-7; no network inside it, so it cannot run a test's tools. This build already runs tools in a container under `toolguard`. |
| Credential isolation | D-10. To be compared with what `toolguard` already does before anything is added. |
| Translations and the other console pages | This build ships in English only, and the pages belong to features that are not taken. |

## 6. Verification

The audit ran nothing from the fork. The three features written here were built and tested on a Linux
host with Go 1.26 and PostgreSQL 17:

| Check | Result |
|---|---|
| `go build ./...`, `go vet` of the touched packages, `gofmt` of the touched files | clean |
| `go test ./waf/ ./verify/ ./traffic/` | pass |
| `go test ./db/` for the domain coverage tests, against a fresh database | pass |
| `go test ./server/` for the traffic row and local runtime tests | pass |
| `go test ./internal/englishguard/... ./internal/toolinventory/...` | pass |
| Console: `tsc --noEmit`, `biome check` of the touched files | clean |

Not verified: the classifier against live deployments of the products (the tests use synthetic
responses built from each product's documented block page), the console in a browser, and a task run
by a live model.
