---
name: c2-operations
description: "Command and control with a C2 server the operator runs (none ships here): scope, tasking, ledger, cleanup. Use when a C2 is in play."
---

# C2 Operations (Authorized)

Authorized-testing only. Command-and-control runs only against hosts inside the
engagement scope and only with a C2 framework the engagement authorizes. The ARTEX
target gate, the intercept approvals and the egress proxy are authoritative: a
platform authorization denial is never worked around with another spelling, alias,
redirector, proxy or entry point. When a destination is refused, stop and resolve
authorization out of band.

IMPORTANT: Sliver can be connected through the MCP catalogue (the `sliver` entry):
the operator runs the Sliver client and its MCP server on another machine and
switches it on - off by default, invisible until bound to an agent, and with every
listener, session-kill and implant tasking gated by an operator approval. That path
still runs outside ARTEX's recording and proof path - its traffic is not captured,
not paced with the task and cannot back a claim - so every C2-derived finding still
carries the verification note at the end of this skill. A native C2 adapter that
would record and pace the channel itself is PLANNED (Sliver first) and is NOT
shipped. This skill is the discipline and the pre-flight for C2 work, not a launcher.

## 1. Pre-flight: confirm before anything runs

Do not stand up infrastructure or stage a payload until all of the following are
written down and confirmed with the engagement owner:

- Approved framework(s) and version. Name one framework; do not mix frameworks on
  one target without a reason in the ledger.
- Teamserver host(s) and redirector host(s): IPs/hostnames, who owns them, and the
  network they sit on.
- Domains and TLS certs to be used for C2, and the categorization/aging expected.
- Listeners and protocols (HTTPS, DNS, mTLS), and the ports.
- Implant OS/arch matrix (for example windows/amd64, linux/amd64) and the minimum
  set actually needed.
- Session rules: max concurrent sessions, allowed post-ex actions, data-handling
  rules for anything the implant reads.
- The impact budget: how far lateral movement and persistence may go, and the hard
  stops.
- A named cleanup owner and a cleanup deadline.

If any item is blank, C2 does not start.

## 2. Infrastructure isolation

- Dedicated teamserver. Never run C2 from an operator workstation or a shared box.
- Never expose a teamserver directly to an untrusted network. Operators reach it
  over an authenticated management path; targets reach only redirectors.
- Redirectors forward only the C2 protocol to the teamserver and nothing else.
- Separate infrastructure per engagement. Do not reuse a teamserver, domain or cert
  across clients.
- Where ARTEX egress applies, route operator-initiated traffic through an ARTEX hop
  so it originates near the target and is still recorded while capture is on; see
  redirector-operations. The C2 channel itself, run by external tooling, will not be
  on that proxy in this build - record it by hand (see the ledger).

## 3. Scope and budget enforcement

- Every implant callback, tasking and lateral hop targets a host confirmed in scope.
  Re-check scope before moving to a new host; do not infer scope from a trust path.
- Respect the impact budget. Persistence, credential theft and lateral movement each
  require that the budget explicitly allows them. When in doubt, stop and ask.
- A platform or gate denial for a destination is final for that destination. Do not
  re-approach it through a redirector, an alias, or a second entry point.

## 4. Audit and cleanup ledger

Maintain one append-only ledger for the whole operation. For every action record:

- timestamp, operator, source host, target host
- framework, session id, listener
- the exact tasking or command issued
- any file uploaded or payload staged (name, hash, path on target)
- result summary and whether it stayed inside the budget

Mask secrets in the ledger: tokens, hashes, cleartext creds and keys are redacted to
a prefix plus length. Mirror the operational facts into ARTEX with record_fact so the
finding workflow can cite them even though the channel itself is off-proxy.

## 5. OPSEC and detection

- Prefer quiet primitives over noisy ones; avoid actions with no post-ex value.
- Configure sleep, jitter and a kill-date on every implant. An implant with no
  kill-date is a cleanup liability.
- Note the defensive telemetry you can see: EDR presence, process-creation logging,
  egress filtering, DNS logging. Record what would have fired.
- Document detection opportunities as you go - they are a deliverable. A blue-team
  finding (for example "HTTPS beacon to an uncategorized domain went unnoticed; no egress
  alert") is reported like any other, with the verification note.

## 6. Cleanup

Cleanup is not optional and has a named owner:

- Kill all sessions and jobs on the teamserver.
- Remove implants, loaders, scheduled tasks, services and any persistence from every
  touched host. Verify removal, do not assume it.
- Delete staged payloads and dropped files; confirm by listing the paths.
- Revoke or expire C2 tokens and certs; tear down listeners and redirectors.
- Confirm no residual access: attempt a callback after teardown and show it fails.
- Record cleanup completion in the ledger against each host.

## What is not this

- Not a C2 launcher or a payload generator. It does not build implants.
- Not authorization. It does not widen scope or the impact budget.
- Not detection evasion for the benefit of a real adversary; detection notes are a
  defensive deliverable for the client.

If and only if a C2 binary is present locally for staging, guard it first, for example
`command -v sliver` before invoking sliver. Do not assume any C2 binary exists in this
build.

## Reporting and verification
Report actions and findings through the finding workflow (record_fact, then
report_finding) with verbatim evidence, and bind captured traffic where HTTP was
involved. This work has no server-side oracle in this build, so state plainly in any
finding that verification is not possible here: the proof is the recorded commands,
taskings and responses in the ledger and the confirming action taken, not a verifier
claim. C2 in this build runs outside ARTEX's proof path - make that explicit in every
C2-derived finding. Do not fabricate a claim for a class the verifier does not cover.
