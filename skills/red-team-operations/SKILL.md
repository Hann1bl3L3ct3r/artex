---
name: red-team-operations
description: "Authorized adversary simulation - confirm ROE, boundaries, prohibited actions, change windows and emergency contacts first, then operate with OPSEC, measured execution depth, chained exploitation, detection awareness and a cleanup ledger. Use to plan and run a red-team engagement where stealth and a realistic attack path matter."
---

# Red team operations

Authorized adversary simulation only. ARTEX scope, the target gate, intercept approvals and the worker egress proxy are authoritative: a platform authorization denial is not a target defense and is never routed around through another spelling, alias, proxy or entry point. Simulating an adversary never means defeating the platform's own authorization.

Red teaming differs from a pentest in goal: demonstrate a realistic attack path to an objective under realistic detection conditions, not to enumerate every bug. Depth is measured, OPSEC is deliberate, and every step is still proven where an oracle exists.

## 1. Rules of engagement first
- Record, as facts with record_fact: the objective(s) (the flag, the data, the access that proves impact), the hard target boundaries (in and out of scope), prohibited actions (no DoS, no destructive payloads, no real data exfiltration beyond proof), the change/test windows, and the emergency contact plus the agreed stop/abort signal.
- Agree the detection posture: is this a full covert exercise, a purple-team collaboration, or a known-window test. That decides how much OPSEC effort is warranted.
- Confirm deconfliction: how the blue team tells a real intrusion from yours.

## 2. OPSEC
- Shape your footprint deliberately: pace actions, avoid noisy default scans against monitored segments, and prefer living-off-the-land over dropping tooling where the exercise calls for stealth. Route fingerprint and traffic-shaping decisions through stealth-fingerprint.
- Slow and quiet beats fast and loud on a monitored segment. Where you must scan, constrain it: `nmap -Pn -n -sS --top-ports 200 --max-rate 100 --scan-delay 200ms <host>` draws far less attention than a default full sweep, and a targeted `nxc smb <host>` beats a subnet-wide broadcast.
- Reach segmented or egress-controlled networks through a scope-limited ARTEX hop; what goes through the proxy is still recorded while capture is on, which is your own audit trail, not a control to evade. A hop carries only TCP that speaks through a proxy: a SYN scan, UDP and a tool's own DNS lookups leave from the installation's address instead (see redirector-operations).
- Run decoy_check continuously: canary tokens, honeypot hosts and trap accounts are the blue team's tripwires - identify them and route around them rather than lighting them up, unless tripping one is itself the test.
- Watch your own authentication noise: repeated failed logons, Kerberos pre-auth failures and SMB session churn are high-signal. Validate a single credential with `nxc smb <host> -u <user> -p <pass>` before any spray, and keep spray attempts within the lockout budget.
- Native C2 tooling (Sliver) is planned in ARTEX, not yet shipped; where a C2 step is required, note it and, if available, guard any external C2 binary with `command -v sliver` before use. Until then, document the intended C2 step and its expected telemetry rather than improvising an unlogged channel.

## 3. Execution depth
- Default to stopping at capability proof: once a step demonstrably works, you have the finding - do not weaponize or go deeper than the ROE allows.
- Go deeper only when the objective requires it and the ROE permits: justify each escalation against the objective, and classify every action as read-only, state-change or destructive before running it. Destructive actions are out unless explicitly authorized in writing in the ROE.
- Respect the impact and lockout budget: password spraying and similar risk lockout - treat them as state changes, confirm the budget, and route them to playbook-ad-password-attacks which ends in proof.

## 4. Reconnaissance for access
- Map the externally reachable surface quietly before touching it: passive subdomain and DNS collection, TLS SAN harvesting for more in-scope names, and low-rate HTTP probing. Load recon-oneliners for the building blocks and api-recon for an application's live API surface; record hosts and services as assets with insert_assets.
- Prioritise the few entry points that plausibly reach the objective over cataloguing everything; a red team needs one good door, not a complete map.

## 5. Exploitation chains
Chain isolated findings into one verified attack path from initial access to objective. Each individual step is proven where an oracle exists - hand it to its playbook and end in that claim:
- Initial access via a web surface: playbook-query-injection, playbook-code-execution, playbook-xss, playbook-ssrf-xxe, playbook-access-control, playbook-file-read, playbook-credentials, playbook-exposed-surface, playbook-known-cve.
- Initial access via exposed service or known CVE: confirm the version first (cve_lookup), then route to playbook-known-cve or playbook-exposed-surface. Do not fire an exploit at a version you have not confirmed vulnerable - it is noisy and often pointless.
- Domain foothold and escalation: playbook-ad-enumeration, playbook-ad-password-attacks, playbook-ad-credential-access, playbook-ad-privilege-escalation (all end in auth_check proof).
- Record each confirmed link (what access it gave, what it enabled next) so the chain reads as one continuous, evidenced path, not a bag of disconnected bugs. The value is the path, not the count.

## 6. Detection awareness
- For each action, note the telemetry it produces: the log source, the event, the artifact an EDR or SIEM would see. This is a primary red-team deliverable.
- Map concrete signals to steps, for example: spraying and roasting produce Windows 4625/4768/4771 and a 4769 burst; DCSync produces a 4662 with the replication GUID; new service creation produces 7045/4697; share access and lateral exec produce 5140/5145 and 4624 type 3. Record which you generated and when.
- Document detection opportunities for the blue team: where in the chain they could have caught you, what signal they missed, and the minimal detection that would have fired. A red-team report without detection guidance is half-done.
- Distinguish, in notes, what was actually alerted on (if known from deconfliction) from what should have been.

## 7. Cleanup ledger
- From the first change, keep a running ledger: accounts created, implants or files dropped, config modified, sessions and tunnels opened, trap avoidance taken.
- At the end, reverse every change - remove test accounts and artifacts, close sessions, restore config - and record that each was reversed. Hand the ledger to the engagement owner.

## What is not this
- Not a smash-and-grab: no destructive actions, no real data exfiltration beyond agreed proof, no attacks on out-of-scope systems reachable through a pivot.
- Not evasion to harm a victim - detection avoidance here serves a measured, authorized exercise with a deconfliction channel, nothing more.
- Not a replacement for the playbooks: every provable step is proven in its playbook.

## Reporting and verification
Report each step through the finding workflow (record_fact, then report_finding) with verbatim evidence, and bind captured traffic where HTTP was involved; prove every step that has an oracle inside its playbook and end in that server-checked claim. The chain and impact narrative, the detection analysis, and any single step without an oracle (host escalation, lateral movement, C2, the end-to-end path) have no server-side oracle in this build: state plainly that verification is not possible for them here, and that the proof is the recorded commands, requests and responses plus the confirming actions you took and the telemetry you observed, not a verifier claim. Do not fabricate a claim for the chain as a whole or for any class the verifier does not cover.
