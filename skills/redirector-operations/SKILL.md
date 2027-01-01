---
name: redirector-operations
description: "Route authorized ARTEX traffic through a scoped egress hop; use when a target needs a source inside a segmented or geo-specific network, or a consistent origin, while ARTEX stays on its own network. A hop is a scope-limited TLS tunnel that forwards only to approved destinations and still passes the recording proxy, so proof, replay and decoy signals keep working."
---

# Redirector Operations (Scoped Egress Hop)

Authorized-testing only. A hop carries traffic only to destinations the engagement
scope approves. The ARTEX target gate, the intercept approvals and the egress proxy
are authoritative: a platform authorization denial is never worked around by routing
through a hop, an alias, another proxy or a second entry point. A hop is a positioning
tool, not an authorization tool.

## 1. The model: what a hop is and is not

A hop is a scope-limited TLS tunnel. It forwards your request to an approved
destination and returns the response. Key properties:

- It executes nothing on your behalf. It is a transport, not a shell or a runner.
- Target traffic originates near the target (the hop's egress point), while ARTEX and
  the operator stay on ARTEX's own network.
- CRITICAL: all hop traffic still passes the ARTEX recording proxy. Unlike an
  ordinary unrecorded redirector, nothing goes dark. Requests and responses are
  captured, so proof, replay and decoy signals keep working exactly as they do for
  direct traffic. Choosing a hop changes your source address, not your evidence.

This is the whole reason to prefer an ARTEX hop over a hand-rolled redirector: you get
the positioning without losing the proof path.

## 2. When to use a hop

- Reach a network segment that is only routable from a specific vantage (a segmented
  internal range, a partner network, a bastioned environment) that the engagement
  authorizes you to reach from that vantage.
- Meet a geo-specific control (a target that serves or gates by region).
- Present a consistent, expected source to the target across a test, instead of a
  shifting origin that itself trips detection or rate controls.

If the target is directly reachable and origin does not matter, you do not need a hop.
Direct traffic already passes the recording proxy.

## 3. Scope and audit

The hop enforces scope itself:

- It refuses destinations outside the approved scope.
- It refuses private, loopback, link-local and cloud-metadata destinations
  (for example 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16
  and the metadata address). SSRF-style pivoting to internal/metadata endpoints is not
  available through a hop; test SSRF as its own finding via playbook-ssrf-xxe, not by
  abusing the hop.
- Certificate pinning and token auth protect the tunnel so it cannot be repurposed by
  a third party or pointed at an unapproved endpoint.

Because traffic is recorded, the audit trail is automatic: inspect what actually left
with traffic_search and traffic_get, and pull bodies with traffic_blob where needed.

## 4. Configuration

Configure the hop at the operator/settings level: select the approved hop/egress
profile for the engagement and confirm its destination scope with the engagement
owner. Do not invent CLI flags for the hop - exact setup is the operator's, through
ARTEX settings, not a command in this skill. Once the profile is active, your normal
tooling (httpx, curl, nuclei, ffuf and the rest) egresses through it without
per-command tunnel plumbing; verify the egress path before relying on it.

## 5. Verify your routing

Before trusting that traffic took the hop:

- Issue one benign request to an approved destination and confirm in the traffic store
  (traffic_search / traffic_get) that it was recorded and that the observed source is
  the hop's egress, not ARTEX's default origin.
- Confirm an out-of-scope or private destination is refused, so you know the scope
  guard is live.
- If the source is wrong or nothing was recorded, stop and fix the profile; do not
  proceed with an unverified path.

## What is not this

- Not a way past a scope or authorization denial. The hop refuses the same
  destinations the gate does.
- Not an internal-pivot or SSRF primitive. Private/metadata destinations are blocked.
- Not an unrecorded redirector. Everything stays on the proof path, by design.
- Not C2 infrastructure; for C2 teamservers and redirectors see c2-operations.

## Reporting and verification
Routing choice is operational and produces no finding of its own. Findings reached
over a hop are proven in their own class playbooks exactly as direct findings are -
for example playbook-ssrf-xxe, playbook-known-cve, playbook-exposed-surface - because
the hop's traffic is recorded. Report actions and findings through the finding
workflow (record_fact, then report_finding) with verbatim evidence, and bind the
captured traffic. Where a finding's class has no server-side oracle in this build,
state plainly that verification is not possible here: the proof is the recorded
requests and responses and the confirming action taken, not a verifier claim. Do not
fabricate a claim for a class the verifier does not cover.
