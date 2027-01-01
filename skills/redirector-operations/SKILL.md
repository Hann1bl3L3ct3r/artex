---
name: redirector-operations
description: "Route authorized ARTEX traffic through a scoped egress hop; use when a target needs a source inside a segmented or geo-specific network, or a consistent origin, while ARTEX stays on its own network. A hop is a scope-limited TLS tunnel that forwards only to approved destinations and sits behind the recording proxy, so with capture on proof, replay and decoy signals keep working."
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
- CRITICAL: a hop is the upstream of the ARTEX recording proxy, not a way around it.
  What your tools and the browser send through the proxy is recorded as before while
  capture is on, so proof, replay and decoy signals keep working exactly as they do
  for direct traffic. Choosing a hop changes your source address, not your evidence.
  With capture off the traffic still leaves through the hop and is not recorded; the
  hop then holds the only record, and only of destinations and times.
- Only what speaks through a proxy leaves through the hop, and it carries TCP only. A
  tool that opens its own sockets does not use it: a SYN scan (`nmap -sS`), anything
  over UDP and a DNS query a tool makes itself leave from the installation's own
  address and reach only what that address can route to.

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
- A private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) is reached only when
  the hop's scope lists that range; this is how a hop reaches a segmented internal
  network. A host name in the scope reaches public addresses only, so a name cannot
  be pointed at the network the hop sits in.
- Loopback, link-local and cloud-metadata destinations (127.0.0.0/8, 169.254.0.0/16,
  the metadata addresses) and the hop's own addresses are reached for nobody, whatever
  the scope lists. A hop is therefore no way to a metadata service; test SSRF as its
  own finding via playbook-ssrf-xxe, not by abusing the hop.
- Certificate pinning and token auth protect the tunnel so it cannot be repurposed by
  a third party or pointed at an unapproved endpoint.

While capture is on the audit trail is automatic: inspect what actually left with
traffic_search and traffic_get, and pull bodies with traffic_blob where needed.

## 4. Configuration

Configure the hop at the operator/settings level: select the approved hop/egress
profile for the engagement and confirm its destination scope with the engagement
owner. Do not invent CLI flags for the hop - exact setup is the operator's, through
ARTEX settings, not a command in this skill. Once the profile is active, tooling that
sends through the proxy it is given (httpx, curl, nuclei, ffuf) egresses through the
hop without per-command tunnel plumbing. Tooling that opens its own sockets does not
(section 1): keep it out of a task that must be seen only from the hop, or have the
operator name both source addresses to the target's owner.

## 5. Verify your routing

Before trusting that traffic took the hop:

- Issue one benign request to an approved destination and confirm in the traffic store
  (traffic_search / traffic_get) that it was recorded.
- The traffic store does not show the address the target saw. That the hop is in use
  is the operator's to confirm (Test proxy on the settings page reports the hop and
  its scope); the source address is confirmed from the target's side, by its owner or
  by an in-scope endpoint that shows the caller's address.
- Do not send a request to an out-of-scope destination to see the guard work. When a
  request you had a reason to send comes back 403 from the proxy and the log says the
  hop refused it, that is the scope guard, not a target defense: do not route around
  it.
- If nothing was recorded, stop and have the profile fixed; do not proceed with an
  unverified path.

## What is not this

- Not a way past a scope or authorization denial. A hop has a scope of its own and
  only ever adds a refusal to the gate's.
- Not an SSRF primitive. Metadata, loopback and link-local destinations are reached
  for nobody, and a private range only when the hop's scope lists it.
- Not an unrecorded redirector. With capture on, what goes through the proxy stays on
  the proof path, by design.
- Not C2 infrastructure; for C2 teamservers and redirectors see c2-operations.

## Reporting and verification
Routing choice is operational and produces no finding of its own. Findings reached
over a hop are proven in their own class playbooks exactly as direct findings are -
for example playbook-ssrf-xxe, playbook-known-cve, playbook-exposed-surface - because
the hop's traffic is recorded while capture is on. Report actions and findings through the finding
workflow (record_fact, then report_finding) with verbatim evidence, and bind the
captured traffic. Where a finding's class has no server-side oracle in this build,
state plainly that verification is not possible here: the proof is the recorded
requests and responses and the confirming action taken, not a verifier claim. Do not
fabricate a claim for a class the verifier does not cover.
