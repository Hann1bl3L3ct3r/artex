---
name: stealth-fingerprint
description: "Reduce obvious tool and default-client fingerprints during an authorized engagement; use when testing should not announce itself through scanner defaults or bursty traffic. Covers User-Agent and header hygiene, request pacing, overriding nuclei and ffuf default signatures, proxy and DNS discipline, and verifying your own outgoing fingerprint. Changes how you test, never what you are allowed to test."
---

# Stealth and Fingerprint Reduction (Authorized)

Authorized-testing only. This skill changes HOW you test, not WHAT you are allowed to
test. It is never used to bypass scope, authorization or a platform denial. The ARTEX
target gate, the intercept approvals and the egress proxy stay authoritative: a denial
is never worked around with a quieter client, another spelling, an alias, a proxy or a
second entry point. Lowering your fingerprint does not widen your scope.

Note up front: much of this is already the ARTEX default. Requests carry a current
browser User-Agent, and there is no assessment/scan label stamped on traffic to strip.
Reach for this skill to tighten the remaining obvious tells, mainly scanner defaults
and traffic shape.

## 1. User-Agent and header hygiene

- Present a realistic, current browser User-Agent. ARTEX already does this by default;
  confirm it rather than assume, and do not downgrade to a tool's default UA.
- Keep header sets coherent. A browser UA with no Accept, Accept-Language or
  Accept-Encoding, or with a scanner-shaped Accept, is itself a tell. Send a header
  set that matches the client you claim to be.
- Do not add custom marker headers (no X-Scan-Id, no engagement tags) to traffic you
  want to look ordinary. Keep those facts in the ledger, not on the wire. The
  exception is a header the rules of engagement or a bounty program require for
  identifying the tester: a required header always goes on the wire.

## 2. Pacing and noise control

- Control request rate. A flat, high, perfectly periodic rate is the clearest
  automated-client signal there is. Prefer modest concurrency with jitter over a burst.
- Spread enumeration over time where the engagement allows; back off on 429/503 and on
  WAF challenge responses instead of hammering through them.
- Avoid redundant requests. Cache what you have already fetched; do not re-probe a
  path you have already characterized.

## 3. Avoiding default scanner signatures

The biggest, cheapest wins are the defaults of your own tools.

- nuclei: override the default User-Agent and tune the rate. For example:
  `nuclei -u https://TARGET -H "User-Agent: <realistic-browser-UA>" -rate-limit 20 -c 10`
  Drop templates whose only value is a loud, easily-fingerprinted probe when quiet is
  the goal. Prefer the nuclei-scan skill's managed run and set these there.
- ffuf: override the default User-Agent and cap the rate:
  `ffuf -u https://TARGET/FUZZ -w WORDLIST -H "User-Agent: <realistic-browser-UA>" -rate 40 -t 20`
  A bare ffuf UA and unthrottled threads are an instant classifier hit.
- httpx and curl: set an explicit UA (`httpx -H "User-Agent: ..."`,
  `curl -A "<realistic-browser-UA>"`) rather than letting the library default leak.
- Any allowed scanner: assume its default UA and default timing are signatured; change
  both before it touches a sensitive target.

## 4. Proxy and DNS discipline

- Where source positioning matters, route via an ARTEX hop (see redirector-operations)
  so the target sees a consistent, expected origin - and note that hop traffic is still
  recorded, so you keep the proof path while changing the source.
- Keep name resolution consistent with the client you present; avoid resolver patterns
  that differ obviously from a normal user of the target.
- Do not split one logical session across wildly different origins in a way that itself
  looks anomalous.

## 5. Verify your own fingerprint

Do not guess what you look like - read it back:

- After sending a probe, inspect the actual outgoing request in the traffic store with
  traffic_search and traffic_get. Confirm the User-Agent, header set and cadence are
  what you intended.
- Use traffic_blob to pull a full request/response when you need to check a header you
  cannot see in the summary.
- Optionally run decoy_check on what the target sent back as part of reading how it
  is responding to you, but treat fingerprint verification as a traffic-store task.
- If a tool leaked its default UA or a marker header despite your config, fix the
  config and re-verify before continuing.

## What is not this

- Not a scope or authorization bypass, and not detection evasion meant to harm a real
  victim. Detection notes here serve the client's blue team.
- Not anti-forensics against ARTEX. Your own traffic stays recorded; that is the point
  of being able to verify it.
- Not a WAF-defeat kit. When a control blocks you, document it; do not launder the
  request through an unapproved path.

## Reporting and verification
This skill produces no finding of its own; it informs method only. When your reduced
fingerprint supports a posture finding about the target - for example weak or absent
detection of automated traffic - report it through the finding workflow (record_fact,
then report_finding) with verbatim evidence, and bind the captured traffic. This work
has no server-side oracle in this build, so state plainly in any such finding that
verification is not possible here: the proof is the recorded requests and responses
and the confirming action taken, not a verifier claim. Do not fabricate a claim for a
class the verifier does not cover.
