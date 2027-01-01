---
name: osint-recon
description: "Passive OSINT and footprinting for an in-scope target: DNS, certificate transparency, ASN and whois, subdomain and infrastructure mapping, and network-space search engines, all behind a scope-and-disclosure guard. Use for passive intelligence before active testing."
---

# OSINT and Passive Reconnaissance (Authorized)

Authorized-testing only. OSINT here serves one engagement, against the assets named
in the target gate. It is passive by intent: it builds a picture of the target from
data that already exists, without touching the target's own systems. The value is a
map - domains, hosts, ranges, technologies, exposed surface and leaked data - that
later, active phases confirm and that other skills reach through insert_assets.

## The scope-and-disclosure guard (read first)

Passive does not mean free of consequence. Two lines are never crossed:

- **Stay in scope.** Only assets confirmed in the target gate are subjects of
  research. Do not pivot to a parent company, a sibling domain, a personal account or
  a supplier just because a record links to it. A link you find is a lead to get
  authorized, not a new target.
- **Do not disclose the target to a third party without authorization.** Some sources
  are owned or already public and tip no one: your own DNS resolver, certificate
  transparency logs, whois, public code. Others are queried *at a third-party service*
  and that query tells the service who you are interested in - the network-space search
  engines (Shodan, Censys, FOFA, ZoomEye, Quake), breach-data services, and any paid
  intelligence API. Sending a client's domain, IP or name to one of those is an
  external disclosure of the engagement. Treat it exactly as cve_lookup treats a scope
  term: do not send a client identifier to a third-party service unless the engagement
  explicitly authorizes that service, and prefer querying ranges and assets the client
  owns over naming the client. A platform or egress denial for such a service is final;
  do not reach it through another route.

When a source would cross either line, stop and resolve authorization out of band.

## Phase 1 - Passive footprinting (tips no one)

Sources that are owned or already public. Record every domain, host, range, ASN,
technology and contact you confirm as a fact with record_fact, and push discovered
hosts, endpoints and ranges through insert_assets.

- DNS: `dig +short <name>`, `dig <name> ANY`, reverse `dig -x <ip>`, and `dnsx` over a
  name list for resolution, CNAME and record types. Use the engagement's resolver.
- Certificate transparency: crt.sh and the CT logs for names and subdomains a
  certificate has been issued for - public by design.
- Ownership and allocation: `whois <domain>` and `whois <ip>`, ASN and netblock
  allocation, to bound the ranges the client actually owns (and to separate them from
  shared or provider space that is out of scope).
- Already-public code and documents: public repositories, paste sites and the client's
  own published material for hostnames, endpoints, tokens and emails. Route anything
  that looks like a live secret to secret_scan rather than copying it.

## Phase 2 - Infrastructure and subdomain mapping (passive sources)

Build the surface from passive data before any active probe.

- Subdomains from passive sources: `subfinder -silent -d <domain>` (it aggregates
  third-party passive datasets; a built-in rule holds the run for the operator), then
  resolve the results with `dnsx -silent` to keep the live ones.
- `theHarvester` for emails, names, subdomains and hosts from public search sources.
- Correlate hosts to ranges and technologies you already recorded; mark anything EOL or
  outdated for later cve_lookup triage. Feed confirmed live hosts and endpoints to
  insert_assets so surface_check and the active skills can reach them.

## Phase 3 - Network-space and exposure sources (behind the guard)

Only with the authorization the guard requires, and preferring owned ranges over named
identifiers.

- Network-space search engines (Shodan, Censys, FOFA, ZoomEye, Quake): query confirmed
  in-scope ranges for open services, banners, certificates and historical exposure.
  Each query discloses interest to the provider - that is the disclosure the guard
  governs. A banner from one of these is a lead, not proof: it records what the service
  saw at some past time, not what is reachable now.
- Breach and credential exposure (for example Have I Been Pwned): assess whether
  in-scope domains appear in known breaches, as an exposure finding for the client. Do
  not collect, store or use third-party individuals' credentials; this measures the
  client's exposure, it does not harvest other people's data.

## People and organization OSINT

Where the engagement scope includes it (for example a phishing or social-engineering
assessment), gather only what the objective needs: org structure, role titles, public
contact points, technology mentions. Minimize personal data, keep it engagement-
relevant, and hold it to the engagement's data-handling rules. This is not a licence to
profile individuals beyond the authorized objective.

## Routing to provable paths

OSINT is intelligence; on its own it proves nothing. Where a lead maps to a class the
verifier covers, confirm it actively and end in that path's claim instead of asserting
it from a passive banner:

- A subdomain, bucket, open redirect, CORS or exposed service found passively is
  confirmed with surface_check and proven through playbook-exposed-surface.
- A leaked secret goes through secret_scan.
- An outdated, reachable service goes product+version through cve_lookup and, when
  confirmed vulnerable, through playbook-known-cve to its claim.

## What is not this

- A Shodan or Censys banner is not a finding. A request you made that reached the
  service and a surface_check that confirmed it are.
- A subdomain that resolves is attack surface to test, not a vulnerability.
- A breach record mentioning the domain is an exposure note, not a valid credential to
  use; do not authenticate with third-party leaked credentials.
- Intelligence about a linked company or person is a lead to get authorized, not a new
  target.

## Reporting and verification

Report through the finding workflow (record_fact, then report_finding) with the exact
source and query for every claim, and bind captured traffic where HTTP was involved.
Passive OSINT has no server-side oracle in this build: state plainly in any
OSINT-derived finding that verification is not possible here - the proof is the
recorded source and what you retrieved, and the active confirmation you then ran - not a
verifier claim. Where a sub-finding falls into a provable class, hand it to that path
and end in its claim. Do not fabricate a claim for a class the verifier does not cover.
