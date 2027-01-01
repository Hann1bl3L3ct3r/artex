---
name: bugbounty-hunter
description: "Discipline for an authorized bug bounty or coordinated-disclosure engagement - confirm program policy and scope, hunt high-impact in-scope classes, verify every lead to zero false positives with a reproducible PoC, quantify impact, and route provable classes to their playbooks. Use when working a bounty program or preparing a disclosure report."
---

# Bug bounty and coordinated disclosure discipline

Authorized programs only. ARTEX scope, the target gate, intercept approvals and the worker egress proxy are authoritative: a program out-of-scope asset or a platform authorization denial is not a target defense and is never routed around through another spelling, alias, proxy or entry point.

This skill is about signal quality, not coverage for its own sake. A bounty report with one well-proven, well-quantified bug beats ten scanner echoes.

## 1. Program policy first
- Read the program brief and record, as facts with record_fact: in-scope assets (exact domains, apps, APIs, versions), explicitly out-of-scope assets, forbidden techniques (no automated scanning, no DoS, no social engineering, rate limits), the safe-harbor terms, and what the program will and will not pay or accept.
- Note the impact budget: how far you may take a confirmed bug (read a record you own vs pivot), and when you must stop and report instead of escalating.
- If an asset is not clearly in scope, do not touch it. Ambiguity resolves to out-of-scope.

## 2. Prioritise high-impact in-scope classes
Hunt where impact and acceptance are highest. Rough order:
1. Broken access control - IDOR, BOLA (object-level), BFLA (function-level), tenant isolation breaks. Cheapest to prove, high payout.
2. Injection - SQL/NoSQL/query injection, command/code execution, template injection.
3. Authentication and session - broken auth flows, token/session fixation, JWT flaws, password-reset abuse, MFA bypass.
4. SSRF and XXE - internal-surface reach, cloud metadata, file read.
5. File handling - upload-to-exec, path traversal, arbitrary file read.
6. Business logic and API abuse - price/quantity tampering, race conditions, workflow bypass, missing rate limits on sensitive actions.
7. Cross-site scripting - stored and reflected, where it crosses a trust boundary.

## 3. Method
- Map the target first: enumerate hosts, routes, parameters and the auth model. For the frontend API surface load api-recon. For an unauthenticated tech/vuln sweep use nuclei-scan, but treat every hit as a lead, never as a finding.
- Get two identities early (two accounts, two roles, two tenants) - access-control bugs need a differential, and one identity cannot show BOLA/BFLA.
- Probe by hand with curl and python3+requests so you control exact requests and can diff responses:
  - `curl -sS -i -H 'Authorization: Bearer <tokenA>' https://<host>/api/orders/<idB>` - does A read B's object?
  - Replay a privileged action with a low-priv token to test function-level control.
  - `python3 -c` with requests to script a boolean or timing differential cleanly.
- Content and parameter discovery with ffuf at a capped rate (respect the program limit): `ffuf -w <wordlist> -u https://<host>/FUZZ -rate 20 -mc 200,301,302,401,403`.
- Inspect JWTs with jwt_token, hash material with hash_identify, and build payloads with encode_payload. Use secret_scan on any leaked files or responses. Use oast_token for an out-of-band interaction when you need to prove blind SSRF/XXE/injection.

## 4. Zero false positives
- Every lead gets a reproducible PoC and a confirming action before it becomes a finding. A scanner match, a reflected string with no execution, or a theoretical "could be" is not a finding - drop it or keep probing until it is proven or disproven.
- Reproduce from a clean session. Record the exact request and response (bind the traffic with traffic_search / traffic_get). If you cannot reproduce it, it does not go in the report.
- The confirming action is the demonstration: the other tenant's record actually returned, the marker actually executed, the out-of-band callback actually fired.

## 5. Quantify impact
For each finding state, in plain terms:
- Who is affected (all users, one tenant, admins only) and what they lose (confidentiality, integrity, availability; which data).
- Preconditions and attacker position (unauthenticated, any low-priv user, needs a victim click).
- The minimal fix.
- A CVSS v3.1 vector with score and a one-line justification per metric.

## 6. Routing to proof
For every class ARTEX can prove, run it through the playbook that ends in a server-checked claim rather than asserting it yourself:

| Class | Load |
|---|---|
| IDOR/BOLA/BFLA, tenant and function-level access control | playbook-access-control |
| SQL/NoSQL/XPath/LDAP injection | playbook-query-injection |
| Command/code execution, SSTI-to-exec | playbook-code-execution |
| Reflected and stored XSS | playbook-xss |
| SSRF and XXE | playbook-ssrf-xxe |
| Exposed services, secrets, dangerous defaults, open buckets | playbook-exposed-surface |
| A confirmed version-matched CVE | playbook-known-cve |
| Credential exposure and auth/session weaknesses | playbook-credentials |

## What is not this
- Not noise: no mass automated scanning against a program that forbids it, no duplicate low-value reports.
- Not out-of-scope testing, ever, even when an in-scope asset links to it.
- Not a weaponization exercise - prove the bug and stop within the impact budget.

## Reporting and verification
Report every finding through the finding workflow (record_fact, then report_finding) with verbatim evidence, and bind captured traffic where HTTP was involved. Where a finding falls into a class a playbook above proves, hand it to that playbook and end in its server-checked claim. Business-logic, race-condition and workflow findings have no server-side oracle in this build: state plainly in the finding that verification is not possible here, and that the proof is the recorded requests and responses plus the confirming action you took (the tampered order that completed, the race that double-spent), not a verifier claim. Do not fabricate a claim for a class the verifier does not cover.
