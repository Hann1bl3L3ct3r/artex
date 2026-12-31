---
name: playbook-known-cve
description: Turn a product and version you fingerprinted into a confirmed finding - look up its published CVEs with cve_lookup, pick the ones worth trying, trigger the flaw with a minimal request, and prove it with the claim of its class. Use when a banner, a header or a file names software and a version.
---

# Known vulnerabilities of a fingerprinted product

A CVE is confirmed here like any other flaw: by triggering it. The claim class is the class of the bug (`path_traversal`, `rce`, `sqli`, `ssrf` and so on), not a class of its own. The work is done when the flaw is triggered and filed with its claim, or when you have recorded which candidates you tried and why they did not apply.

## Method

1. **Fingerprint exactly.** The version, not only the product: `Server` and `X-Powered-By` headers, error pages, a login page footer, generator tags, the names and hashes of static files, `/package.json` or `composer.lock` left in the web root, `httpx -title -tech-detect -server` for many hosts, `nmap -sV` for network services. Record the product and version on the asset with insert_assets.
2. **Look it up.** cve_lookup, where you have it, with `technology` (the banner as you saw it) or `product` and `version`. Read the order it returns: records in the catalogue of vulnerabilities exploited in the wild come first, then those with a public exploit reference, then by score. Use `cve` to read one record in full.
3. **Sort the candidates.** For each one worth trying, read what it needs: a module or a feature that must be enabled, a login, a particular configuration, a network position. Drop what needs a condition the target does not meet. Remember that a distribution package (OpenSSH, Apache httpd or nginx from Debian, Ubuntu or Red Hat) often carries the fix under the old version number: there a version match alone says little.
4. **Look for a ready check.** `nuclei -u URL -id CVE-2021-41773 -jsonl -o cve.jsonl`, then ingest_scan_output with the nuclei format. A template hit is a lead, like a version match.
5. **Build the trigger yourself** from the advisory or the patch: the smallest request that shows the flaw, with a harmless effect. Fetching exploit code from a code host or an exploit archive asks the operator for approval; where you do use such code, read all of it first and run nothing you have not read.
6. **Trigger it once, recorded.** Send the request from the shell so the recording proxy stores it, with unusual values of your own in it (two factors for a product, a callback address from oast_token).
7. **Hold back** where a trigger can hurt: memory corruption, denial of service, anything that writes or deletes. Do not send those at a production system unless the task's constraints allow it. Record the candidate as a fact with the reason.

## What is not a finding

- A version that falls in an affected range, with nothing triggered. Record one fact with confidence inferred, the CVE IDs and what stopped you; the planner decides whether to go deeper.
- A scanner or template hit you did not reproduce.
- A CVE of a component the target does not expose (a library function nothing calls, a module that is not loaded).

## Proof

The class and the oracle follow from what the flaw does. Name the CVE ID in the finding's name and evidence.

A traversal that reads a file (the shape of CVE-2021-41773 in Apache httpd 2.4.49):

```json
{
  "class": "path_traversal",
  "oracle": "content_match",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {"find": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"},
  "resource": "etc_passwd",
  "control_template": "/cgi-bin/printenv"
}
```

Command execution, with the product in the response (the same flaw with CGI enabled, the command in the body of a POST):

```json
{
  "class": "rce",
  "oracle": "computed_marker",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {
    "find": "echo $((1337*7331))",
    "template": "echo $((${A}*${B}))"
  },
  "replay_safe": true
}
```

Where to find the shape for other flaws:

| The flaw lets you | Class | Playbook |
| --- | --- | --- |
| run a command, evaluate code or a template | `rce`, `command_injection`, `code_injection`, `ssti` | playbook-code-execution |
| change a query | `sqli`, `nosqli` | playbook-query-injection |
| make the server fetch an address, or read through XML | `ssrf`, `xxe` | playbook-ssrf-xxe |
| read a file by path | `path_traversal`, `lfi`, `file_read` | playbook-file-read |
| read another user's data | `bola`, `idor`, `broken_access_control` | playbook-access-control |
| run script in a user's browser | `xss_reflected`, `xss_stored`, `xss_dom` | playbook-xss |
| log in with a vendor default | `default_credentials` | playbook-credentials |

- An execution flaw proven by callback has to compute: `${A}` and `${B}` in the template and their product in the callback. A lookup that can only resolve a name or fetch an address proves an outbound request, not execution; report it with the class that fits what you saw, or without a claim.
- A flaw whose effect is not one of these (an authentication bypass, an information leak with no file from the fixed list, a crash) has no claim. Report it without one: the traffic IDs as traffic_refs, and in the evidence the request and what came back.
- `replay_safe` is required for a request that is not GET, HEAD or OPTIONS. Set it only when sending the request a few more times does no damage.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
