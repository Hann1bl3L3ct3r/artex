---
name: recon-oneliners
description: "Fast authorized recon building blocks - subdomain and DNS, HTTP probing, port scanning, URL and JS collection, content discovery, TLS and certificate recon, cloud-storage and surface checks, screenshots - using allowed tools with safe defaults and rate caps. Use to enumerate an in-scope target before handing leads to the class playbooks."
---

# Recon one-liners

Authorized engagements only. ARTEX scope, the target gate, intercept approvals and the worker egress proxy are authoritative: a platform authorization denial is not a target defense and is never routed around through another spelling, alias, proxy or entry point.

This skill produces recon, not findings. Everything below yields leads - hosts, endpoints, parameters, versions - that you confirm in the class playbooks. Record results, do not report them as vulnerabilities.

## Defaults
- Keep rates low and bounded; internal and bounty programs alike punish floods. Every scanning command here carries an explicit cap - do not remove it.
- Third-party data sources (subfinder, dnsx over public resolvers) query services outside the target and are gated; confirm they are permitted before use.
- Reaching a segmented or internal target goes through a scope-limited ARTEX hop; what goes through the proxy is still recorded while capture is on. A hop carries only TCP that speaks through a proxy: the SYN scans in section 3, anything over UDP and a tool's own DNS lookups leave from the installation's address instead (see redirector-operations).
- Record every resolved host, live service and endpoint as a fact or asset: record_fact for observations, insert_assets for structured host/port/service rows.

## 1. Subdomain and DNS
- `subfinder -d <domain> -silent -rl 10 -o subs.txt` - passive subdomain enumeration (third-party sources, gated).
- `dnsx -l subs.txt -a -resp -silent -rl 20 -o resolved.txt` - resolve and keep the live ones.
- `dig +short <host>` / `dig <host> ANY +noall +answer` - records for a single name.
- `dig AXFR <domain> @<ns-ip>` - attempt a zone transfer against each listed nameserver (a successful transfer is a finding class with an oracle - route it to playbook-exposed-surface).
- `nslookup -type=TXT <domain>` - SPF/DMARC and stray TXT leaks.

## 2. HTTP probing
- `httpx -l resolved.txt -silent -rl 30 -status-code -title -tech-detect -server -o http.txt` - which names serve HTTP, with title, server and detected tech.
- `httpx -l resolved.txt -silent -rl 30 -path /robots.txt,/.git/HEAD,/.env -mc 200,206,301,302 -o interesting.txt` - probe a few high-signal paths across hosts.
- `curl -sS -I https://<host>/` - headers for one host (security headers, server, redirects).
- `curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://<host>/<path>` - status and redirect target for one request.

## 3. Port scanning
- `nmap -Pn -n -sS --top-ports 1000 --max-rate 1000 -oA ports_<host> <host>` - top-ports TCP, capped at 1000 packets a second. `--max-rate` is the cap; `--min-rate` is a floor and caps nothing.
- `nmap -Pn -n -sV -sC -p <ports> -oA svc_<host> <host>` - version and default scripts on the open ports.
- For a very wide scope, a rate-capped nmap sweep `nmap -Pn -n -sS --top-ports 100 --max-rate 1000 -oA wide_sweep <CIDR>`, then feed the open ports back to the version scan above. Never uncapped.

## 4. URL and JS collection
- `curl -sS https://<host>/ | rg -oi 'href="[^"]+"|src="[^"]+"'` - pull links and script sources from a page.
- `curl -sS https://<host>/app.js | rg -o "/api/[a-zA-Z0-9_/-]+|https?://[a-zA-Z0-9./_-]+"` - extract endpoints and hosts referenced in a JS bundle.
- `curl -sS https://<host>/sitemap.xml | rg -o '<loc>[^<]+</loc>'` - harvest known URLs.
- For a single-page-app's live API surface (routes exercised at runtime, auth headers, request shapes), load api-recon rather than guessing from static JS.

## 5. Content discovery
- `ffuf -w <wordlist> -u https://<host>/FUZZ -rate 20 -mc 200,204,301,302,401,403 -o ffuf_dirs.json` using an image wordlist such as `raft-medium-directories.txt`.
- `ffuf -w <wordlist> -u https://<host>/FUZZ -e .php,.bak,.zip,.old -rate 20 -mc all -fc 404 -o ffuf_files.json` for files/extensions.
- Parameter mining: `ffuf -w <param-wordlist> -u 'https://<host>/page?FUZZ=probe' -rate 20 -fs <baseline-size>` to surface hidden parameters by response-size differential.
- Keep the rate cap and respect the program/engagement limit.

## 6. TLS and certificate recon
- `testssl --quiet --color 0 https://<host>:443` (or `testssl.sh`) - protocol/cipher posture, known TLS issues (a weak-TLS or bad-handshake finding has an oracle - route to playbook-exposed-surface).
- `sslscan --no-colour <host>:443` - quick cipher and protocol listing.
- `echo | openssl s_client -connect <host>:443 -servername <host> 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName` - cert subject, issuer, validity and SANs (SANs often reveal more in-scope hostnames).

## 7. Cloud storage and surface checks
- Use surface_check with `bucket_listing` to test candidate cloud-storage names derived from the org and from cert SANs; a listing comes back with a claim ready to report. Its other checks are cors, open_redirect, graphql_introspection, subdomain_takeover, zone_transfer and tls. Admin panels and default pages are not among them: find those with httpx and nuclei-scan.
- If a cloud CLI is needed to confirm an open bucket, guard it: `command -v aws` before any `aws s3 ls s3://<bucket> --no-sign-request`. An externally listable bucket is a finding class with an oracle - route it to playbook-exposed-surface.

## 8. Screenshots
- `command -v chromium && chromium --headless --disable-gpu --screenshot=<host>.png --window-size=1440,900 https://<host>/` - one-shot screenshot of a host.
- For login-walled or JS-heavy pages, drive the browser via playwright-cli to capture a rendered screenshot and the final DOM.

## What is not this
- Not a finding generator. A version string, an open port, a reflected value or a scanner hit is a lead, not a vulnerability.
- Not a license to flood - caps stay on.
- Not out-of-scope expansion - only resolve and probe assets confirmed in scope, even when recon surfaces adjacent names.

## Reporting and verification
Recon output is recorded as facts and assets (record_fact, insert_assets), not as findings. This skill has no server-side oracle because it makes no vulnerability claim: its product is an inventory of leads. Confirm each lead in the matching class playbook (access control, query-injection, code-execution, xss, ssrf-xxe, exposed-surface, credentials, known-cve), and let that playbook end in the server-checked claim. Where a lead is itself a provable class surfaced here (zone transfer, open bucket, weak TLS), hand it straight to playbook-exposed-surface and end in its claim. Do not fabricate a claim for a recon observation.
