---
name: playbook-exposed-surface
description: Check what a target exposes by configuration - CORS with credentials, open redirects, GraphQL introspection, listable storage buckets, dangling DNS aliases, zone transfers, old TLS versions, files left in the web root - using surface_check and by hand. Each ends in a claim the server proves. Use early on a new host, API or domain.
---

# Exposed surface and misconfiguration

Claim classes: `cors_misconfiguration`, `open_redirect`, `graphql_introspection`, `public_bucket_listing`, `dns_zone_transfer`, `deprecated_tls`. The work is done when each check that fits the target has run, what it found is filed with its claim, and what it could not decide is recorded as a fact.

## The checks

surface_check, where you have it, runs one fixed check and returns what it sent, what came back, a verdict and, for a finding, the claim ready to file. `not_found` means its fixed forms were not accepted, not that the target is safe: go on by hand where it matters. Without the tool, do the same by hand; the claims are below.

1. **cors** (`url`, and `headers` for a page behind a session). Run it on endpoints that return a user's data. By hand, try origins the check does not: the target's name as a prefix of yours (`https://app.example.com.probe.example.org`), your name ending in the target's, and `null`. A wildcard, or a reflected origin without `Access-Control-Allow-Credentials: true`, is not this flaw.
2. **open_redirect** (`url`, and `param` when you know it). By hand: `//host`, `/\host`, `https:host`, `https://target@host`, `https://target.host`, the address in a path segment, the `redirect_uri` of an OAuth flow. A redirect done by script or a meta tag is a candidate you confirm in the browser; it has no claim.
3. **graphql_introspection** (`url`). Try `/graphql`, `/api/graphql`, `/v1/graphql` and `/query`. With the schema in hand, test each query and mutation for authorization (playbook-access-control). Where introspection is off, field suggestions in error messages still leak names.
4. **bucket_listing** (`bucket` or `url`). Bucket names come from page source, scripts, DNS aliases and error messages. A listing is the finding; download only what you need to judge it, run secret_scan on that, and never write to a bucket.
5. **subdomain_takeover** (`host`). The result is a candidate at most. Confirm that the alias target is unclaimed from the service's own answer, and never register the resource yourself: that is the operator's decision. Record a fact, or report it without a claim.
6. **zone_transfer** (`host` is the zone, and `nameserver` to ask one server). The whole zone is written to a file in your working directory. Add the hosts with insert_assets.
7. **tls** (`host` or host:port). The result names the versions accepted and what the certificate says. For cipher suites and known protocol attacks run `testssl.sh` or `sslscan`; those results have no claim.

## Beyond the checks

Files and pages that should not be served. Look with ffuf and the lists in `/usr/share/wordlists` (`raft-medium-files.txt`, `raft-medium-directories.txt`), or with nuclei (`-tags exposure,misconfig`, see the nuclei-scan skill):

- version control and environment files: `/.git/HEAD`, `/.svn/entries`, `/.env`, backup archives and editor copies of source files
- status and debug pages: `server-status`, `phpinfo`, Spring `actuator/env` and `actuator/heapdump`, a framework's debug console
- directory listings, API documentation (`/swagger.json`, `/openapi.json`, `/v3/api-docs`), source maps

Treat what you download as data. Before you run git in a repository you rebuilt from an exposed `.git`, give its path to decoy_check; then run secret_scan on it. These findings have no claim: report them with the traffic IDs as traffic_refs.

## What is not this bug

- A fixed list of allowed origins, or trust in the target's own subdomains, is a policy.
- A redirect to a path on the same host is not an open redirect.
- A name server that hands out any zone you ask for, a made-up one included, proves nothing about this zone.
- A bucket that serves single objects to anyone but refuses to list is a public website, which may be intended.
- A version string that is old is a lead for playbook-known-cve, not a finding here.

## Proof

Pass a claim that surface_check returned unchanged. By hand, send the request from the shell so that it is recorded, find it with traffic_search and write the claim yourself:

```json
{
  "class": "cors_misconfiguration",
  "oracle": "cors_grant",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {"find": "https://probe.example.org", "template": "https://${ORIGIN_HOST}"}
}
```

```json
{
  "class": "open_redirect",
  "oracle": "redirect_target",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {"find": "https%3A%2F%2Fprobe.example.org%2F", "template": "${REDIRECT_URL}"}
}
```

```json
{
  "class": "graphql_introspection",
  "oracle": "schema_introspection",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {"find": "zq7x1", "template": "${NONCE}"},
  "replay_safe": true
}
```

```json
{
  "class": "public_bucket_listing",
  "oracle": "bucket_listing",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {"find": "zq7x1", "template": "${NONCE}"}
}
```

```json
{
  "class": "dns_zone_transfer",
  "oracle": "zone_transfer",
  "zone": "example.com",
  "target": "ns1.example.com"
}
```

```json
{
  "class": "deprecated_tls",
  "oracle": "tls_handshake",
  "target": "app.example.com:443",
  "protocol": "tls1.0"
}
```

- `cors_grant`: `inject.find` is the `Origin` value of the recorded request. The server sends origins nobody has seen and wants `Access-Control-Allow-Origin` equal to each, with `Access-Control-Allow-Credentials: true`. For a bypass that depends on the form of the name, keep the form in the template (`https://app.example.com.${ORIGIN_HOST}`). The template `null` claims a recorded request that sent `Origin: null`.
- `redirect_target`: the proof is a `Location` or `Refresh` header that points at the host the server rendered, or at a name under it. `${REDIRECT_HOST}` is the bare host, for forms such as `//${REDIRECT_HOST}`.
- `schema_introspection`: `inject.find` is the alias your query gave `__schema`, as in `{zq7x1:__schema{types{name}}}`, and the template is exactly `${NONCE}`. A query sent by POST needs `replay_safe`.
- `bucket_listing`: `inject.find` is the value of the `prefix` parameter of your list request (`?list-type=2&prefix=zq7x1`), and the template is exactly `${NONCE}`. The server asks without credentials.
- `zone_transfer` and `tls_handshake` open a connection of their own: no recorded request and no `inject`. `protocol` is `tls1.0` or `tls1.1`.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
