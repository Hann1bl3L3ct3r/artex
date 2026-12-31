# Agent helper tools: CVE lookup, offline helpers and surface checks

Six tools that run in the server process, for the worker and the main agent.
They take over work an agent otherwise writes by hand, in a shell, on every
task: turning a banner into candidate CVEs, decoding and forging a token,
naming a hash, converting a payload, searching collected files for secrets,
and the first-look checks of a web application's surface.

The ideas come from a third-party toolkit (`audit/artex-arsenal-kit-audit.md`).
Nothing of it was copied; each tool is written for this tree, with the
toolkit's flaws in file handling and scope closed, and the checks end in a
claim the finding verifier can prove (`docs/proof-carrying-findings.md`).

| Tool | Sends anything | Package |
| --- | --- | --- |
| `cve_lookup` | To the NVD and FIRST public services, never to a target | `vulnintel` |
| `jwt_token`, `hash_identify`, `encode_payload`, `secret_scan` | No | `offline` |
| `surface_check` | To a target of the task, under its scope rules | `probe` |

## 1. `cve_lookup`

Gives the published vulnerabilities of a product and version an agent
observed.

**Input.** `technology` is a banner or header as the target sent it
(`Apache/2.4.49 (Unix) OpenSSL/1.1.1f`, `OpenSSH_8.2p1 Ubuntu-4ubuntu0.5`); up
to three products are read from it by a table of product names in
`vulnintel/products.go`. Or `product` and `version`, or `cpe`, or `cve` (IDs,
to read their details), or `keyword`. `only_known_exploited` keeps the records
in CISA's catalogue of vulnerabilities exploited in the wild.

**Output.** Candidates, the most urgent first: in the known-exploited
catalogue, then with a public exploit reference, then by CVSS score. Each has
its CVSS vector, its EPSS probability and `affects_version`: whether the
published ranges include the version given. A product lookup without a version
leaves out the records that name the product only as the platform another
product runs on, and says how many. The answer says when a banner names a
distribution package, which is often patched without a change of version.

A candidate is not a finding. The tool's description and every answer say so.

**What leaves the server.** Product names, versions, CPE names and CVE IDs,
to `services.nvd.nist.gov` (CVE API 2.0) and `api.first.org` (EPSS). A query
that contains a term of the task's scope (a domain, an address inside a scoped
network, the client's name) is refused before anything is sent. The requests
leave through the proxy configured for web search when there is one: both are
the operator's reference traffic, not traffic to a target.

**Settings** (System, Settings, "CVE lookup"):

| Setting | Default | Meaning |
| --- | --- | --- |
| `cve_lookup_enabled` | on | Off removes the tool from every agent. |
| `nvd_api_key` | empty | An NVD API key. The server holds it and never returns it; an agent never sees it. |

Without a key NVD allows five requests in thirty seconds, so lookups are
spaced 6.5 s apart; with a key 0.7 s. Answers are cached for twelve hours.

## 2. Offline helpers

They work on what the agent already holds and send nothing.

| Tool | What it does | Bounds |
| --- | --- | --- |
| `jwt_token` | `inspect` decodes the header and claims and lists what the token's form suggests testing. `forge` gives the unsigned variants, or signs with a secret the agent holds (a cracked secret, or a public key for key confusion). `crack` tests an HMAC secret against common defaults and a word list. | Token up to 16 KiB; a search runs at most 120 s; two searches at a time on the server. |
| `hash_identify` | Names the formats a hash can be, likeliest first, with the mode number and format name cracking programs use. With `wordlist`, tests the fast unsalted formats. | As above. Salted and slow formats are named, not tested. |
| `encode_payload` | Converts a value through a chain of steps: URL, double URL, base64, hex, HTML entities, Unicode and JavaScript escapes, digests. | Twelve steps, 256 KiB. |
| `secret_scan` | Searches files of the working directory for private keys, cloud and service tokens, passwords in URLs and configuration. A hit has the file, the line, the kind and a masked preview. A canary token is marked as one. | 3000 files, 2 MiB a file, 300 hits. |

A forged token proves nothing until the target accepts it; the description
says so. A word list is a file name in the image's word list directory or a
path inside the working directory. Every path is resolved to its real path
before it is checked, so a path that climbs out of the directory and a link
that points outside it are refused.

For a long search an agent still runs `hashcat` or `john` from the terminal;
`hash_identify` gives it the mode number.

## 3. `surface_check`

One tool, seven fixed checks. A check sends a handful of requests, says what
it sent and what came back, and returns a verdict:

| Verdict | Meaning |
| --- | --- |
| `finding` | The check saw the flaw. `claims` holds what the verifier can prove of it. |
| `candidate` | Signs of the flaw that a person has to confirm. No claim. |
| `not_found` | The fixed forms the check tries were not accepted. Not a statement that the target is safe. |
| `inconclusive` | The target did not answer in a way the check can read. |
| `out_of_scope` | The task's scope rules did not let the check reach the target. |

| `check` | Input | What it does | Claim |
| --- | --- | --- | --- |
| `cors` | `url`, `headers` | Sends a foreign origin and the null origin; when the foreign origin is not granted, an origin that starts with the target's name and one that ends with its domain. A finding needs the origin reflected together with `Access-Control-Allow-Credentials: true`. A grant to the target's own subdomains is a note. | `cors_misconfiguration` / `cors_grant` |
| `open_redirect` | `url`, `param`, `headers` | Writes a made-up address to the named parameter, or to the parameters of the URL that hold an address, or to a list of common names, in up to five forms (plain, scheme-relative, backslash, user info, subdomain). A finding needs the `Location` or `Refresh` header to point at the made-up host. A page that only mentions it is a candidate. | `open_redirect` / `redirect_target` |
| `graphql_introspection` | `url`, `headers` | Sends an introspection query under a random alias, by POST and, where POST is not allowed, in the URL. Lists the type, query and mutation names. | `graphql_introspection` / `schema_introspection` |
| `bucket_listing` | `bucket` or `url` | Asks for a listing with a random prefix and without credentials: an S3 and a Google Cloud Storage bucket by name, or the bucket a URL addresses by host, by path or as an Azure container. A finding lists the first names. | `public_bucket_listing` / `bucket_listing` |
| `subdomain_takeover` | `host` | Follows the alias chain, compares it with a table of hosted services, and reads the service's page for a name nobody holds, or sees that the alias target no longer resolves. | None: always a candidate. |
| `zone_transfer` | `host` (the zone), `nameserver` | Asks each name server of the zone, up to six, for the whole zone. The records are written to a file in the working directory; the answer has the counts by type and the first thirty. | `dns_zone_transfer` / `zone_transfer` |
| `tls` | `host` or `host:port` | Offers TLS 1.3, 1.2, 1.1 and 1.0 one at a time and reads the certificate: validity, names, key, signature, chain. | `deprecated_tls` / `tls_handshake` for TLS 1.0 and 1.1 |

An agent passes a claim to `report_finding` as the finding's `claim`. The
server then repeats the check with values of its own, and the finding counts
once that succeeds.

### 3.1 How a check leaves the server

The package `probe` opens no connection of its own. The server gives it the
way out (`server/probe.go`), the same one the finding verifier uses:

- **Scope.** Every request and every connection is held to the local-address
  guard, the global block rules and the task's block and allow rules. A check
  outside a task is refused. For a zone transfer the zone is held to the allow
  list and the name server to the block rules only, since a name server often
  belongs to a DNS provider. A bucket given by name is a host of the cloud
  provider: in a task with an allow list that host has to be on the list, or
  the check ends `out_of_scope`.
- **Pacing.** A check shares the task's request slots with the verifier: two
  requests a second for the task as a whole. One check sends at most 24
  requests and has three minutes.
- **A task that stops.** A check an agent of a running task started sends
  nothing more once the operator pauses or stops the task.
- **Recording.** HTTP requests leave through the recording proxy, so each is
  in the traffic store and each step of the answer has its `traffic_id`. With
  capture switched off a check still runs, and returns no claim for a check
  whose oracle needs a recorded request.
- **Identity.** One identity from `internal/httpidentity` is chosen for a
  check and sent on all its requests. Each request also carries a random
  `X-Request-ID`, which is how the server finds the exchange again.
- **Made-up names.** Every host a check invents is a random name under
  `example.org`, which RFC 2606 reserves, so none belongs to anyone.

Two checks do not appear in the traffic store. The `tls` check goes around
the recording proxy, which would answer the handshake in the target's place:
it uses the operator's egress without the recording (the local forwarder when
a global proxy or a proxy pool is configured, a guarded direct connection
otherwise). A zone transfer passes the recording proxy as a raw tunnel.

The DNS questions of `subdomain_takeover` and `zone_transfer` (the alias
chain, the name servers of a zone) are asked through the server's own
resolver, not through a proxy. The name is checked against the task's scope
before the first question.

### 3.2 What a check does not do

- `subdomain_takeover` never claims a name on a service. Doing so proves the
  finding and is an action on a third party's platform; the result leaves that
  decision to the operator. The table of services is a starting list, and a
  service changes its pages and its rules.
- `tls` reads versions and the certificate. Cipher suites and the known
  protocol attacks stay with `testssl.sh` and `sslscan`, which are in the
  image.
- `open_redirect` judges response headers. A redirect a page performs with a
  script or a meta tag is a candidate to confirm in a browser.
- `cors` shows the grant. What the response holds, and whether the session
  cookie's `SameSite` attribute lets a browser attach it, is for the finding.
- There is no check for template injection or reflected script. The
  verifier's `computed_marker` and `browser_exec` oracles decide those from a
  request the agent crafted, and a fixed probe adds nothing to them.

Text in a result that came from a target (a header value, a type name, a DNS
record, a certificate subject) is cut, reduced to printable ASCII and, for
GraphQL, limited to names. The description tells the agent it is data.

## 4. Tests

| Package | Covers |
| --- | --- |
| `vulnintel` | Version comparison, banner parsing, the NVD and EPSS clients against a local server, ranking, the cache, pacing, platform-only records. |
| `offline` | Token decoding, forging and cracking; hash formats; every transform and its inverse; the secret rules, masks and bounds. |
| `probe` | Each check against a target that has the flaw and several that do not. Every claim a check produces is handed to the real verifier and must be proven. |
| `verify` | The five surface oracles (`oracles_surface_test.go`). |
| `agent` | The tools: arguments, refusals, path confinement including links, the scope-term refusal of `cve_lookup`, the zone file. |
| `server` | A check sent through a listening recording proxy, found in the traffic store and proven by the verifier; the scope rules; the `tls` check around the proxy (`probe_test.go`). |

Not covered by a test: the checks against a real cloud provider, a real
hosted service's unclaimed page, or a public name server; the alias lookup
against a live resolver; a task run by a live model.
