---
name: playbook-ssrf-xxe
description: Test for server-side request forgery and XML external entities - URL fetchers, webhooks, renderers, importers, XML and document parsers - and prove it with an oast_callback or content_match claim. Use when the server fetches an address you supply or parses XML you control.
---

# Server-side request forgery and XML external entities

Claim classes: `ssrf`, `xxe`. The work is done when the target made a request to an address you chose, or returned a file or a metadata document through one, and the claim at the end of this playbook is filed.

## Where to look

- **Fetchers.** Parameters that hold an address: `url`, `uri`, `link`, `src`, `dest`, `callback`, `webhook`, `feed`, `avatar`; import from URL; link previews; PDF and screenshot renderers that load HTML you wrote; document converters; identity provider metadata addresses.
- **Headers.** `Host`, `X-Forwarded-Host` and `Referer`, where a back end builds an address from them.
- **XML parsers.** SOAP, SAML, RSS and Atom, SVG, office documents (a zip of XML), and JSON endpoints that also accept `Content-Type: application/xml`.

## Method: request forgery

1. **Prove the fetch.** Mint an address with oast_token, put its `callback_url` where the address goes and read the result with oast_poll. A callback means the server fetches. Note what the callback shows about the client: its User-Agent names the library, which tells you which schemes and redirects it follows.
2. **Read or blind.** Does the response of the fetch come back to you? If it does, you can read what the server can reach. If not, the finding is the outbound request itself.
3. **Reach inside**, where the task's scope and constraints allow it. Loopback and neighbours: `http://127.0.0.1:PORT/`, `http://localhost/`, internal names taken from errors and page source. Instance metadata:
   - AWS: `http://169.254.169.254/latest/meta-data/` answers a plain GET only where version 1 of the service is still on.
   - Google Cloud: `http://metadata.google.internal/computeMetadata/v1/` needs the header `Metadata-Flavor: Google`.
   - Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` needs the header `Metadata: true`.
   The two that need a header are reachable only where you control request headers or can inject a line break into the address.
4. **Filters.** Other spellings of the same address (`2130706433`, `0177.0.0.1`, `0x7f.0.0.1`, `[::1]`, `[::ffff:127.0.0.1]`), a name that resolves to the inside address, a redirect from an allowed host, parser disagreement (`http://allowed@inside/`, `http://inside#@allowed/`), and other schemes where the client has them (`file://`, `gopher://`, `dict://`).
5. **Stop at proof.** The metadata index or a role name is enough. Do not use temporary cloud credentials you read unless the task's constraints say so, and never paste them into a finding. Do not use the fetcher to scan networks the task does not name.

## Method: external entities

1. **Entities at all?** Declare an internal one and use it: `<!DOCTYPE x [<!ENTITY a "zq7x1">]>` with `&a;` in a value that is shown. The marker in the response means the parser expands entities.
2. **Read a file.** `<!ENTITY xxe SYSTEM "file:///etc/passwd">` with `&xxe;` in the same place; on Windows `file:///c:/windows/win.ini`.
3. **Blind.** A parameter entity that loads your address: `<!DOCTYPE x [<!ENTITY % ext SYSTEM "CALLBACK_URL"> %ext;]>`. A callback proves the parser resolves external entities.
4. **Where you control only a value**, not the document: XInclude, `<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" parse="text" href="file:///etc/passwd"/>`. Where you can upload: the same declarations inside an SVG or an office document.
5. No entity expansion bombs. They prove nothing and take the service down.

## What is not this bug

- A callback that the recording proxy saw leave came from this platform, not from the target; the server refutes it. Send the request to the target and let the target make the call.
- A fetch from the browser of a user (an image tag, a client-side redirect) is not a server-side request.
- A DNS lookup alone, with no HTTP request, shows that the name was resolved; say so and keep looking for the fetch.

## Proof

Send the request that shows the behaviour from the shell, so the recording proxy stores it. Find it with traffic_search, read it with traffic_get and pass its ID as `proof_traffic_id`.

The target calls an address the server chooses:

```json
{
  "class": "ssrf",
  "oracle": "oast_callback",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {
    "find": "http%3A%2F%2Fcb.example.org%2Ft%2Fk3",
    "template": "${OAST_URL}"
  }
}
```

The response holds a file or a metadata document:

```json
{
  "class": "xxe",
  "oracle": "content_match",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {"find": "file:///etc/passwd"},
  "resource": "etc_passwd",
  "control_template": "file:///etc/hostname",
  "replay_safe": true
}
```

- For `ssrf` and `xxe` any callback for the server's token is proof; no computed value is needed. Use `${OAST_HOST}` where only a host name fits.
- `content_match` replays the recorded request unchanged and then sends two controls: yours (`control_template`, a harmless value for the same place) and a random one. `resource` is one of `etc_passwd`, `win_ini`, `proc_self_environ` and `cloud_metadata`. A metadata answer counts when it is the index, an instance identity document or temporary credentials. A recorded response that does not show the resource is refuted before anything is sent.
- A read of some other file, and a blind fetch of an inside address with no callback, have no claim. Report them without one: traffic IDs as traffic_refs, and in the evidence what came back.
- `replay_safe` is required for a request that is not GET, HEAD or OPTIONS. Set it only when sending the request a few more times does no damage.
- Without a public callback listener the result is unverifiable with `oast_unavailable`. That is the operator's to set up, not a reason to change the claim.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
