---
name: playbook-file-read
description: Test for path traversal, local file inclusion and arbitrary file read - file, path, page, template and download parameters, static handlers and proxy path handling - and prove it with a content_match claim. Use when a request names a file or a path on the server.
---

# Path traversal and file read

Claim classes: `path_traversal`, `lfi`, `file_read`. The work is done when the target returned a system file you asked for by a path it should not serve, and the claim at the end of this playbook is filed.

## Where to look

- Parameters that name a file or a part of a path: `file`, `path`, `page`, `template`, `view`, `doc`, `download`, `include`, `img`, `lang`, `theme`. Cookies and headers that select a language or a skin.
- Download, export, preview and log viewer features; static file handlers; anything that serves an upload back.
- The path itself: reverse proxies and application servers that normalise a path differently (`/static/..;/` on Tomcat, an nginx `alias` without a closing slash, `/%2e%2e/`).

## Method

1. **Baseline.** Request a file the feature is meant to serve and keep that request: it is the control for the claim.
2. **Climb.** Ask for `/etc/passwd` eight levels up (`../../../../../../../../etc/passwd`; extra levels do no harm), then by its absolute path. On Windows ask for `..\..\..\windows\win.ini` and `C:\windows\win.ini`. From the shell use `curl --path-as-is`, or curl removes the dot segments before it sends.
3. **Get past the filter**, one idea at a time:
   - Encoding: `%2e%2e%2f`, `..%2f`, `%2e%2e/`, double encoding `%252e%252e%252f`, a backslash `..%5c`.
   - Stripping done once: `....//`, `..././`, `....\/`.
   - A required prefix: `/var/www/images/../../../etc/passwd`. A required suffix: end the name with `%00` on old PHP, or with `?` or `#` where the value becomes a URL.
   - A required extension you can meet: read a file that has it, then look at wrappers (next step).
4. **Inclusion (PHP and similar).** `php://filter/convert.base64-encode/resource=index.php` returns source instead of running it. `/proc/self/environ` shows the environment of the process. Wrappers that execute (`data://`, `expect://`, `php://input`) and a poisoned log file turn inclusion into code execution: that changes what the target runs, so do it only where the intent asks for it, and prove it with playbook-code-execution.
5. **Use what you can read**, within the task's constraints: configuration, environment files, source. Save them to your working directory, run secret_scan on them, and pass any credential you find to decoy_check before you use it. Mask secrets in what you report.
6. **Stop at proof.** Reading is the finding. Do not write through an upload or an archive to the same path unless the task's constraints allow it.

## What is not this bug

- A 200 with the application's own error page, or the same page for every path, is not a file. Read the body.
- A file the feature is meant to serve, such as its own documents or public assets, is not a traversal.
- A web application firewall that blocks `../` has answered for itself. Change the encoding and look for what passes.

## Proof

Send the request that returns the file from the shell, so the recording proxy stores it. Find it with traffic_search (the host, and body_contains `root:x:0` or another line of the file), read it with traffic_get and pass its ID as `proof_traffic_id`.

```json
{
  "class": "path_traversal",
  "oracle": "content_match",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {"find": "..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd"},
  "resource": "etc_passwd",
  "control_template": "report.pdf"
}
```

- The server replays the recorded request unchanged, then sends two controls for the same place: yours (`control_template`, the name of a file the feature is meant to serve) and a random one. The proof stands when the first response shows the resource and neither control does. `inject.find` is the path you sent, as it went on the wire, once in the request; there is no `inject.template`.
- `resource` is `etc_passwd` (a root entry with UID 0 and at least two more accounts, so a cut-off read fails), `win_ini` or `proc_self_environ`. Request one of these three for the proof even when another file was your first hit.
- Pick the class by cause: `path_traversal` when dot segments leave a directory, `lfi` when the interpreter includes the file, `file_read` when an absolute path or another mechanism reads it. A file read through a fetcher or an XML parser belongs to `ssrf` or `xxe` (playbook-ssrf-xxe).
- Where only other files can be read (source with a fixed extension, application logs), there is no resource to match. Report without a claim: the traffic IDs as traffic_refs, and in the evidence the first lines of what came back.
- `replay_safe` is required for a request that is not GET, HEAD or OPTIONS. Set it only when sending the request a few more times does no damage.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
