---
name: code-audit
description: "Authorized white-box source code audit: map entry points and trust boundaries, trace user input from source to dangerous sink with file:line evidence, and verify each candidate or drop it. Use when given repository access to find and confirm vulnerabilities in code."
---

# White-Box Source Code Audit

Authorized testing only. Operate strictly inside ARTEX scope: the platform target gate,
intercept approvals and the egress proxy are authoritative, and a platform authorization denial
is never bypassed with another spelling, alias, proxy, or entry point. Source access lets you
reason about a target precisely - it does not authorize touching hosts or data outside the
defined scope.

This is a taint-driven audit, not a grep dump. Every reported bug needs a concrete data-flow
path and either a working PoC or reasoning that rules out the defenses in the way. Speculative
"this looks dangerous" findings are dropped.

## Phase 1 - Map entry points and trust boundaries

Understand the code before searching it.

- Identify the stack: languages, frameworks, ORM/template/serialization libraries, their
  versions (package manifests, lockfiles) - feed versions to cve_lookup for known-vuln deps.
- Enumerate entry points: HTTP routes/controllers, API handlers, GraphQL resolvers, CLI args,
  message/queue consumers, webhooks, file/upload handlers, deserializers, scheduled jobs.
- Mark trust boundaries: where untrusted input crosses into the application (request params,
  headers, cookies, body, uploaded files, third-party callbacks, DB values that originate from
  users) and where privilege changes (auth middleware, role checks).
- List every user-controllable input and the handler it reaches. Record the map with
  record_fact.

Use rg to build the route-to-handler map, e.g.:

    rg -n "route|@app\.|@router|app\.(get|post|put|delete)" --type-add 'web:*.{js,ts,py,go,rb,php,java}' -tweb

## Phase 2 - Source-to-sink taint review

For each input (source), trace the data flow to any dangerous operation (sink). Record the path
as a chain of file:line references: source -> transform -> sink, noting every function boundary
crossed and whether sanitization/validation is applied and is actually effective.

Grep for sinks by class (adjust patterns to the stack):

- Command execution: `rg -n "exec|execSync|spawn|system|popen|subprocess|os/exec|Runtime\.exec|ProcessBuilder|shell_exec|\bpassthru\b"`
- SQL built by string concatenation / interpolation: `rg -n "SELECT .*\+|f\"SELECT|format.*SELECT|query\(.*\$\{|rawQuery|\.raw\("`
- Deserialization: `rg -n "pickle\.loads|yaml\.load\b|Marshal\.load|ObjectInputStream|unserialize|fromJson.*Object|deserialize"`
- Template / SSTI: `rg -n "render_template_string|Template\(|new Function|eval\(|Handlebars\.compile|\{\{.*\}\}"`
- SSRF-capable fetchers: `rg -n "requests\.get|urllib|http\.get|fetch\(|axios|HttpClient|curl_exec|file_get_contents\(http"`
- File path joins / traversal: `rg -n "os\.path\.join|Path\(|fopen|readFile|sendFile|new File\(|include\(|require\("`
- Unsafe reflection / dynamic dispatch: `rg -n "getattr\(|__import__|Class\.forName|reflect|newInstance|call_user_func"`
- Prototype pollution (JS): `rg -n "\[.*\]\s*=|Object\.assign|merge\(|_\.merge|extend\("`
- Mass assignment: `rg -n "Model\(\*\*|update\(req\.body|\.save\(req|fill\(\$request|ModelForm|allow_all"`

For each sink hit, walk back to whether untrusted input reaches it. If the framework default
escapes it (parameterized query, auto-escaped template, safe path API) and the code does not opt
out, it is not a bug - note and move on.

## Phase 3 - Verify or drop

Do not report a candidate until you have confirmed it.

- Build a minimal PoC input that reaches the sink, OR give deterministic reasoning that the
  input is attacker-controllable and no sanitizer/encoder/allowlist on the path neutralizes it.
- Explicitly check and rule out: input validation, output encoding, parameterization, framework
  auto-defenses, type coercion that blocks the payload, and any allowlist/denylist.
- If you cannot rule out the defenses, DROP the finding or mark it explicitly as unconfirmed -
  do not pad the report.
- Committed secrets: run secret_scan across the tree and over suspicious config/history files;
  report confirmed live-looking secrets with their file:line.

## Routing: confirm at runtime where a class is provable

When a source-level issue is reachable on a running instance and matches a provable class, hand
it to the matching web playbook so it is confirmed with a real oracle at runtime rather than
resting on static reasoning:

- SQL injection -> playbook-query-injection
- Command or template/code execution -> playbook-code-execution
- Path traversal / arbitrary file read -> playbook-file-read
- SSRF or XXE -> playbook-ssrf-xxe
- Broken access control / authz -> playbook-access-control
- Reflected/stored/DOM XSS -> playbook-xss

Give the playbook the file:line path and the reaching input so runtime confirmation is targeted.

## What is not this

- Not a linter or style pass - correctness and security only.
- Not a raw grep list - every sink hit is triaged for reachability before it counts.
- Not runtime exploitation by itself - when an instance is running and the class is provable,
  routing to a playbook earns the oracle.

## Reporting and verification

Report every finding through the finding workflow (record_fact, then report_finding) with
verbatim evidence: the file:line source, the full taint path, the sink, and the PoC or the
reasoning that rules out the defenses. Pure static findings with no running instance have no
server-side oracle in this build: state plainly that verification is not possible here, and that
the proof is the cited code path and PoC, not a verifier claim. Do not fabricate a claim for a
class the verifier does not cover. Where the issue is reachable on a running instance and falls
into a provable class, hand it to the matching web playbook above and end in that playbook's
claim.
