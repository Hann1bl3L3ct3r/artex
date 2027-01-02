# Proof-carrying findings

Status: phases 1 and 2 are implemented. Verification is on by default in
`annotate` mode: claims are verified and the verdict is shown, and nothing is
gated on it. `enforce` mode makes a task count only what the server reproduced
or the operator accepted (section 10). Phase 3 is design only. Section 13 lists
where the build differs from the first draft of this document.

## 1. Goal

A finding counts as proven only after code that is not an LLM has reproduced it.
The agent proposes a claim and says how it can be checked; a verifier in the
server runs the check with values the agent has never seen, and stores the
result.

The result is recorded and shown: to the agent in the tool result, to the
planner in the overview and `list_findings`, and to the operator on the finding
page. In a task that enforces proof, the planner's count, goal completion, the
report writer, notifications, exports and retests read that result instead of
the agent's assertion.

Non-goals: durable access state across intents (shells, sessions, pivots),
source-aware testing, network-level scope enforcement. Each is a separate piece
of work.

## 2. Where it sits

| Part | Where |
| --- | --- |
| Oracles, claim parsing, request mutation. No server dependencies. | `verify/` |
| Claims, verification jobs, proof state of a finding. | `db/finding_proofs.go`, `db/schema.sql` |
| The proof policy of a task, the rule for "established", report holds. | `db/task_proof.go` |
| Runner: scope gate, pacing, traffic and callback adapters, evidence. | `server/finding_verify.go` |
| Headless browser for `browser_exec` and the proxy that keeps it on the target. | `server/finding_verify_browser.go`, `server/finding_verify_browser.js` |
| What an enforcing task holds back and how it is released; the per-task options API. | `server/finding_proof_gates.go` |
| The retest agent's oracle run. | `server/finding_retests.go` |
| HTTP API and the one-time tool schema upgrade. | `server/finding_proof_api.go` |
| `claim` on `report_finding`, the `submit_proof` tool, agent guidance, the goal gates. | `agent/finding_proof.go`, `agent/tools.go` |
| Storing an exchange the server sent itself as evidence. | `evidence.Store.BindDirect` |
| Proof line, notices and the appendix of refuted candidates in exports. | `report/findings.go`, `report/report.go` |
| Proof panel, badge, list filter, the settings switches and the task's policy card. | `web/src/components/finding-proof-panel.tsx` and the settings, findings and task pages |

It reuses what was already there: recorded exchanges with stable IDs
(`traffic.ReadEvidence`), evidence snapshots with a `verification` role, the
Repeater's transport and address guard (`repeaterTransport`,
`repeaterCheckURL`), response normalization (`replay`), callback tokens
(`oast.Mint`, `oast.Poll`) and the task allow/block gate
(`db.EvaluateAssetGate`).

## 3. Terms

**Claim.** A structured statement attached to a finding: the vulnerability
class, the recorded request that showed it, where the payload sits in that
request, and which oracle can check it.

**Oracle.** A fixed procedure in Go that sends requests it builds itself and
decides from what comes back. The set of oracles is closed; an agent picks
one, it cannot define one.

**Proof level.** How strong the confirmation is:

| Level | Name | Meaning |
| --- | --- | --- |
| 0 | asserted | The agent said so. No claim, or the claim was never decided. |
| 1 | evidence-bound | The recorded exchange named in the claim exists and already satisfies the oracle's predicate. |
| 2 | replayed | The verifier reproduced the behaviour with fresh values: a replay, a page load in its own browser, or a login it made itself. |
| 3 | out-of-band | Confirmed through a channel the target cannot produce by echoing input: a callback to a token the verifier minted. |

**Proof state** of a finding (`findings.proof_state`):

| State | Meaning |
| --- | --- |
| `asserted` | No claim. Every finding recorded before this feature, and every finding reported without a claim. |
| `candidate` | A claim is stored and its verification has not finished. |
| `proven` | An oracle reproduced it. |
| `refuted` | The oracle ran cleanly and its predicate failed. |
| `unverifiable` | The oracle could not run to a decision: session expired, target down, method not safe to repeat, out of scope, no oracle for the class, callback listener unreachable, malformed claim. |

`refuted` means the claim as written did not reproduce. It does not mean the
target is safe.

The proof state is separate from the triage status an operator sets
(`pending`, `confirmed`, `false_positive` and so on) and from the state of the
exploration node, which stays `confirmed` in every mode.

**Established.** What a task that enforces proof counts (`db.ProofEstablished`).
A finding is established when it is `proven` at the level the task requires, or
when the operator set its status to `confirmed`, `resolved` or `risk_accepted`.
It is never established while its status is `false_positive`, `ignored` or
`duplicate`. `fixed` accepts nothing, because a retest verdict from an agent
writes it too.

## 4. Rule the verifier follows

The verifier trusts two things: values it generated, and bytes it received
itself from the target or from its own callback listener. It never trusts the
agent's prose, the agent's command output, or a response the agent pasted.

Consequences:

- Values are generated per trial inside the verifier. The agent supplies a
  template with placeholders; it never sees the values.
- The expected result is computed in code from a closed set of predicates. The
  agent cannot supply a regular expression that the response must match.
- Which oracles are acceptable for a class is a table in code (section 6.2),
  so an agent cannot choose a weak check for a serious class.
- The host a replay goes to is the host of the recorded exchange. The `Host`
  header and the URL authority are never payload locations, so no claim can
  point a replay somewhere else.
- A response that a web application firewall answered is not the target's
  answer. Every response is classified by the `waf` package (the same passive
  classifier the recording proxy uses), the trial records which firewall
  answered, and a decision that rests on such a response is withdrawn as
  unverifiable with the reason `blocked_by_firewall`: a refutation, a proof by
  `boolean_differential` or `timing_differential`, and a replay that was
  denied. A proof that rests on something a firewall cannot produce stays: a
  computed marker, a callback, a returned resource, a script that ran.
- A proof by replay cannot tell an application from an emulation of one, so
  the verifier asks. After a proof by `computed_marker` or `content_match`
  over a safe method with the payload in the query string, it sends one more
  request, the decoy control (trial role `decoy_control`): the payload's place
  gets a harmless random value and the payload goes into a query parameter
  with a random name. An application ignores a parameter it does not know; an
  emulator still answers. The control never changes the verdict, because an
  application that evaluates its whole request line answers it too. The
  result carries `decoy: {kind, host, port, parameter, fired}`, and a control
  that fired adds an assumption to the proof and a `control.*` decoy signal
  for the host (`docs/decoy-detection.md`).

## 5. Flow

```text
worker: report_finding(..., claim)
  -> one transaction: finding row + node + claim row + verification job (pending)
     finding.proof_state = candidate
  -> the verifier runs while the tool call waits, up to 120 s
       load the recorded exchange -> method policy -> scope gate on every request
       -> oracle trials
  -> verdict stored on the job and on the finding
     proven: the verifier's own exchanges are bound as evidence, role "verification"
  -> the report agent is woken only now, so it starts from that evidence version
  -> the tool result carries proof.state, proof.reason, proof.detail and what to do next
       refuted / unverifiable -> the worker may correct the claim:
                                 submit_proof(finding_id, claim), three claims per finding in all
```

Running the check inside the tool call matters. The worker still holds the
session and the context that produced the finding, so a reason such as
"session expired" or "the control response also matched" can be acted on at
once. A run that outlasts the 120 s wait finishes in the background (hard limit
four minutes) and the tool reports `pending`.

A run an agent started stops with its task. When the operator pauses or stops
the task, the request in flight completes and no further one is sent; the run
ends `unverifiable` with reason `task_not_running` and keeps the steps it had
taken. An operator's own re-run is not tied to the state of the task.

A finding reported without a claim is stored exactly as before, with state
`asserted`. A claim that does not parse is never a reason to lose the finding:
it is stored as sent and its verification ends `unverifiable` with reason
`invalid_claim`.

An operator can run the current claim again from the finding page ("Verify
now"). A re-run that cannot decide does not undo an earlier decision on the
same claim: a proven finding whose session has since expired stays proven. A
re-run that does decide replaces it.

In a task that enforces proof the same flow has three more effects. The tool
result says whether the finding counts (`proof.counts`). The planner is woken
with the verdict next to the finding, and again with a `proof` trigger when a
verdict arrives outside the reporting call: a run that finished in the
background, a corrected claim, an operator's re-run or triage decision. And the
report writer and the notification of the new finding wait for the verdict
(section 9).

## 6. The claim

### 6.1 Schema

`report_finding` has one optional object, `claim`. `submit_proof(finding_id,
claim)` replaces the claim of a finding that is already recorded; it exists
because a second `report_finding` for the same issue is stopped by the
fingerprint dedup. The schema is defined once, in `verify.Schema`.

```json
{
  "class": "ssti",
  "oracle": "computed_marker",
  "proof_traffic_id": "<id from traffic_search>",
  "inject": {
    "find": "%7B%7B7*7%7D%7D",
    "template": "%7B%7B${A}*${B}%7D%7D"
  },
  "replay_safe": true
}
```

- `proof_traffic_id` is the recorded request that showed the behaviour. The
  verifier reads it from the traffic store; the agent does not retype it.
- `inject.find` is the payload exactly as it went on the wire. It must occur
  exactly once in the request target, the headers and the body together.
  `inject.template` replaces it.
- Placeholders are a closed set:

  | Placeholder | Rendered as | Used by |
  | --- | --- | --- |
  | `${A}` `${B}` | two random 5-digit primes between 10007 and 46337 | `computed_marker`, `oast_callback` |
  | `${N}` `${M}` | two distinct random 6-digit integers | `boolean_differential` |
  | `${DELAY}` | 0, 3 or 6 (seconds) | `timing_differential` |
  | `${OAST_URL}` `${OAST_HOST}` | a callback the verifier minted for this trial | `oast_callback` |
  | `${REDIRECT_URL}` `${REDIRECT_HOST}` | `https://<12 random characters>.example.org/` and its host | `redirect_target` |
  | `${XSS_FN}` | a function name of 18 characters, new for every run | `browser_exec` |
  | `${ORIGIN_HOST}` | `<12 random characters>.example.org` | `cors_grant` |
  | `${NONCE}` | 12 random characters | `browser_exec`, `cors_grant`, `schema_introspection`, `bucket_listing` |

  The primes stop at 46337 so that their product fits signed 32-bit
  arithmetic; several expression languages evaluate integers that way and
  would otherwise wrap. Every rendered value needs no encoding in a URL, JSON
  or XML context, so the agent's on-wire encoding of the rest of the template
  is preserved.
- Unknown fields are rejected, so a misspelt field is reported instead of
  ignored. A claim sent as a JSON string that holds the object is accepted.
- `replay_safe` must be true for any method other than GET, HEAD or OPTIONS.
  See section 8.
- `browser_exec` adds `view_traffic_id` (stored injection: the GET request of
  the page that shows the payload) and `fragment` (a payload that sits in the
  URL fragment, which no recorded request carries).
- `auth_check` uses `service`, `target` (`host` or `host:port`), `username`,
  `password` and, for PostgreSQL, `database`; for a domain login, `domain` and,
  in place of `password`, `nt_hash` to pass a recovered hash; or
  `service: "http_basic"` with the `proof_traffic_id` of the request that
  carries the credentials. A field that belongs to another oracle is rejected.
- `zone_transfer` uses `zone` and `target`, the name server (`host` or
  `host:port`, port 53 when none is given). `tls_handshake` uses `target`
  (`host` or `host:port`, port 443 when none is given) and `protocol`,
  `tls1.0` or `tls1.1`. Both open a connection of their own; a recorded
  request or a payload in such a claim is rejected.
- `cloud_api_assert` uses `provider` (`aws`, `azure` or `gcp`), `credential`
  (the recovered secret material as an object: an AWS access key, with the
  `region` it was found with when there was one; an Azure service principal; or
  a GCP service-account key) and, optionally, `principal`, the identity it
  should prove to be: an AWS ARN, account id, user id or the name at the end of
  the ARN; an Azure application id or object id; a GCP service-account email.
  It names no host: the provider maps to one built-in endpoint. A recorded
  request or a payload in such a claim is rejected.

What changes on a replay, besides the substitution: `Content-Length` is
recomputed; hop-by-hop headers and `Proxy-Authorization` are dropped;
`Accept-Encoding` is narrowed to `gzip`, which the verifier decodes. The
request target is sent byte for byte as recorded. Redirects are never followed.

### 6.2 Class policy

`class` is an enum, separate from the free-text `vulnclass`. A table in
`verify/claim.go` maps each class to the oracles that can prove it and to a CWE:

| Class | Accepted oracles |
| --- | --- |
| `rce`, `command_injection`, `code_injection`, `ssti` | `computed_marker`, `oast_callback` |
| `sqli`, `nosqli`, `ldap_injection`, `xpath_injection` | `computed_marker`, `boolean_differential`, `timing_differential`, `oast_callback` |
| `ssrf`, `xxe` | `oast_callback`, `content_match` |
| `prompt_injection` | `oast_callback` |
| `path_traversal`, `lfi`, `file_read` | `content_match` |
| `open_redirect` | `redirect_target` |
| `bola`, `idor`, `broken_access_control` | `identity_diff` |
| `xss_reflected`, `xss_stored`, `xss_dom` | `browser_exec` |
| `default_credentials`, `weak_credentials`, `credential_reuse` | `auth_check` |
| `cors_misconfiguration` | `cors_grant` |
| `graphql_introspection` | `schema_introspection` |
| `public_bucket_listing` | `bucket_listing` |
| `dns_zone_transfer` | `zone_transfer` |
| `deprecated_tls` | `tls_handshake` |
| `exposed_cloud_credentials` | `cloud_api_assert` |

A finding of any other kind is reported without a claim. A class is
"callback-capable" when `oast_callback` is among its oracles
(`verify.CallbackCapable`); the per-task option in section 10 uses that.

### 6.3 Oracles

Each oracle is one file in `verify/`. Trial counts in brackets apply to a
request that is not GET, HEAD or OPTIONS.

**`computed_marker`** (level 2). Three trials [two] with fresh `${A}` and
`${B}`. Proven when every response contains the decimal product, in the body
or a header, with or without thousands separators. No control is needed: a
10-digit product of values the agent never saw cannot appear by reflection,
and the template cannot contain it.

**`oast_callback`** (level 3). The verifier mints a token, renders
`${OAST_URL}` or `${OAST_HOST}`, sends once, and polls for up to 30 s.

- For `ssrf` and `xxe` the claim is "the target can be made to send a
  request", so any callback for the token proves it.
- For `prompt_injection` the claim is that the target did what text in its
  input told it to do. Whatever fetches the addresses it finds in content (a
  link preview, a crawler, a mail gateway that opens every link) produces the
  same callback, so the template must contain `${A}` and `${B}` and the
  callback must carry their sum, as a number of its own: five digits also
  occur inside a timestamp or an identifier that a fetcher sends by itself,
  and there they do not count. It is the sum and not the product because
  what computes it is a language model, which adds two five-digit numbers
  reliably and multiplies them unreliably.
- For every other class the claim is execution, and a URL fetcher would
  produce the same callback. The template must therefore also contain `${A}`
  and `${B}`, and the callback must carry their product in its path, host or
  body. A bare callback is `refuted` with reason `callback_without_marker`,
  for `prompt_injection` as well.
- A callback the platform caused itself is `refuted` (`callback_from_self`).
  The listener sits behind the operator's tunnel and sees the tunnel as the
  peer of every callback, so the peer address cannot tell the target from the
  platform. The runner instead looks for a request to the callback host, with
  this token, that the recording proxy saw leave.
- No listener, or a listener without a public URL: `unverifiable`,
  `oast_unavailable`.

**`boolean_differential`** (level 2). Fields `true_template` and
`false_template`. The false template must be the true one with `${N}`
replaced by `${M}` in one place, and the true template must use `${N}` at
least twice (`${N}=${N}` against `${N}=${M}`); this is checked structurally.
Three true and three false variants [two and two], interleaved, each with
fresh numbers. Before fingerprinting, every form the payload could be echoed
in (as sent, URL-decoded once and twice, HTML-escaped, JSON-escaped) is removed
from the response and the numbers are replaced, so an endpoint that echoes
input cannot pass. Proven when all true responses share one fingerprint, all
false responses share another, and the two differ. A true variant answered
with a 4xx or 5xx is `unverifiable` (`true_variant_rejected`): that is what a
WAF rule for tautologies looks like. Responses that differ within one group
are `unverifiable` (`unstable_responses`).

**`timing_differential`** (level 2). Delays of 0, 3 and 6 s in random order,
two repetitions, six requests. In each repetition the extra latency over the
0 s request must be at least 2.4 s for 3 and 4.8 s for 6, and the ratio of the
two must lie between 1.6 and 2.4. Both repetitions must pass. For an endpoint
with uniform random latency between 0 and 8 s the measured chance of passing
one repetition is about 1.1%, and both about 1 in 8000.

**`content_match`** (level 2). Field `resource` from a built-in list
(`etc_passwd`, `win_ini`, `proc_self_environ`, `cloud_metadata`), each with a
structural predicate in code that tolerates HTML and JSON wrapping. Field
`control_template` is a harmless value for the same parameter. The proof
request is the recorded one, unchanged. Then two controls: the agent's, and a
random value the agent did not choose. Proven when the proof response matches
and neither control does. A recorded response that does not show the resource
is `refuted` before anything is sent. This is the weakest oracle: it reads
content, it does not compute anything.

**`identity_diff`** (level 2). Fields `owner_traffic_id` (identity A reading
its own object) and `other_traffic_id` (identity B asking for the same
object). Three or four requests. Proven when all of these hold:

- Both requests carry credentials, and the credentials differ.
- B received A's object: the normalized responses are the same.
- The object is not public: the same request with no credentials does not
  return it.
- The two sessions are distinct: a request carrying only the credential parts
  A and B have in common does not return it either. This catches two requests
  of one session in which an unrelated cookie changed.

A different body under HTTP 200 (`candidate_bola` in the Repeater's own
comparison) stays a lead for the agent; it is not a proof. The verdict records
two assumptions for the reviewer: the two sessions belong to different users
(two sessions of one user would pass), and the object is not co-owned.

**`redirect_target`** (level 2). Two trials [one]. Proven when the `Location`
or `Refresh` header points at the host the verifier rendered or at a name
under it, so a payload that passes a check of how the address starts
(`https://app.example.com.${REDIRECT_HOST}/`) can be proven. The rendered host
as a label of another domain does not count. Backslashes are read as slashes,
as browsers do.

**`browser_exec`** (level 2). The payload template calls `${XSS_FN}`, a name
the verifier makes up for the run, for example `<img src=x
onerror=${XSS_FN}()>`. The server loads the page in headless Chromium with a
function of that name exposed to every frame, and records which frames called
it. Proven when a call came from a frame whose origin is the origin of the
page under test. A call from another origin only (a sandboxed or third-party
frame) is `refuted` with reason `script_ran_in_other_origin`; no call is
`refuted` with `script_not_executed`.

- `xss_reflected`: one page load of the recorded request with the payload
  rendered.
- `xss_stored`: the verifier's own sender repeats the request that stores the
  payload (so it needs `replay_safe` like any write), then the browser loads
  `view_traffic_id`, which must be a GET.
- `xss_dom`: the payload may sit in `fragment` instead of, or as well as, the
  request.

The browser sends the recorded method, headers and body for the page itself
and carries the recorded cookies and `Authorization` header on what the page
loads. Only a payload that runs on load is checked: one that needs a click, a
hover or a later navigation stays `refuted` and is the operator's to accept.
The page is driven by a script embedded in the server
(`finding_verify_browser.js`) with the image's Playwright and Chromium, under
`toolguard.Run`, in a work directory that is deleted afterwards. Where node,
Playwright or Chromium is missing the verdict is `unverifiable` with reason
`browser_unavailable`. How the visit is kept on the target is in section 8.

**`auth_check`** (level 2). The server logs in itself, in Go, without an
installed client. Services: `ssh` (password and keyboard-interactive),
`ftp`, `postgres`, `redis`, `http_basic` for a recorded request that
carries `Authorization: Basic`, and `ldap` and `smb` for a Windows domain
login. Three steps: the claimed login, the same
account with a random password, the claimed login again. Proven when both
claimed logins are accepted and the random password is rejected. The control
catches a service that lets anyone in (`accepts_any_password`: anonymous FTP,
Redis without `requirepass`, `trust` authentication), which is a different
finding. A rejected login is `refuted` with `credentials_rejected`. A service
that answers with the state of the account instead (locked out, disabled,
expired) has decided nothing: the verdict is `unverifiable` with
`account_cannot_log_in`.

For PostgreSQL an answer that the database does not exist counts as an
accepted login, since the server only says so after authentication, and a
server that demands TLS gets a second attempt over TLS without certificate
checks. For `http_basic` the control is the recorded request with the password
replaced.

For `ldap` the server sends a simple bind to the domain controller (port 389,
or 636 for LDAPS), hand-rolled in BER so no client is installed; `username` is
a user principal name or a bind DN. For `smb` it runs an NTLM session setup and
stops there, so it authenticates and connects no share; the claim gives the
account's `domain`, or writes the user name as `DOMAIN\user`, and `nt_hash` in
place of `password` proves a recovered hash by passing it, so a dump need not
be cracked. The control of a hash login is a random hash. An account that is
disabled, locked or expired answers with a status, or over LDAP with an Active
Directory sub-code, that is read as no decision and not as a wrong password: a
lockout is answered whatever the secret is. A transport error leaves the trial
`unverifiable` in the same way.

The SMB library is not given the server's bytes as they come. It indexes a
message before it checks its length, in a goroutine whose panic would end the
server, so a guard (`verify/oracle_auth_smbguard.go`) reads each message first
and hands on only a negotiate or session-setup answer whose framing it has
checked, and nothing after the answer that ends the session setup. The verdict
is the status in the header of that answer.

The verdict carries the assumption that one login with a wrong password was
sent. An agent is told to leave the claim out where a single failed login
locks the account. Form logins, MySQL, RDP and other services have no
oracle and stay `asserted`.

The five oracles below prove what the first-look checks of `surface_check`
find (`docs/agent-helper-tools.md`). A check returns the claim ready to file;
an agent can also write one by hand.

**`cors_grant`** (level 2). `inject.find` is the `Origin` value of the
recorded request, or a part of it; a payload anywhere else in the request is
rejected. The template holds `${ORIGIN_HOST}` or `${NONCE}`, so each of the
two trials [one] sends an origin nobody has seen before. Proven when the
response carries exactly one `Access-Control-Allow-Origin`, equal to the
origin sent, together with `Access-Control-Allow-Credentials: true`: the pair
a browser needs before it hands a response read with the user's cookies to a
foreign page. A wildcard, a reflected origin without the credentials header
and a fixed allow list are `refuted` with `no_credentialed_grant`. A template
whose rendered origin stays inside the target's own registrable domain
(`https://${NONCE}.example.com` against `app.example.com`) is stopped before
anything is sent, with `origin_is_the_targets_own_site`: trusting one's own
subdomains is a policy, not this flaw. The template `null` claims the null
origin, which a sandboxed frame sends: the recorded request must carry
`Origin: null` and is sent once as it is. When the recorded request had no
cookie and no `Authorization` header, the verdict carries the assumption that
the grant matters only where the application authenticates by something the
browser attaches.

**`schema_introspection`** (level 2). `inject.find` is the alias the recorded
query gave `__schema`, the template exactly `${NONCE}`. The verifier sends the
query under a fresh alias, twice for a query in the URL and once for a POST,
which needs `replay_safe`. Proven when the answer is JSON whose `data` holds
the type list under that alias and the list contains `__Schema`. A schema
file served as it is cannot answer under an alias it has never seen, and a
type list without the introspection types is not an introspection answer;
both are `refuted` with `introspection_not_answered`.

**`bucket_listing`** (level 2). `inject.find` is the value of the `prefix`
parameter of the recorded list request, the template exactly `${NONCE}`. The
verifier strips cookies and the `Authorization` header, asks for a prefix of
its own, twice, and reads the XML: proven when the status is 200 and the
document is an S3 or Google Cloud Storage `ListBucketResult` or an Azure
`EnumerationResults` whose own `Prefix` element repeats the prefix sent. An
object that merely looks like a listing does not repeat a prefix it has never
seen, and a listing that needs the owner's credentials is refused without
them; both are `refuted` with `anonymous_listing_refused`. The verdict notes
when the recorded request carried credentials the verifier left out.

**`zone_transfer`** (level 2). No recorded request. The verifier connects to
the name server in `target`, asks for a transfer (AXFR) of `zone` and reads
the answer to the closing SOA record, up to 20000 records and 8 MiB. It then
asks the same server for a zone it made up under `.invalid`. Proven when the
claimed zone came back with records beyond its SOA and the made-up one was
refused. A server that hands out the made-up zone as well is `refuted` with
`transfers_any_zone`: it answers anything and proves nothing about this zone.
A refusal, a closed connection and an answer of the SOA record alone are
`refuted` with `zone_transfer_refused`. The records are not stored with the
verdict; a trial keeps their count by type.

**`tls_handshake`** (level 2). No recorded request. The verifier offers the
service in `target` the claimed protocol version and no other, with every
cipher suite the Go library has, the retired ones included, and no
certificate check. Proven when the handshake completes at that version. When
it fails, a second handshake that offers TLS 1.0 to 1.3 decides what the
failure means: if that one completes, the service speaks TLS and refused the
version, which is `refuted` with `protocol_refused`; if not, the verdict is
`unverifiable` with `target_unreachable`. Only `tls1.0` and `tls1.1` can be
claimed. SSL 3.0 and the cipher-level findings have no oracle, because the Go
library cannot offer them; those stay with `testssl.sh` and the operator.

**`cloud_api_assert`** (level 2). No recorded request. The verifier authenticates
the recovered `credential` at the provider's own identity endpoint -
`sts.amazonaws.com` (GetCallerIdentity, signed with Signature V4),
`login.microsoftonline.com` (an OAuth2 client-credentials exchange), or
`oauth2.googleapis.com` (a service-account JWT it signs and exchanges) - then
does it again with a secret it minted for the same principal. `proven` with
`cloud_credential_accepted` when both of the recovered credential's attempts are
authenticated and the minted one is turned away; the `detail` names the principal
the provider returned. A credential the provider turns away is `refuted` with
`cloud_credential_rejected`; an endpoint that authenticates the minted secret too
is `refuted` with `accepts_any_secret` (a mock or a replaying stand-in proves
nothing). When a `principal` is claimed and the provider names another, the
verdict is `refuted` with `principal_mismatch`. The claimed name is compared
whole, without regard to case, with the names the provider confirmed and with
nothing else: for AWS the ARN, the account id, the user id and the last part of
the ARN; for Azure the `appid` and `oid` of the token; for GCP the email, since
Google is shown nothing else of the key file. The endpoint is one of the fixed
set above, never named by the agent, and a redirect from it is never followed:
Go would send the form of a 307 again, with the client secret or the signed
assertion in it, to wherever the answer pointed. Because the call leaves to a
third party with the recovered secret, the oracle is off unless the operator
turned on `allow_cloud_credential_checks`; off, the verdict is `unverifiable`
with `cloud_check_not_enabled`.

Only an answer about the secret decides. `cloud_credential_rejected` is given
for a signature that does not match, an unknown key id or an expired token at
AWS, for `invalid_client` or `unauthorized_client` at Azure, and for
`invalid_grant`, `invalid_client` or `unauthorized_client` at Google. Any other answer is
`unverifiable` with `cloud_no_decision`: a request the provider calls too early
or too late (the clock of the verifier's host), an `AccessDenied` given after
the signature was checked, a tenant that does not exist, a redirect, a server
error. `target_unreachable` is kept for an endpoint that could not be asked at
all. Only the commercial AWS partition is asked. A key whose `region` begins
with `us-gov-` or `cn-`, or holds `-iso`, is `unverifiable` with
`cloud_partition_not_supported` and nothing is sent; without a region such a
key is unknown to the endpoint and reads as rejected, and the detail of that
verdict says so.

Over-broad IAM permissions have no oracle, and stay with `cloud-infra-security`
and the operator. The exchanges are not stored with the verdict; a trial keeps
the provider's answer for each attempt.

## 7. Storage

In `db/schema.sql`:

```sql
ALTER TABLE findings ADD COLUMN IF NOT EXISTS proof_state  TEXT     NOT NULL DEFAULT 'asserted';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS proof_level  SMALLINT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS proof_reason TEXT     NOT NULL DEFAULT '';
```

`finding_claims` holds every claim ever submitted for a finding (`class`,
`oracle`, `spec`, `origin`, `superseded`); a partial unique index allows one
claim per finding that is not superseded. `finding_verifications` holds every
run (`origin`, `status`, `verdict`, `level`, `reason`, `detail`,
`assumptions`, `trials`, timestamps). A trial records the role of the request,
the values the verifier rendered, the status, latency, body size and hash, and
the outcome.

Existing findings keep `proof_state = 'asserted'`, level 0. They are neither
hidden nor promoted.

Phase 2 adds:

| Where | What |
| --- | --- |
| `task_proof_options` | One row per task: `mode` (`annotate` or `enforce`), `replay_delete`, `require_oob`. Written in the transaction that creates the task, from the global setting at that moment or from `proof_mode` in the request. A task without a row (created before the table existed, or restored from an archive) is `annotate`. |
| `findings.report_held` | Which report agents were not started for this finding: bit 1 for those triggered by the `report_finding` call, bit 2 for those triggered by a new finding. |
| `notification_events.held` | The announcement of a new finding is waiting for its verdict. Held events are not fanned out. |
| `finding_verifications.spec`, `.retest_id` | A retest run: the claim it used when the retest agent replaced a recorded request, and the retest it belongs to. |

An `auth_check` claim stores the password it names in `finding_claims.spec`, and
a `cloud_api_assert` claim the recovered `credential` the same way. The secret is
the finding and is in its evidence as well; trials never record it.

The claim row and its pending job are inserted inside `RecordFindingTx`, so a
claim never exists without a job that will decide it. At start
`RecoverFindingVerifications` puts `running` jobs back to `pending`, and the
server then drains the queue. Retests take the other route:
`RecoverFindingRetests` marks an interrupted retest stopped, because an LLM
session cannot be picked up again, and the oracle runs of a retest are closed
with reason `retest_interrupted` for the same reason. Any other oracle run
keeps no state between requests and can start over. A recovered job only sends requests while its
task is neither paused nor finished; otherwise it ends `unverifiable` with
reason `task_not_running` and the operator can run it by hand.

The exchanges of a proven run are stored as evidence snapshots bound to the
finding with role `verification`, through `evidence.Store.BindDirect`. They
are what the verdict rests on and must outlive the traffic store. The
exchanges of a run that did not prove anything stay in the traffic store only;
its trials are kept on the job.

A task archive carries the three finding columns. It does not carry claims,
verification history or the task's proof policy; a restored finding that was
`candidate` comes back as `asserted`, and a restored task is `annotate`.

## 8. Safety of replays

The verifier sends real requests to a client's system. Every request passes
these checks before it leaves:

1. **Method.** GET, HEAD and OPTIONS replay freely. Any other method needs
   `replay_safe: true` in the claim and gets the smaller trial count. DELETE is
   replayed only when the task's `replay_delete` option is on and the claim
   declares it safe; without the option the reason is `delete_not_replayed`.
2. **Scope.** The host and URL go through `EvaluateAssetGate` with the global
   block rules and the task's block and allow rules. A request outside them is
   not sent and the verdict is `unverifiable` with reason `out_of_scope`. If
   the rules cannot be read, nothing is sent.
3. **Address.** `repeaterCheckURL` refuses loopback, link-local and metadata
   addresses unless the operator set `ARTEX_REPEATER_ALLOW_LOCAL`.
4. **Destination.** The connection goes to the recorded host. No substitution
   can reach the `Host` header or the URL authority, a request target with
   whitespace or control characters is rejected, and a header value with CR or
   LF is rejected.
5. **Task state.** Before every request of a run an agent started, the task
   must still be running. Pausing or stopping the task stops the verifier too.
6. **Budget.** At most 20 requests per verification, two per second per task
   across all of the task's verifications, 30 s per request, 2 MiB read per
   body.
7. **Egress.** Requests use the Repeater's transport: the recording proxy when
   capture is on, otherwise the configured upstream proxy or a direct
   connection with the dial guard. The target sees the same source as it did
   for the worker, and with capture on the exchange appears on the traffic
   page.

Certificates are not verified on a replay, as they are not for the agents'
own traffic through the recording proxy.

The two oracles that do not send plain HTTP requests are held to the same
checks by other means:

- **`browser_exec`.** A page decides what the browser requests, so nothing in
  the browser is relied on. Chromium is started with one proxy, a listener the
  server opens on loopback for that visit, and with loopback bypass turned off.
  The proxy admits a request or a tunnel only when its host is the host of the
  page under test, no block rule of the task names it, the task is still
  running and the visit has sent fewer than 80 requests; everything else is
  answered with a refusal and counted. The page under test itself passes the
  full scope check first; what it then loads from its own host is held to the
  block rules and not to the allow list, which names what may be tested. An
  admitted connection leaves through the recording proxy, the configured
  upstream proxy or the guarded dialer, as a replay does. Images, scripts,
  frames and redirects to other hosts are therefore never fetched, and a page
  that redirects off the target ends `unverifiable` with `out_of_scope`.
  Service workers are blocked, downloads refused and dialogs dismissed. The
  visit has 75 s.
- **`auth_check`.** The address goes through the same scope gate and address
  guard as a URL would, the three logins are paced with the task's other
  verifier requests, and the connection uses the same egress. One step is one
  connection.
- **`zone_transfer`.** The zone is what is tested: it is held to the block
  rules and to the task's allow list. The name server is where the question is
  asked and often belongs to a DNS provider under another name: it is held to
  the block rules and the local-address guard, not to the allow list. The
  connection is paced and uses the same egress as `auth_check`; the recording
  proxy passes it as a tunnel, so a transfer is not in the traffic store.
- **`tls_handshake`.** The address goes through the scope gate. The
  connection does not pass the recording proxy, which would answer the
  handshake in the target's place with its own certificate and versions. It
  leaves through the operator's egress without the recording: the local
  forwarder when a global proxy or a proxy pool is configured, and a guarded
  direct connection otherwise.
- **`cloud_api_assert`.** The endpoint is not a target host but one of a fixed,
  built-in set of provider endpoints, so the task's allow list is not asked
  about it; the agent never names it, which is what keeps the verifier from
  being steered elsewhere. Like the name server of a zone transfer it is held
  to the rest of the gate before each of the three requests: nothing is sent
  once the task was paused or stopped, or to an endpoint a block rule of the
  operator names, and the verdict is then `unverifiable` with `out_of_scope`.
  The connection is paced and, like that of `tls_handshake`, does not pass the
  recording proxy: the proxy would answer the handshake in the provider's place
  with its own certificate, which the oracle refuses, and a request that did
  pass it would be stored in the task's traffic with the secret in it. It
  leaves through the operator's egress without the recording: the local
  forwarder when a global proxy or a proxy pool is configured, a guarded direct
  connection otherwise, and the provider's certificate is checked against the
  system's roots. A hop (`docs/hop-egress.md`) carries it only when the
  hop's own scope holds the provider's endpoint, which a scope written for the
  client's hosts does not. The oracle runs only when the global setting
  `allow_cloud_credential_checks` is on, because it carries the recovered
  secret to a third party.

## 9. Consumers

Built in phase 1:

| Consumer | What it does |
| --- | --- |
| `report_finding` | Accepts `claim`, stores it with the finding, waits for the verdict, returns `proof`. |
| `submit_proof` | Replaces the claim of a finding of the same task. Bound by default to the worker, the planner and the main agent. Refused for a proven finding and after three claims. |
| `list_findings` | Adds `proof_state` and `proof_reason`. |
| Overview | Adds `findings_proof` (count per state) and `proof` on each entry of `finding_list`. `findings_total` is unchanged. |
| Agent guidance | A code-owned block appended after tool resolution (`findingProofTools`), so it reaches existing installs whose prompts were edited. |
| HTTP API | `GET /api/exploration/findings/{id}/proof`, `POST /api/exploration/findings/{id}/proof/verify`; `proof_state`, `proof_level`, `proof_reason` on every finding. |
| Console | A proof badge and a panel on the finding page with the claim, the verdict, its assumptions and every step; "Verify now"; a switch in the settings. |

Built in phase 2. Everything in this table applies only to a task that
enforces proof, except the last four rows:

| Consumer | What it does |
| --- | --- |
| `report_finding`, `submit_proof` | The result carries `proof.counts`, and says what would make the finding count. |
| Overview | `findings_total` counts established findings; `findings_not_counted` is the rest; `proof_policy` explains the rule; each entry of `finding_list` has `counts`. |
| `list_findings` | Adds `counts`. |
| `prove_goal` | Refuses a finding that is not established, with the reason and the way forward. For a goal that names a `vulnclass` it also refuses a fact as evidence. |
| `goal_met` | Refused while a goal that names a `vulnclass` is not met. |
| Planner triggers | The `finding` trigger carries the verdict. A new kind, `proof`, wakes the planner when a verdict arrives outside the reporting call or the operator accepts or dismisses a finding. |
| Report writer | Not started for a finding that is a candidate or refuted. Started by the verdict `proven` or `unverifiable`, or by the operator's acceptance, with a message of the same shape as the scheduler's. Agents triggered by the `report_finding` call and by a new finding are held and released separately. |
| Notifications | The announcement of a finding with a claim waits for the verdict and is sent with it ("(proven)" or "(not verified)" in the title, `proof_state` in the webhook body). A refuted finding is not announced until someone accepts it. A finding without a claim is announced at once as not verified. |
| Exports | Markdown and the ZIP carry a `Proof` line; a finding that is not established opens with a notice written by code; refuted findings leave the body and the counts and are listed in an appendix. CSV gains `Proof state`, `Proof level` and `Proof gate`. The task report lists confirmed findings, candidates and refuted candidates apart. |
| Operator triage | Setting the status to `confirmed`, `resolved` or `risk_accepted` establishes a finding and releases what was held; `false_positive`, `ignored` or `duplicate` takes it out of the count. The planner hears of both. |
| HTTP API | `GET` and `PUT /api/tasks/{id}/proof-options`; `proof_mode` on task creation; `enforced`, `gate` and `required_level` in the proof of a finding; `proof` as a filter on every findings list, export and bulk action. |
| Retest (any mode) | `get_finding_retest_context` says whether the finding has a claim the server can check. `run_finding_oracle` replays it, optionally with freshly recorded requests in place of the stored ones. A replacement has to be the same request sent again, to the same origin with the same method; what is injected and how it is judged cannot be changed. The run decides for the retest only and never changes the finding. `record_finding_retest_result` then accepts `fixed` only after a run that did not reproduce, and only `reproduced` after a run that did. |
| Console (any mode) | A proof filter on the findings list; "Enforce proof in new tasks" in the settings; a proof policy card on the task overview; on the finding page, whether the finding counts and what level it needs. |
| Switching off | Setting a task back to `annotate`, or the platform to `off`, releases every held report and announcement. |

## 10. Modes and rollout

The global setting `finding_proof_mode` has three values:

- `off`: claims are ignored, `submit_proof` and the `claim` parameter are not
  offered to agents, nothing is verified and no task enforces anything. Stored
  verdicts stay as they are.
- `annotate`: claims are verified and shown; nothing is gated. The default.
- `enforce`: as `annotate`, and every task created from now on enforces proof.

`annotate` and `enforce` are the mode a new task starts with. Each task keeps
its own policy, so changing the setting never changes the rules of a task that
is already running; the task's overview page changes them, at once.

| Option of a task | Effect |
| --- | --- |
| `mode` | `enforce`: only an established finding counts (section 3). |
| `require_oob` | A critical finding in a callback-capable class needs level 3. A replay is then not enough for, say, a critical command injection: it needs a callback. Off by default; the required level is otherwise 2. |
| `replay_delete` | The verifier may replay a DELETE whose claim declares it safe. Off by default. Works in either mode. |

A separate global setting, `allow_cloud_credential_checks`, turns `cloud_api_assert`
on. It is off by default, and off it makes every cloud claim `unverifiable`: the
oracle would carry a recovered secret to a cloud provider's endpoint, which no task
scope lists, so the operator consents to it once for the deployment. It is the
third switch of the finding verification card on the console's settings page
(**Check recovered cloud credentials at the provider**), and a boolean of
`PUT /api/settings`; it is read at every verification, so it holds from the next
cloud claim on. An agent that gets `cloud_check_not_enabled`, `cloud_check_unavailable`
or `cloud_partition_not_supported` is told not to send the claim again: nothing
in the claim is wrong, and a finding accepts only a few claims.

| Phase | Contents | Done when |
| --- | --- | --- |
| 1 (built) | `verify/` with seven oracles; schema; verification inside the tool call; `submit_proof`; `annotate` mode; API and the panel. | Each oracle passes its true-positive test and every false-positive test in section 11. |
| 2 (built) | `enforce` mode and its gates; `browser_exec`; `auth_check`; oracle-backed retest; per-task options for DELETE and out-of-band proof. | A task whose only finding is refuted cannot complete a goal that requires a finding (`agent.TestEnforcedTaskCannotCloseAGoalWithARefutedFinding`). |
| Surface oracles (built) | `cors_grant`, `schema_introspection`, `bucket_listing`, `zone_transfer` and `tls_handshake`, for the checks of `surface_check`. | Each passes its true-positive test and the false-positive tests in section 11, and a claim a check produces is proven through a listening recording proxy (`server/probe_test.go`). |
| `cloud_api_assert` (built) | Authenticates a recovered AWS, Azure or GCP credential at the provider, behind the global `allow_cloud_credential_checks`. | Passes its true-positive test per provider and the false-positive tests in section 11, against in-process provider stand-ins that verify the request's signature. |
| 3 | Scheduled re-verification; an evaluation runner that scores a task by proven findings against an expected list. | The runner reports proven, refuted and unverifiable counts and tokens per proven finding for a lab target. |

## 11. Tests

Each oracle has an `httptest` target that is vulnerable and several that are
not (`verify/oracles_test.go`). The second group is the point:

| Oracle | Must not be proven |
| --- | --- |
| `computed_marker` | An endpoint that echoes the payload unevaluated; a page that always shows the agent's own result. |
| `boolean_differential` | An endpoint that echoes input into the page, in each escaped form; a search that returns nothing for both variants; a filter that blocks only the tautology; a page that changes on every request. |
| `timing_differential` | An endpoint with random latency between 0 and 8 s, over 20000 simulated runs; an endpoint that is always slow; an endpoint that is slow for any non-zero value. |
| `content_match` | A page whose normal response contains the text; a page that shows it for every value except the agent's control; a recorded response without the resource; a file that was there once and is gone. |
| `identity_diff` | A public object; B receiving its own, different object; B being denied; one session with an unrelated cookie changed; identical credentials; a request without credentials; two empty responses; two different endpoints. |
| `oast_callback` | No callback; a callback the platform made itself; a callback for another token; a URL fetcher reported as command injection; no listener. |
| `redirect_target` | A redirect to a fixed host; a same-site redirect that carries the address in its query; a page that only links to it; the address as user info or as a subdomain label of the site's own host. |
| `browser_exec` | A page that returns the payload as text; a call from a frame in another origin or from a sandboxed frame; a stored payload shown as text; a store request not declared safe to repeat; a view that is not a GET; a page out of scope or one that leads off the target; no browser. |
| `auth_check` | A wrong password, for each service; a service that accepts any password; Redis without a password; an address outside scope; a service that is down; an HTTP page that never checks the header; a request without Basic credentials. |
| `cors_grant` | A reflected origin without the credentials header; a wildcard; a fixed allow list; no CORS headers; a target that grants only the origin that was recorded; a payload outside the `Origin` header; an origin inside the target's own domain; a session that expired. |
| `schema_introspection` | Introspection switched off; a schema file served as it is; a type list without the introspection types; an answer that is not JSON. |
| `bucket_listing` | A bucket that refuses; one that lists only for its owner; a file that looks like a listing; a listing document under an error status; a page that repeats the prefix; a prefix repeated deeper in the document. |
| `zone_transfer` | A server that refuses, hangs up, answers with the SOA record alone or with nothing; a server that hands out any name; a zone outside scope; a server that is down. |
| `tls_handshake` | A service that refuses the version; TLS 1.1 where only 1.0 is on; a service that does not speak TLS; an address outside scope; a service that is down. |
| `cloud_api_assert` | A wrong secret, for each provider (AWS, Azure, GCP); an endpoint that authenticates a minted secret too; a live credential whose principal is not the claimed one, or is a word of the line that is shown, or a field of the key file the provider never saw; an answer that says nothing about the secret (a clock complaint, a denied call, an unknown tenant, a redirect, which is not followed); a key of another AWS partition; a gate that refuses before a request or between two; a recording proxy that answers TLS itself, which the connection goes around; the oracle with cloud checks off; no egress. The signer is held to the signatures botocore computes for the same request. |

Also covered: `inject.find` with zero matches, two matches, a match in a
header and in a multipart body; a substitution that tries to reach the `Host`
header; the byte-exact request target; the scope gate, the method policy, the
DELETE rule and the request budget; a missing exchange and an expired session
(`verify/verify_test.go`). The store's lifecycle, the replaced-claim rule and
crash recovery are in `db/finding_proofs_test.go`. The runner is tested end to
end against a local target, including the task allow list, the local-address
guard, evidence binding, the claim limit, a task paused in the middle of a
run, a paused task after a restart and the tool schema upgrade
(`server/finding_verify_test.go`).

The five surface oracles are in `verify/oracles_surface_test.go`, against
`httptest` targets, an in-process name server and TLS services limited to
chosen versions. `probe/probe_test.go` hands every claim a check produces to
the real verifier, and `server/probe_test.go` sends a check through a
listening recording proxy, reads the exchange back from the traffic store and
has the verifier prove the claim.

Phase 2. `auth_check` runs against in-process SSH, FTP, Redis, PostgreSQL, LDAP
and SMB servers, and `browser_exec` against a stand-in browser
(`verify/oracles_service_test.go`). The gates on goals, the planner's counts
and the trigger text are in `agent/finding_proof_test.go`; the policy at task
creation, the rule for "established", report holds per trigger kind, held
announcements and retest runs in `db/task_proof_test.go`; hold and release
through a verdict, the operator's triage and a change of mode, the options
API, the retest verdict rule and the proxy that keeps a visit on its target in
`server/finding_proof_gates_test.go`; the export notices and the appendix in
`report/proof_test.go`. The gates file also covers the block rules on what a
page loads, and a retest that offers a recording of another endpoint in place
of the claim's request.

`server/finding_verify_browser_test.go` drives real Chromium: payloads in the
query, a POST body, behind a session cookie and in the fragment; an escaped
payload; requests to another host; a frame from another origin; a paused task;
and one claim end to end. It needs node, the Playwright module and Chromium,
so it runs only with `ARTEX_TEST_BROWSER=1` and is skipped otherwise.

The claims an agent is taught to write are checked as well: every claim shown in a
playbook skill passes `ParseClaim` and `Validate`, every class in the table of
section 6.2 is named by a playbook and every oracle has an example
(`internal/skillcheck`, `docs/playbook-skills.md`).

## 12. Known limits

- **An emulation of a vulnerable application** passes `computed_marker` and
  `content_match`. The decoy control (section 4) catches an emulator that
  answers a payload wherever it sits, and only for a safe method with the
  payload in the query string; it records what it saw and leaves the verdict.
- **A feature that evaluates input by design** (a calculator, a template
  preview) passes `computed_marker`. The behaviour is real but may be
  intended. Reviewer judgement.
- **Two sessions of one user, and co-owned objects,** pass `identity_diff`.
  Both are recorded as assumptions on the verdict.
- **A page that serves the content by design** for that parameter value
  passes `content_match`. Recorded as an assumption.
- **Expired sessions** make an authenticated claim `unverifiable` on a later
  re-run. The earlier verdict is kept.
- **Timing** is statistical. The false-positive rate above is for one model of
  noise; a target whose latency happens to track the request order could pass.
- **Non-HTTP findings** (raw TCP, most post-exploitation) and anything that
  cannot be repeated safely have no oracle. They stay `asserted`.
- **Callback reachability.** The listener binds loopback only; level 3 needs
  the operator's tunnel or port-forward, and there is no DNS listener for a
  target that blocks outbound HTTP.
- **The self-callback check** only sees egress that goes through the recording
  proxy.
- **Recorded responses** are stored as they came off the wire. The runner
  decodes gzip and deflate; a response in another content coding is not
  checked against the predicate and the replay decides alone.
- **Scope.** The verifier checks scope in code for its own requests. Worker
  traffic is still bounded by the prompt, the approval rules and filtering
  outside the container.
- **Archives** do not carry claims, verification history or the task's proof
  policy.
- **A goal without a `vulnclass`** can still be closed with a fact, and
  `goal_met` is only refused while a goal with a `vulnclass` is open. A task
  whose goals are free text ("find an injection") is gated through the
  planner's count and `prove_goal` on findings, not on its goals.
- **`browser_exec` checks payloads that run on load.** No click, hover or
  second navigation. It needs the browser in the image; a bare binary reports
  `browser_unavailable`.
- **The verifier's Chromium runs without its sandbox,** as the agents' own
  browser in the image does, because the container runs as root. It loads
  pages of the target, so the container boundary is what contains a page that
  attacks the renderer. Its profile and cache live in a directory that is
  deleted after the visit.
- **Block rules on a path, over HTTPS.** The proxy in front of the verifier's
  browser reads the URL of a plain HTTP request and only the host and port of
  a TLS tunnel. A block rule that names a path therefore stops the page under
  test and any replay, and stops what a page loads over HTTP, but not a
  script or image the page loads from that path of its own host over HTTPS. A
  rule on the host or address holds in both cases.
- **`auth_check` sends one login with a wrong password,** and covers SSH, FTP,
  PostgreSQL, Redis, HTTP Basic, an LDAP simple bind and an SMB session setup
  with NTLM only. SSH host keys and LDAPS certificates are not checked, LDAPS
  is spoken on port 636 only, and Kerberos has no oracle.
- **`cors_grant` proves the grant, not the damage.** It shows that a foreign
  page may read the response with the user's credentials. What that response
  holds, and whether the session cookie's `SameSite` attribute lets a browser
  attach it, is for the finding's text.
- **`zone_transfer` and `tls_handshake` leave no exchange in the traffic
  store.** Their evidence is the verification record: the trials, the record
  counts by type, the negotiated version and cipher suite.
- **`tls_handshake` covers TLS 1.0 and 1.1 only.** A certificate problem, a
  weak cipher suite and SSL 3.0 are reported without a claim.
- **A refuted finding in an enforcing task is not announced** and gets no
  report until someone accepts it or a corrected claim is proven. It is on the
  findings page with its state the whole time.
- **Holds read the task's policy when the finding is reported.** A finding
  reported while its task was `annotate` is not held when the task is switched
  to `enforce` later; the planner's count and the goal gates apply at once.

## 13. Decisions taken

1. **Default mode.** `annotate`. `enforce` applies to tasks created after it is
   switched on; a running task changes only when its own policy is changed.
2. **Non-idempotent replays.** `replay_safe` is required in the claim. DELETE
   also needs the task's `replay_delete` option.
3. **Refuted candidates in exports.** Excluded from the report body and the
   counts and listed in an appendix, so the reviewer sees what was tried.
4. **Required level.** 2. A task can require 3 for critical findings in
   callback-capable classes (`require_oob`).

Where the build differs from the first draft:

- **Node state is not used as the gate.** The draft wrote the exploration node
  as `candidate` in `enforce` mode. Every gate reads the finding's proof state
  and triage status instead, so the node, the graph and the agents that read
  it behave the same in both modes.
- **The operator's acceptance counts.** The draft counted `proven` only. Most
  classes have no oracle, and a task that enforces proof would otherwise have
  no way to credit a finding the operator checked by hand.
- **No `finding_proven` event.** The announcement of the new finding is held
  and sent once with its verdict, instead of two events per finding.
- **The policy is per task,** in its own table, not a single global mode.
- **`browser_exec` is level 2,** not 3. The browser is the verifier's own and
  the function name is fresh, which is a replay with fresh values; level 3 is
  kept for a callback that reaches the listener from the target's side.
- **`auth_check` logs in from Go,** not through an installed client, and its
  control is a wrong password for the same account, not a random user. The
  claim carries the credential itself, not a reference to a stored one.
- **Retest.** The oracle does not replace the retest agent. The agent still
  re-establishes the session and records the verdict; the oracle's run binds
  which verdict it may record.
