# Proof-carrying findings

Status: phase 1 is implemented and runs in `annotate` mode: claims are verified
and the verdict is shown, and nothing is gated on it. Phases 2 and 3 (section
10) are design only. Sections marked "phase 2" describe work that does not
exist yet.

## 1. Goal

A finding counts as proven only after code that is not an LLM has reproduced it.
The agent proposes a claim and says how it can be checked; a verifier in the
server runs the check with values the agent has never seen, and stores the
result.

In phase 1 the result is recorded and shown: to the agent in the tool result,
to the planner in the overview and `list_findings`, and to the operator on the
finding page. In phase 2 the planner, goal completion, the report writer and
notifications read that result instead of the agent's assertion.

Non-goals: durable access state across intents (shells, sessions, pivots),
source-aware testing, network-level scope enforcement. Each is a separate piece
of work.

## 2. Where it sits

| Part | Where |
| --- | --- |
| Oracles, claim parsing, request mutation. No server dependencies. | `verify/` |
| Claims, verification jobs, proof state of a finding. | `db/finding_proofs.go`, `db/schema.sql` |
| Runner: scope gate, pacing, traffic and callback adapters, evidence. | `server/finding_verify.go` |
| HTTP API and the one-time tool schema upgrade. | `server/finding_proof_api.go` |
| `claim` on `report_finding`, the `submit_proof` tool, agent guidance. | `agent/finding_proof.go`, `agent/tools.go` |
| Storing an exchange the server sent itself as evidence. | `evidence.Store.BindDirect` |
| Proof panel, badge and the settings switch. | `web/src/components/finding-proof-panel.tsx` |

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
| 2 | replayed | The verifier reproduced the behaviour with fresh values. |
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
exploration node, which stays `confirmed` in phase 1.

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

  The primes stop at 46337 so that their product fits signed 32-bit
  arithmetic; several expression languages evaluate integers that way and
  would otherwise wrap. Every rendered value needs no encoding in a URL, JSON
  or XML context, so the agent's on-wire encoding of the rest of the template
  is preserved.
- Unknown fields are rejected, so a misspelt field is reported instead of
  ignored. A claim sent as a JSON string that holds the object is accepted.
- `replay_safe` must be true for any method other than GET, HEAD or OPTIONS.
  See section 8.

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
| `path_traversal`, `lfi`, `file_read` | `content_match` |
| `open_redirect` | `redirect_target` |
| `bola`, `idor`, `broken_access_control` | `identity_diff` |
| `xss_reflected`, `xss_stored`, `xss_dom` | `browser_exec` (phase 2) |
| `default_credentials`, `weak_credentials`, `credential_reuse` | `auth_check` (phase 2) |

A class whose only oracle is not built yet ends `unverifiable` with reason
`oracle_not_implemented`. A finding of any other kind is reported without a
claim.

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
- For every other class the claim is execution, and a URL fetcher would
  produce the same callback. The template must therefore also contain `${A}`
  and `${B}`, and the callback must carry their product in its path, host or
  body. A bare callback is `refuted` with reason `callback_without_marker`.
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
or `Refresh` header points at exactly the host the verifier rendered.
Backslashes are read as slashes, as browsers do.

**`browser_exec`** (level 3, phase 2). The payload template calls a function
named with a nonce. A pinned script drives the bundled Chromium under
`toolguard.Run`, exposes that function, and reports whether it was called and
from which origin. Proven when the call came from a document in the target's
origin.

**`auth_check`** (level 2, phase 2). Fields: protocol, host, and a reference
to a stored credential. The verifier builds a fixed argument vector for the
installed client, makes one attempt, and parses the result in code. A second
attempt uses a random username. Proven when the real attempt succeeds and the
random one fails; the control catches guest and null-session mapping.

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

The claim row and its pending job are inserted inside `RecordFindingTx`, so a
claim never exists without a job that will decide it. At start
`RecoverFindingVerifications` puts `running` jobs back to `pending`, and the
server then drains the queue. Retests take the other route:
`RecoverFindingRetests` marks an interrupted retest stopped, because an LLM
session cannot be picked up again. An oracle run keeps no state between
requests and can start over. A recovered job only sends requests while its
task is neither paused nor finished; otherwise it ends `unverifiable` with
reason `task_not_running` and the operator can run it by hand.

The exchanges of a proven run are stored as evidence snapshots bound to the
finding with role `verification`, through `evidence.Store.BindDirect`. They
are what the verdict rests on and must outlive the traffic store. The
exchanges of a run that did not prove anything stay in the traffic store only;
its trials are kept on the job.

A task archive carries the three finding columns. It does not carry claims or
verification history; a restored finding that was `candidate` comes back as
`asserted`.

## 8. Safety of replays

The verifier sends real requests to a client's system. Every request passes
these checks before it leaves:

1. **Method.** GET, HEAD and OPTIONS replay freely. Any other method needs
   `replay_safe: true` in the claim and gets the smaller trial count. DELETE is
   never replayed in phase 1.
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

Phase 2, not built:

| Consumer | Change |
| --- | --- |
| Finding write | Node state `candidate` instead of `confirmed` in `enforce` mode. |
| Overview | `findings_total` counts proven only; candidates are listed separately with state and reason. |
| `prove_goal` | A finding used as evidence must be `proven`. |
| Planner triggers | New kinds for a candidate and for a verdict that arrives in the background. |
| Report writer | Fires on the first `proven` or `unverifiable` verdict; a report for an unverifiable finding opens with a notice; refuted candidates go to an appendix. |
| Notifications | A `finding_proven` event; `finding_created` carries the proof state. |
| Retest | The retest agent re-establishes a session and an oracle gives the verdict. |
| Console | A proof filter on the findings list; the mode and the minimum level in the settings. |

## 10. Modes and rollout

One setting, `finding_proof_mode`:

- `off`: claims are ignored, `submit_proof` and the `claim` parameter are not
  offered to agents, nothing is verified. Stored verdicts stay as they are.
- `annotate`: claims are verified and shown; nothing is gated. The default.
- `enforce`: phase 2. The API refuses the value until it exists.

| Phase | Contents | Done when |
| --- | --- | --- |
| 1 (built) | `verify/` with seven oracles; schema; verification inside the tool call; `submit_proof`; `annotate` mode; API and the panel. | Each oracle passes its true-positive test and every false-positive test in section 11. |
| 2 | `enforce` mode and its gates; `browser_exec`; `auth_check`; deterministic retest; a per-task setting for DELETE. | A task whose only finding is refuted cannot complete a goal that requires a finding. |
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

## 12. Known limits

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
- **Archives** do not carry claims or verification history.

## 13. Decisions taken

1. **Default mode.** `annotate`. `enforce` follows in phase 2, for new tasks
   first.
2. **Non-idempotent replays.** `replay_safe` is required in the claim. DELETE
   is never replayed until a per-task setting exists.
3. **Refuted candidates in exports.** Phase 2: excluded from the report body
   and listed in an appendix, so the reviewer sees what was tried.
4. **Required level.** 2 globally. A per-task option to require 3 for critical
   classes where a callback is possible is left for phase 2.
