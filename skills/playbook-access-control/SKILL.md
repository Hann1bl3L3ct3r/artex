---
name: playbook-access-control
description: Test authorization with two identities - object references (IDOR, BOLA), function-level access, mass assignment, forced browsing and token tampering - and prove a cross-user read with an identity_diff claim. Use when an endpoint returns or changes data that belongs to a user, a tenant or a role.
---

# Access control

Claim classes: `bola`, `idor`, `broken_access_control`. The work is done when one identity read what belongs to another, both requests are in the traffic store, and the claim at the end of this playbook is filed.

## What you need

Two identities you may use: two users of the same role for the horizontal test, a low and a high role for the vertical one. Read the credentials the operator supplied with list_credentials, where you have it. Register accounts yourself only when the task's constraints allow it. With one identity you can still test forced browsing and token tampering, but not the claim below.

## Method

1. **Map it.** From the traffic store and the application's scripts, list the endpoints that take an object reference (a number, a UUID, a slug, a file name, an e-mail address) in the path, the query, the body or a header, and the functions that only some roles see. The api-recon skill produces this list for a single-page application.
2. **Horizontal.** As user A, read an object of A. As user B, request the same object by the same reference. Both through the recording proxy. Compare the two recorded exchanges with diff_identity (baseline_id is A's, comparison_id is B's): `shared` and `candidate_bola` are leads, `enforced` is the control working.
3. **Vertical.** As the low role, call what the high role calls: administrative routes named in scripts and API documentation, the same path with another method, an older API version (`/v1/` beside `/v2/`), GraphQL mutations the interface never offers you.
4. **Ways around a check that exists.**
   - The reference: the next number, an ID leaked by a list or a search, the ID wrapped in an array (`{"id":[123]}`), the parameter twice (`id=mine&id=theirs`), your ID in the path and theirs in the body.
   - The route: a trailing slash, `.json`, a change of letter case, `//admin`, `/admin/..;/`, `X-Original-URL` or `X-Rewrite-URL` naming the blocked path, `X-HTTP-Method-Override`.
   - The format: JSON in place of a form and the reverse.
5. **Mass assignment.** Add fields the form does not offer to an update of your own account (`role`, `is_admin`, `owner_id`, `verified`, `plan`), read the account back, and put it back the way it was.
6. **Without a session.** Repeat the interesting requests with the cookie and the token removed. An answer there is missing authentication, a different and usually more serious finding than a cross-user read.
7. **Tokens.** Read a JSON Web Token with jwt_token (inspect), where you have it. Then, on your own session only: forge with mode none, try crack for a weak HMAC secret, change `sub` or `role` and sign again with a secret you recovered, set header fields such as `kid`. Send each forged token once and compare with the answer to your real one.
8. **Writes.** Test a change or a deletion of another user's object only against your own second account. Never against a real user's data.

## What is not this bug

- An object that needs no session at all is public. It may still be a finding, but it is not a cross-user read.
- Two sessions of the same user that see the same object prove nothing.
- An object both identities legitimately share (a team document, a public profile) is the application working.
- The same status with a different body is a lead; read both bodies before you conclude.

## Proof

Both requests must be in the traffic store: A reading its own object, and B asking for the same one. Find them with traffic_search and read them with traffic_get.

```json
{
  "class": "bola",
  "oracle": "identity_diff",
  "owner_traffic_id": "ID_OF_A_READING_ITS_OWN_OBJECT",
  "other_traffic_id": "ID_OF_B_READING_THE_SAME_OBJECT"
}
```

- The server sends both requests again and two controls of its own. The proof stands when all of this holds: both carry credentials and the credentials differ; B's answer is A's object; the same request without credentials does not return it; a request with only the credential parts A and B have in common does not return it either.
- There is no `inject` and no `proof_traffic_id` in this claim. For the vertical case the owner is the high role and the other is the low role, on the same request.
- Pick `bola` for an API object, `idor` for a reference in a page or a download, `broken_access_control` for a function or a role.
- The verdict records two assumptions a reviewer will read: the two sessions belong to different users, and the object is not shared between them. Make sure both are true. A forged or tampered token is not a second user: do not offer it as the other identity.
- No claim exists for missing authentication, an accepted forged token, mass assignment or a cross-user write. Report those without one: the traffic IDs of the control and of the bypass as traffic_refs, and in the evidence what changed.
- A recorded request that is not GET, HEAD or OPTIONS is replayed only with `replay_safe`: true. Set it only when sending the request a few more times does no damage.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
