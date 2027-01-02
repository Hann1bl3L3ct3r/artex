---
name: playbook-cloud-credentials
description: Prove a recovered cloud credential is live - AWS, Azure or GCP keys - by authenticating it at the provider with a cloud_api_assert claim. Use when you recover cloud keys, tokens or a service-account file.
---

# Exposed cloud credentials

Claim class: `exposed_cloud_credentials`. The work is done when a cloud credential you recovered authenticates as a real principal at the provider, you know whose it is, and the claim at the end of this playbook is filed.

## Where they turn up

- Files on a host you reached: `~/.aws/credentials`, a gcloud config, a service-account `.json`, an Azure profile, a Kubernetes secret, a `.env`, a CI config, a Terraform state file.
- A source tree or its history: a key committed and later removed, a build script, a container image layer.
- A response or a log that prints a key, a token in a URL, or an instance-metadata reply. The request that reaches metadata is a server-side request forgery finding of its own; see `playbook-ssrf-xxe`.
- Credentials the operator supplied (`list_credentials`) are given, not found. Use them to get in; do not report them.

## What to recover, by provider

- **AWS**: an access key - `access_key_id` and `secret_access_key`, plus `session_token` when it is a temporary credential.
- **Azure**: a service principal - `tenant_id`, `client_id` and `client_secret`.
- **GCP**: a service-account key file, whole. The verifier reads `client_email` and `private_key` from it and ignores the rest - the token endpoint above all, which is fixed and never taken from the file.

## Before you build on one

- A credential found on the target goes to `decoy_check` first. A planted key is bait, and a canary fires an alarm the moment it is used; do not authenticate one you were warned about.
- Record a real one with `insert_assets`, so other work uses it instead of searching again.
- Change nothing in the account. Do not create, delete or alter a resource; the proof only reads who the credential is.

## Proof

One recovered credential the server can authenticate itself:

```json
{
  "class": "exposed_cloud_credentials",
  "oracle": "cloud_api_assert",
  "provider": "aws",
  "credential": {
    "access_key_id": "AKIAIOSFODNN7EXAMPLE",
    "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  },
  "principal": "arn:aws:iam::123456789012:user/deploy"
}
```

- `provider` is `aws`, `azure` or `gcp`. `credential` holds the recovered secret material for that provider, in the shape above. `principal` is the identity the credential should prove to be - an AWS ARN, account or user id; an Azure app or object id; a GCP service-account email - checked against what the provider returns. Omit it to record whoever it turns out to be.
- The server authenticates the credential at the provider's own identity endpoint (AWS GetCallerIdentity, the Azure AD token endpoint, the Google token endpoint), then does it again with a secret it minted for the same principal. The proof stands when both of yours are accepted and the minted one is turned away.
- An endpoint that authenticates the minted secret too is refuted with `accepts_any_secret`: it is a mock, a replaying proxy or a stand-in, and proves nothing.
- The check reaches a third-party endpoint with the recovered secret, so an operator turns cloud checks on for the deployment first. Until then the finding is recorded unverified for review; report it anyway, with the evidence you have.

## What is not this bug

- An over-broad permission - a role that can do more than it should - has no oracle here. Confirm it by using it once against a throwaway resource, record the call and its result, and report it without a claim.
- A public storage bucket is `public_bucket_listing`; see `playbook-exposed-surface`. A server-side request to instance metadata is `ssrf`; see `playbook-ssrf-xxe`.
- A credential that is valid but reaches nothing is still a live credential: report it with the principal the verifier named.
- The secret in a claim is stored with the finding so the check can be repeated. Do not put it in the summary as well.

When the verdict is refuted or unverifiable, read `proof.reason`, correct the claim and send it with `submit_proof`. Do not report the finding a second time.
