---
name: cloud-infra-security
description: "Test a cloud account and its hosts: inventory, least privilege, IAM and host privilege escalation. Use when a cloud account is in scope."
---

# Cloud and Infrastructure Security

Authorized-testing only. Work strictly inside the engagement scope: the accounts,
subscriptions, projects, regions and hosts named in the target gate. The platform
intercept approvals and the egress proxy are authoritative; an authorization denial
is final and is never worked around with another spelling, an account alias, a proxy,
a different region endpoint or a second entry point. Any change to cloud or
control-plane state (creating keys, roles, resources, or modifying policy) needs
explicit authorization and a cleanup ledger that records every mutation and its
reversal.

## Phase 1 - Inventory (facts first)

Map before you touch. Record every account, subscription, project, region, role,
service principal and OAuth scope you confirm as a fact with record_fact, and push
discovered hosts, endpoints and storage names through insert_assets so later phases
and other skills can reach them.

- Identity: who are the provided credentials?
  - `command -v aws && aws sts get-caller-identity`
  - `command -v az && az account show` and `az account list -o table`
  - `command -v gcloud && gcloud auth list` and `gcloud config list`
- Reachable surface: resolve and probe the documented endpoints.
  - `dig +short <name>` / `nslookup <name>`, `httpx -silent -title -status-code -tech-detect -u https://<host>`
  - `nmap -sS -Pn -p- --max-rate 1000 <host>` then targeted `-sV` on open ports (scope-permitting)
- Storage and services: list what the identity can see.
  - `aws s3 ls`, `aws ec2 describe-instances`, `aws iam list-roles` (scope and rate permitting)
  - `az storage account list -o table`, `az resource list -o table`
  - `gcloud storage buckets list`, `gcloud compute instances list`
- Record accounts/regions/roles/scopes as facts. Note EOL or outdated service
  versions for Phase 2 CVE triage.

## Phase 2 - Outside-in least privilege

Test from least trust to most. Do not assume a permission you have not exercised.

1. Public storage and anonymous access. Check buckets and containers for
   unauthenticated listing or object read. This is a provable class: drive it through
   surface_check / playbook-exposed-surface to end in a bucket-listing claim rather
   than asserting exposure yourself. Record the exact unauthenticated request and the
   object names returned.
2. Metadata services as SSRF targets. Where an in-scope application fetches
   attacker-influenced URLs, test reachability of the instance metadata endpoints:
   - AWS/generic: `http://169.254.169.254/latest/meta-data/` (and IMDSv2 token flow)
   - Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` (Metadata: true header)
   - GCP: `http://metadata.google.internal/computeMetadata/v1/` (Metadata-Flavor: Google header)
   SSRF reaching a metadata endpoint is provable: hand it to playbook-ssrf-xxe and end
   in its claim (oast_callback / content_match). Do not transcribe or exfiltrate live
   role credentials into a report; prove reachability and stop.
3. Authenticated IAM paths. With the provided identity, enumerate what it can assume
   or escalate to: over-broad policies, wildcard actions, PassRole and assume-role
   chains, privilege-granting APIs. Confirm a path by using it (e.g. actually assuming
   a role you were not meant to reach), not by reading a policy document that merely
   implies it.

## Cloud IAM escalation primitives (confirm by using)

These are the control-plane paths that turn a foothold identity into a stronger one.
Each is a privilege you must exercise to claim, never infer from a policy. Creating a
role, key, policy version or resource is a mutation: it needs explicit authorization
and a ledger entry with its reversal. None of these has a server-side oracle - the
proof is the recorded API call and the stronger context you reached (the role you
assumed, the token you minted, the command that ran as the higher principal).

A standalone credential you recover is different from a privilege path: its validity is
provable on its own. When you find an access key, a service-principal secret or a
service-account key file (not the identity you were handed), prove it is live and whose
it is via playbook-cloud-credentials before building on it.

- AWS:
  - `iam:PassRole` into a service you can invoke (Lambda, EC2, Glue, CloudFormation,
    SageMaker) - pass a more-privileged role to compute you control, then run as it.
  - `sts:AssumeRole` chains where a trust policy is too broad; confirm with
    `aws sts assume-role` and use the returned credentials.
  - Policy self-grant: `iam:CreatePolicyVersion` / `SetDefaultPolicyVersion`,
    `iam:AttachUserPolicy` / `PutUserPolicy`, `iam:AddUserToGroup`.
  - Credential graft: `iam:CreateAccessKey` or `UpdateLoginProfile` on another
    principal; `iam:UpdateAssumeRolePolicy` to make a role assumable by you.
  - Run on existing compute: `ssm:SendCommand` / `ec2-instance-connect` to an instance
    whose role you want.
- Azure:
  - Managed identity: from a resource you control (VM, Function, Automation), request a
    token for its identity and use its role; `az vm run-command invoke` to execute on a
    VM whose identity is privileged.
  - Role assignment: Owner or User Access Administrator on a subscription, resource
    group or resource lets you grant yourself more; confirm by making and using the
    assignment.
  - Service principal credential addition (add a secret/cert to an app you can edit),
    Automation runbooks, and Key Vault access-policy or RBAC grants to reach secrets.
- GCP:
  - Service-account impersonation: `iam.serviceAccounts.getAccessToken` /
    `actAs` / `signJwt`; confirm with
    `gcloud ... --impersonate-service-account=<sa>` and use the token.
  - `setIamPolicy` on a project, SA or resource to self-grant; deploy a Function, Cloud
    Run service or VM that runs as a privileged SA; add an SSH key via instance or
    project metadata (OS Login / metadata) to land on a VM.

Record each confirmed primitive as a fact with the exact call and its result, and keep
the cleanup ledger current for every mutation.

## Phase 3 - Host privilege escalation

On an in-scope host where you already have a foothold, validate escalation with a
confirming action, never a version banner alone.

- Linux:
  - `sudo -n -l` for exploitable sudo rules; test the specific command.
  - SUID/SGID: `find / -perm -4000 -type f 2>/dev/null` then confirm a known abuse.
  - Cron and writable paths: `ls -la /etc/cron*`, writable script or PATH entries.
  - Capabilities: `command -v getcap && getcap -r / 2>/dev/null`.
  - Confirm by obtaining the higher-privileged context (e.g. read a root-only file,
    spawn a shell as the target principal).
- Windows:
  - Unquoted service paths, weak service ACLs, modifiable service binaries.
  - Token privileges (SeImpersonate, SeBackup, etc.) and scheduled tasks.
  - Confirm by executing in the target context, not by listing the privilege.
- Outdated or EOL services discovered on the host map to cve_lookup (product+version
  to CVE/EPSS/KEV); a reachable, confirmed vulnerable service goes through
  playbook-known-cve and ends in its claim.

## What is not this

- A permission you could infer from a policy is not a finding. A privilege you
  actually exercised is. Report the action you took and its result.
- "The metadata endpoint probably works" is not SSRF. A request that reached it and
  returned metadata is.
- Listing a SUID binary is not privesc. Using it to gain the higher context is.
- Reading bucket ACLs is not exposure. An unauthenticated listing is, and that one is
  provable via playbook-exposed-surface.

## Reporting and verification

Report every finding through the finding workflow (record_fact, then report_finding)
with verbatim evidence - the exact commands, requests and responses - and bind
captured traffic where HTTP was involved. IAM privilege escalation and host privilege
escalation have no server-side oracle in this build, so state plainly in the finding
that verification is not possible here: the proof is the recorded commands and the
confirming action you took (the role you assumed, the root file you read, the shell
you spawned), not a verifier claim. Do not fabricate a claim for a class the verifier
does not cover. Where a sub-finding falls into
a provable class, hand it to that path and end in its claim instead: public
bucket/CORS/redirect/GraphQL/zone-transfer/TLS via playbook-exposed-surface, SSRF to a
metadata endpoint via playbook-ssrf-xxe, a known CVE on an EOL service via
playbook-known-cve, a recovered cloud credential (an access key, a service-principal
secret, a service-account key file) via playbook-cloud-credentials, and exposed secrets
via secret_scan.
