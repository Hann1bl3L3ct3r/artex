---
name: container-security
description: "Authorized container and image security review: scan images for vulnerabilities, SBOM, secrets and misconfiguration as data, verify findings against the running image, and assess escape conditions in a dedicated lab. Use when scope covers a container image, registry or runtime and you need a safe static-then-dynamic method."
---

# Container Security

Authorized-testing only. Stay inside the images, registries, clusters and hosts named
in the target gate. The platform intercept approvals and the egress proxy are
authoritative; an authorization denial is final and is never bypassed with a different
registry mirror, an image alias, a proxy or another entry point. Any change to cluster
or control-plane state (creating pods, exec into containers, modifying RBAC) needs
explicit authorization and a cleanup ledger recording each mutation and its reversal.

## Ground rules

- Obtain the image reference or archive from the engagement, not by guessing tags.
- Record the image digest (sha256) as a fact with record_fact before you analyze it, so
  every finding is pinned to an exact image, not a moving tag.
- NEVER run an untrusted image where your shell runs. In this build your shell is
  inside the ARTEX container itself, as root, next to the server and its data: there
  is no separate worker host. Work on an exported archive as data, unpacked into its
  own empty directory, and leave anything that starts a container from the image to
  the dedicated lab.

## Phase 1 - Static analysis (the image as data)

Load the image as data and inspect it without running it. Prefer analyzing an exported
archive (`docker save`/tarball) or an unpacked rootfs over a live container.

- Vulnerabilities and SBOM:
  - `command -v trivy && trivy image --input <image>.tar` (or `trivy image <ref>` in the
    worker) for OS and language package CVEs.
  - `command -v syft && syft <image>.tar -o spdx-json > sbom.json` to produce an SBOM.
  - `command -v grype && grype sbom:sbom.json` to match the SBOM against advisories.
  - If none are present, unpack layers (`tar xf`) and enumerate package manifests
    (`dpkg -l` style files, `*.lock`, `requirements.txt`, `package-lock.json`) with `rg`.
- Secrets in layers: run secret_scan over the unpacked filesystem and per-layer diffs
  (a secret deleted in a later layer still ships in the earlier one). Run decoy_check to
  flag planted canary or trap credentials so you do not report bait as a real secret.
- Misconfiguration: inspect the image config and history.
  - `command -v docker && docker history --no-trunc <ref>` and image inspect for USER
    root, exposed secrets in ENV, ADD of remote URLs, broad filesystem permissions.
  - Enumerate setuid binaries in the rootfs: `find <rootfs> -perm -4000 -type f`.

## Phase 2 - Verify before reporting

A scanner hit is a lead, not a finding. Confirm it against the actual running image and
confirm reachability.

- A suspected secret: confirm the file is present in the shipping layer and that the
  value is live/usable in context, not a placeholder or a decoy_check match.
- A vulnerable package: confirm the exact installed version in the running image and
  that the vulnerable code path is actually reachable and exposed (the package is loaded,
  the service listens, the entry point is used) - not merely present on disk.
- Record the verbatim evidence: the manifest line, the version string, the file path and
  the request/response that exercises it.

## Phase 3 - Escape assessment (dedicated lab only)

Run escape tests only in an isolated, single-tenant lab you are authorized to disrupt,
never against shared or production runtime. Demonstrate the capability without affecting
the host or other tenants.

- Exposed Docker socket: a container with `/var/run/docker.sock` mounted grants host
  control. Confirm by listing host containers from inside
  (`command -v docker && docker -H unix:///var/run/docker.sock ps`), then stop.
- Privileged container / excessive capabilities: check `CapEff`, `--privileged`,
  SYS_ADMIN, SYS_PTRACE. Demonstrate the specific capability (e.g. mount the host
  filesystem) without persisting changes.
- Dangerous host mounts: host path, /proc, or device mounts that cross the boundary.
- kubelet / dashboard exposure: an unauthenticated kubelet read API or exposed
  dashboard.
  - `command -v kubectl && kubectl auth can-i --list` to map what the service account
    can do; confirm a privilege by using it in the lab, not by reading RBAC.
- For every escape, the proof is the confirming action (host process listed, host file
  read) bounded to the lab, with the state restored per the cleanup ledger.

## What is not this

- A package present in the image is not a vulnerability; a reachable, exposed vulnerable
  version is.
- A capability in the container spec is not an escape; using it to cross the boundary is.
- A decoy credential is not a secret; confirm against decoy_check first.

## Reporting and verification

Report every finding through the finding workflow (record_fact, then report_finding)
with verbatim evidence - digests, manifest lines, commands and their output - and bind
captured traffic where HTTP was involved (registry or dashboard requests). Container
escape and runtime/image misconfiguration have no server-side oracle in this build, so
state plainly in the finding that verification is not possible here: the proof is the
recorded commands and the confirming action you took (the host container you listed, the
host file you read), not a verifier claim. Do not fabricate a claim for a class the
verifier does not cover. Where a sub-finding falls
into a provable class, hand it to that path and end in its claim instead: an image CVE on
a reachable package via cve_lookup plus playbook-known-cve, a confirmed shipped secret via
secret_scan, and an exposed public bucket, CORS, redirect, GraphQL, zone transfer or TLS
weakness on an adjacent endpoint via playbook-exposed-surface.
