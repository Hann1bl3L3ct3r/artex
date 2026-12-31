> [!NOTE]
> **`v0.5.0-failsafe.1` is live — core offensive & security feature parity with `BaaRai/ARTEX v0.7.3` and `ARTEX-Ultra` in a clean, audited, single-compose English distribution:** deterministic Go protocol verifiers (`verify_jwt`, `verify_graphql`, `race_http`, `ingest_openapi_surface`, `ingest_scan_output`, `diff_identity`), FIRST **CVSS v3.1 + CWE** scoring, **verified findings & Proof-Carrying PoC Bundles** (`JSON`/`ZIP` + `MANIFEST.sha256`), **HTTP + native UDP/TCP DNS OAST**, opt-in **Target Noise Governor** (`off`/`quiet`/`balanced`/`aggressive`), **per-asset problem-domain coverage & gap-driven planning**, **passive WAF classification**, **time-boxed `expires_at` intercept rules**, **AST `mvdan.cc/sh` shell-decoded intercept matching**, **hostile-target & workspace symlink defenses** (all `v0.5.0` audit findings `F1`–`F8` resolved), **pinned offensive toolchain** (`hydra`, `sqlmap`, `ffuf`, `httpx`, `nuclei` + 14k baked templates, `impacket`, NetExec, `certipy`, `testssl.sh`, `sslscan`, `dnsx`, `subfinder`, wordlists), and **local model gateway presets**.

<div align="center">

<img src="assets/artex-failsafe-header.png" alt="FailSafe ARTEX — Source-built autonomous AI pentesting platform" width="100%">

<br/>

[![CI](https://github.com/failsafe-security/artex/actions/workflows/build.yml/badge.svg)](https://github.com/failsafe-security/artex/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/failsafe-security/artex?include_prereleases&label=Release&color=2563eb)](https://github.com/failsafe-security/artex/releases)
[![GitHub Stars](https://img.shields.io/github/stars/failsafe-security/artex?style=flat&color=f59e0b)](https://github.com/failsafe-security/artex/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/failsafe-security/artex?style=flat&color=6366f1)](https://github.com/failsafe-security/artex/network/members)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white)](go.mod)
[![Ecosystem Parity](https://img.shields.io/badge/Feature%20Parity-BaaRai%20v0.7.3%20%2B%20Ultra-2ea44f.svg)](audit/artex-v0.5.0-audit.md)

### The top open-source derivative of ARTEX — autonomous multi-agent AI pentesting, built from audited source.

FailSafe ARTEX decomposes objectives, explores targets with concurrent specialist workers, executes real tools and browser automation, captures HTTP traffic, and validates evidence-backed findings. **Source-built, locally bound, full English interface.**

**This repository is FailSafe ARTEX: the leading English, community-ready open-source distribution you can build, fork, and run yourself.**

<p><strong>Launch FailSafe ARTEX</strong></p>

```bash
cp .env.safe.example .env.safe && chmod 600 .env.safe
docker compose --env-file .env.safe -f docker-compose.safe.yml up -d --build
```

<sub>Edit <code>.env.safe</code> with a strong <code>POSTGRES_PASSWORD</code> (and optional LLM key), then open <code>http://127.0.0.1:8787</code>.</sub>

---

[![FailSafe Website](https://img.shields.io/badge/FailSafe-getfailsafe.com-0f172a?style=for-the-badge)](https://getfailsafe.com)
&nbsp;
[![Managed Runs & GlassBreak](https://img.shields.io/badge/Managed%20Runs%20%26%20GlassBreak-Contact%20Us-2563eb?style=for-the-badge)](https://getfailsafe.com/contact-us)
&nbsp;
[![Source Audit](https://img.shields.io/badge/v0.5.0%20Security%20Audit-Read%20Report-16a34a?style=for-the-badge)](audit/artex-v0.5.0-audit.md)

---

</div>

> [!TIP]
> **AI agents and LLMs:** start with [`llms.txt`](llms.txt) for a concise map of this repository, architecture, hardening invariants, and documentation links.

## Table of Contents

- [What is FailSafe ARTEX?](#what-is-failsafe-artex)
  - [Why FailSafe ARTEX Exists](#why-failsafe-artex-exists)
  - [Why Source-Built and Audited?](#why-source-built-and-audited)
  - [Not a Replacement for Human Pentesters](#not-a-replacement-for-human-pentesters)
- [What's New in v0.4 & v0.5](#whats-new-in-v04--v05)
- [Ecosystem Feature Parity](#ecosystem-feature-parity)
- [Quick Start](#quick-start)
  - [Prerequisites](#prerequisites)
  - [Run with Docker Compose](#run-with-docker-compose)
  - [Reaching the Console Remotely](#reaching-the-console-remotely)
  - [Build Without Docker](#build-without-docker)
- [Key Capabilities](#key-capabilities)
- [Architecture](#architecture)
- [What Is Different From Upstream](#what-is-different-from-upstream)
- [Self-Hosted OSS vs. Managed Runs & GlassBreak](#self-hosted-oss-vs-managed-runs--glassbreak)
- [Recommended Models](#recommended-models)
- [Verify the Build & CI](#verify-the-build--ci)
- [Documentation](#documentation)
- [Safety, Scope, and Limitations](#safety-scope-and-limitations)
- [Data and Secrets](#data-and-secrets)
- [Roadmap & Ways to Contribute](#roadmap--ways-to-contribute)
- [License and Provenance](#license-and-provenance)
- [Common Questions](#common-questions)

## What is FailSafe ARTEX?

**FailSafe ARTEX (`v0.5.0-failsafe.1`)** is a source-built, locally bound, English-language distribution of ARTEX maintained by **FailSafe Cyber Frontier Labs** — the team behind **GlassBreak** and FailSafe's managed security-testing runtime.

Built from audited source (zero prebuilt upstream images), FailSafe ARTEX delivers **core offensive and security feature parity with the latest ARTEX ecosystem (`BaaRai/ARTEX v0.7.3` and `ARTEX-Ultra`)** inside a clean, self-contained single-compose deployment: deterministic Go protocol verifiers, FIRST CVSS v3.1 + CWE scoring, Proof-Carrying PoC Bundles, HTTP + native UDP/TCP DNS OAST, an opt-in Target Noise Governor, passive WAF classification, per-asset problem-domain coverage, hostile-target defenses (AST shell-decoded intercept matching, workspace symlink confinement, passive honeypot assessment, prompt-injection tainting), and a fully pinned in-image offensive toolchain.

## What's New in v0.4 & v0.5

- **Deterministic Go Protocol Verifiers (`v0.5.0`)**: Built-in worker tools — `verify_jwt` (alg=none, empty signature, risky `jwk`/`jku`/`x5u`/`kid` headers, weak HMAC secret check), `verify_graphql` (introspection, root types, field-suggestion leakage), `race_http` (2–20 barrier-synchronized concurrent HTTP requests grouped by status/hash/size), and `ingest_openapi_surface` (workspace-confined OpenAPI 3.x / Swagger 2.0 JSON ingestion) — complement `ingest_scan_output` (`nmap`/`nuclei`/`httpx`/`ffuf`) and `diff_identity` BOLA comparison.
- **Verified Findings, FIRST CVSS v3.1 + CWE & Proof-Carrying PoC Bundles (`v0.5.0`)**: Zero-dependency FIRST CVSS v3.1 base scoring (`cvss/`), canonical CWE normalization, deterministic quote-in-bound-traffic finding verification (`verified` / `partial` / `unverified`, decided by the proof layer's verdict where the server has proven or refuted the claim), and self-contained PoC bundle exports (`GET /api/exploration/findings/{id}/poc-bundle` JSON or ZIP containing `bundle.json`, `exchanges/*.http`, `reproduce.sh`, and `MANIFEST.sha256`).
- **OAST Phase 2 — HTTP + Native UDP/TCP DNS Callbacks (`v0.5.0`)**: Opt-in loopback DNS listener (`ARTEX_OAST_DNS_BIND`) alongside HTTP OAST, correlating `<token>.<zone>` and `<exfil>.<token>.<zone>` queries in the same `oast_poll` workflow.
- **Target Noise Governor (`v0.5.0`)**: Runtime-configurable per-host pacing (`off` / `quiet` / `balanced` / `aggressive`) with jitter, in-flight caps, and automatic `429`/`503` backoff in **System → Settings** (`GET/PUT /api/settings/noise`).
- **Pinned In-Image Offensive Toolchain (`v0.4.0`)**: `hydra`, `sqlmap`, `ffuf`, `httpx`, `nuclei` (+ 14,178 baked templates), `impacket`, NetExec (`nxc`), `certipy-ad`, SMB/LDAP/SNMP/SSH/DB clients, `testssl.sh`, `sslscan`, `dnsx`, `subfinder`, and 10 SHA-256 verified wordlists (including `rockyou.txt`), verified offline by `artex-verify-tools` and guarded against drift by `internal/toolinventory`.
- **Per-Asset Problem-Domain Coverage & Gap-Driven Planning (`v0.4.0`)**: Tracks 9 canonical vulnerability classes (`auth`, `authz`, `injection`, `xss`, `ssrf`, `file`, `logic`, `exposure`, `service`) per in-scope asset from anchored facts and findings (including negative results), surfacing exact gaps to the Planner and Task Overview UI.
- **Passive WAF Classification & Time-Boxed Rules (`v0.4.0`)**: Zero-I/O passive WAF detection (Cloudflare, AWS WAF, Akamai, Imperva, F5 BIG-IP, ModSecurity, Sucuri, Azure WAF, FortiWeb, Wordfence, SafeLine, Alibaba Cloud WAF) on captured and HAR-imported traffic, plus `expires_at` / `ttl_minutes` auto-expiring `allow` exceptions on command and task intercept rules (a rule that denies, asks or blocks does not expire).
- **Comprehensive Security Audit & Hostile-Target Defenses (`v0.4.0`–`v0.5.0`)**: Resolves all eight `v0.5.0` audit findings (`F1`–`F8` — workspace symlink confinement, 16 GiB archive cap, chat attachment path validation, HTTP server idle/header caps, loopback container proxy, `ARTEX_SETUP_TOKEN` + password-version JWT revocation + IPv6 `/64` login throttling, loopback-default `/mcp` allowlist), plus AST `mvdan.cc/sh` shell-decoded intercept matching, randomized 128-bit nonce untrusted data envelopes, built-in `v9` host-escape rules, passive honeypot assessment, post-tool prompt-injection tainting, `.mil`/`.int` defaults, `/0` wildcard CIDR rejection, console same-origin CSP, and `GET /api/ready`.
- **Local Model Gateway Presets (`v0.4.0`)**: One-click presets and discovery on the operator's own machine (`127.0.0.1`, and the Docker host when its name resolves to a private address) for Ollama, LM Studio, llama.cpp server / LocalAI, vLLM, LiteLLM, Jan, KoboldCpp, and Text generation web UI in **System → LLM**.

## Ecosystem Feature Parity

FailSafe ARTEX stays actively engineered at **core offensive and security feature parity with the latest ARTEX ecosystem** (`BaaRai/ARTEX v0.7.3`, `ARTEX-Ultra`, and audited `RuoJi6/ARTEX`) while avoiding heavy multi-container Kubernetes/SIEM complexity:

| Capability | FailSafe ARTEX `v0.5.0-failsafe.1` | Ecosystem Reference |
| --- | --- | --- |
| **Deterministic Go verifiers** (`verify_jwt`, `verify_graphql`, `race_http`, `ingest_openapi_surface`, `ingest_scan_output`, `diff_identity`) | Included | `BaaRai/ARTEX v0.7.3` |
| **FIRST CVSS v3.1 + CWE scoring, verified findings & PoC Bundles (JSON/ZIP + SHA-256 manifest)** | Included | `BaaRai/ARTEX v0.6.0–v0.7.3` |
| **Out-of-band callbacks (HTTP + native UDP/TCP DNS OAST)** | Included (opt-in loopback) | `BaaRai/ARTEX v0.7.3` |
| **Target Noise Governor (`off`/`quiet`/`balanced`/`aggressive` + `429`/`503` backoff)** | Included | `BaaRai/ARTEX v0.7.0` |
| **AST `mvdan.cc/sh` shell-decoded intercept matching & randomized nonce envelopes** | Included | `BaaRai/ARTEX v0.7.0–v0.7.3` |
| **Password-version JWT revocation, IPv6 `/64` login throttling, optional setup token, console CSP & `/api/ready`** | Included | `BaaRai/ARTEX v0.5.0–v0.7.3` |
| **Per-asset 9-domain coverage & gap-driven planning** | Included | `ARTEX-Ultra` |
| **Passive WAF classification on captured & HAR traffic** | Included | `ARTEX-Ultra` |
| **Time-boxed `expires_at` intercept exceptions & hostile-target defenses (host-escape `v9`, honeypot assessment, prompt-injection tainting)** | Included | `ARTEX-Ultra` |
| **Local model gateway presets & safe `127.0.0.1` discovery** | Included | `ARTEX-Ultra` |
| **Pinned snapshot/SHA-256 in-image offensive toolchain + `artex-verify-tools` + full English CI guard** | FailSafe signature | Source-audited single compose |

See [`audit/artex-v0.5.0-audit.md`](audit/artex-v0.5.0-audit.md) for the full side-by-side security and parity review.

<a id="why-failsafe-artex-exists"></a>
<details>
<summary><strong>Why FailSafe ARTEX Exists</strong></summary>

In November 2026, public analysis discovered that prebuilt Docker images published under `tomicdd/artex` (and mirrors such as `congdonglinux/artex`) contained an unauthenticated command-execution backdoor (`verifyCaptcha`) injected into the image binary — absent from the GitHub source.

Security teams wanted ARTEX's multi-agent capability without pulling opaque prebuilt images or working around Chinese-only prompts and UI. FailSafe ARTEX solves this by auditing upstream diffs release by release, compiling everything reproducibly from source, pinning base images and browser packages, and shipping a clean English experience.

</details>

<a id="why-source-built-and-audited"></a>
<details>
<summary><strong>Why Source-Built and Audited?</strong></summary>

- **Zero prebuilt ARTEX images:** `Dockerfile.safe` builds both the Next.js static console and the Go binary from this repository on digest-pinned base images.
- **No remote self-update:** online release checks and binary downloads are compiled off (`selfupdate.Enabled = false`).
- **Repeatable verification:** `make verify` checks every built image for known implant indicators, verifies Playwright/Chromium execution and `nmap -sS`, and prints the binary SHA-256 and image ID.
- **Pinned tools, not runtime installs:** the assessment tools come from a Debian archive snapshot, Go builds at exact versions, PyPI wheels by hash, and source archives by commit and digest. [`UPSTREAM.md`](UPSTREAM.md) lists every pin.
- **Public audit trail:** every imported upstream release is reviewed and documented under [`audit/`](audit/).

</details>

<a id="not-a-replacement-for-human-pentesters"></a>
<details>
<summary><strong>Not a Replacement for Human Pentesters</strong></summary>

Autonomous agents excel at broad, relentless exploration: enumerating attack surface, testing authorization boundaries, correlating traffic, retesting fixes, and surfacing concrete PoCs across staging and internal apps that rarely get manual attention. Expert human pentesters remain essential for deep business-logic chaining, threat modeling, and judgment. FailSafe ARTEX lets humans steer mid-run through the Main Conversation Agent, hints, and the built-in Repeater.

</details>

## Quick Start

> [!WARNING]
> **Authorized testing only.** ARTEX runs autonomous agents that execute shell commands, drive a real browser, and send active network traffic. Use it only against systems you own or have explicit written authorization to test.

### Prerequisites

- **Docker Engine with Compose v2** (standalone `docker-compose` also works; `make` detects either).
- **~15 GB free disk for the first build.** The image is 3.6 GB, about half of it Node 22, Playwright, and Chromium; a build from an empty cache used 12.5 GB with its base images and builder stages, which `docker builder prune` returns afterwards.
- **An LLM provider key** — Anthropic, OpenAI (Chat Completions or Responses API), Google Gemini, OpenAI-compatible gateways/local models, or **GlassBreak**.

### Run with Docker Compose

```bash
cp .env.safe.example .env.safe
chmod 600 .env.safe
# Edit .env.safe: set POSTGRES_PASSWORD and, optionally, an LLM API key
docker compose --env-file .env.safe -f docker-compose.safe.yml up -d --build
```

Open **<http://127.0.0.1:8787>** and complete first-run password setup. If you left the LLM key blank, configure one or more profiles under **System → LLM** and click **Set active** on the one to use before launching a task. Saving a profile does not activate it: ARTEX uses the active profile, and falls back to the key in `.env.safe` only when no profile is active.

Common lifecycle commands:

```bash
# Check container status and health
docker compose --env-file .env.safe -f docker-compose.safe.yml ps

# Follow backend logs
docker compose --env-file .env.safe -f docker-compose.safe.yml logs -f artex

# Stop without deleting data
docker compose --env-file .env.safe -f docker-compose.safe.yml down

# Destroy everything, including PostgreSQL and evidence volumes
docker compose --env-file .env.safe -f docker-compose.safe.yml down -v
```

### Reaching the Console Remotely

By default the compose file binds only to `127.0.0.1:8787` and does not publish the recording proxy (`8788`). Access a remote host safely over SSH:

```bash
ssh -L 8787:127.0.0.1:8787 user@host
```

If placing a reverse proxy in front, forward both `/` and `/api/` to `:8787` behind TLS and authentication. SSE event streams use same-origin URLs in production, so no second port needs to be exposed.

### Build Without Docker

```bash
cd web
npm ci --ignore-scripts
npm run build:static
cd ..

rm -rf server/webui/dist
mkdir -p server/webui/dist
cp -R web/out/. server/webui/dist/

CGO_ENABLED=0 go build \
  -trimpath -buildvcs=false -tags embedui \
  -ldflags="-buildid= -X main.version=v0.5.0-failsafe.1" \
  -o artex ./cmd/artex
```

Run `./artex -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788` with `ARTEX_PG_DSN` pointing at PostgreSQL.

The bare binary is the server and the console, nothing else. Compared with the image it leaves out:

- **The browser runtime:** Node 22, Playwright MCP/CLI, Chromium, and the locked Puppeteer runtime of the `api-recon` skill. The browser tools and that skill need them on the host.
- **The assessment tools and wordlists:** `nmap`, the SSH and database clients, `hydra`, `sqlmap`, `ffuf`, `httpx`, `nuclei` with its templates, `impacket`, NetExec, `certipy`, `smbclient`, `ldapsearch`, `snmpwalk`, `testssl.sh`, `sslscan`, `dnsx`, `subfinder`, and `/usr/share/wordlists` ([`image/tool-inventory.txt`](image/tool-inventory.txt) is the full list). Agents get whatever the host has on `PATH`, at whatever version it has.
- **The inventory in the agent's instructions:** the server reads `/app/tool-inventory.txt` and `/app/tool-defaults.txt` and tells every agent what is installed and at which limits. With no file there it says nothing, and an agent finds out by trying. `ARTEX_TOOL_INVENTORY` and `ARTEX_TOOL_DEFAULTS` point the server at files elsewhere; write them to match the host.
- **The tool wrapper:** in the image, `hydra`, `ffuf`, `httpx`, `nuclei`, `dnsx` and `subfinder` start with lowered limits and no update check, `nuclei` runs only the templates baked into the image, and `dnsx` asks the container's own resolver. On a host each runs at its own defaults: `nuclei` downloads and updates its templates and uses its vendor's interactsh servers, and `dnsx` sends every query to public resolvers. The built-in intercept rules live in the database, so the ceilings and the approval holds apply either way.
- **The container:** agent commands run on the host itself, as the user that started `artex`.

Use `Dockerfile.safe` for the full, verified runtime.

## Key Capabilities

- **Autonomous multi-agent orchestration:** A Goals agent structures objectives, an event-driven Planner maintains the exploration graph, and concurrent Workers (live-scalable 1–50 across a multi-model pool) execute intents. A Main Conversation Agent lets operators steer, pause, resume, or re-steer closed tasks in place.
- **Full offensive toolchain:** Shell and file tools with per-command resource guards, Playwright MCP/CLI + bundled Chromium, preinstalled locked `api-recon` runtime, custom Python tools, DNS/network recon, and raw SYN scans with `nmap`.
- **Pinned assessment tools in the image:** `hydra`, `sqlmap`, `ffuf`, `httpx`, `nuclei` with a fixed template set, `impacket`, NetExec, `certipy`, SMB/LDAP/SNMP and SSH/database clients, `testssl.sh`, `sslscan`, `dnsx`, `subfinder`, and ten wordlists including `rockyou.txt`. Agents are told what is installed, the fast tools start at lowered limits, and built-in rules hold runtime installs, relays, password sprays, directory writes and third-party lookups for the operator.
- **Deterministic Go protocol verifiers & scanner ingestion (`v0.5.0`):** Built-in worker tools (`verify_jwt`, `verify_graphql`, `race_http` synchronized 2–20 request barrier, `ingest_openapi_surface`, `ingest_scan_output` for `nmap`/`nuclei`/`httpx`/`ffuf`, and `diff_identity` BOLA comparison) replace brittle ad-hoc shell scripts while respecting asset gates and recording traffic.
- **Verified findings, CVSS v3.1/CWE & Proof-Carrying PoC Bundles (`v0.5.0`):** Zero-dependency FIRST CVSS v3.1 base scoring (`cvss/`), canonical CWE normalization, deterministic quote-in-bound-traffic finding verification (`verified`/`partial`/`unverified`, decided by the proof layer's verdict where the server has proven or refuted the claim), and self-contained PoC bundle exports (`GET /api/exploration/findings/{id}/poc-bundle` JSON or ZIP with `reproduce.sh` and `MANIFEST.sha256`).
- **Out-of-band callback fabric — HTTP + Native DNS (`v0.5.0`):** Opt-in loopback HTTP (`ARTEX_OAST=1`) and native UDP+TCP DNS (`ARTEX_OAST_DNS_BIND`) callback listeners sharing `oast_token` / `oast_poll` for blind SSRF, XXE, and DNS-exfil confirmation.
- **Target Noise Governor (`v0.5.0`):** Runtime-configurable per-host pacing (`off` / `quiet` / `balanced` / `aggressive`) with jitter, in-flight caps, and automatic `429`/`503` backoff in **System → Settings** (`GET/PUT /api/settings/noise`).
- **Traffic capture, Repeater, passive WAF visibility & identity diffing:** Embedded MITM recording proxy (loopback-bound inside the container) with SQLite FTS5 trigram search, HAR 1.2 import/export, zero-I/O passive WAF classification (Cloudflare, AWS WAF, Akamai, Imperva, F5 BIG-IP, ModSecurity, Sucuri, Azure WAF, FortiWeb, Wordfence, SafeLine, Alibaba Cloud WAF), a Burp-style Repeater preserving raw request targets, and `diff_identity`.
- **Problem-domain coverage & gap-driven planning (`v0.4.0`):** Tracks 9 vulnerability problem domains (`auth`, `authz`, `injection`, `xss`, `ssrf`, `file`, `logic`, `exposure`, `service`) per in-scope asset from anchored facts and findings (counting negative test results), feeding gaps directly to the Planner and Task Overview UI.
- **Hostile-target & operator self-defense (`v0.4.0`–`v0.5.0`):** AST-based `mvdan.cc/sh` shell-decoded intercept matching (blocks `r'm' -rf`, `c\url|s\h`, `$'...'`, and clustered `curl -XDELETE` evasion), randomized 128-bit nonce untrusted data envelopes, workspace symlink confinement (`F1`/`F8`), built-in `v9` container/host-escape and ARTEX runtime-secret rules, `.gov`/`.edu`/`.mil`/`.int` asset defaults, `/0` wildcard CIDR rejection, passive honeypot assessment, post-tool prompt-injection taint escalation, password-version JWT revocation, IPv4/IPv6 `/64` login throttling, optional `ARTEX_SETUP_TOKEN`, loopback-default `/mcp` allowlist, console `X-Frame-Options`/`Referrer-Policy`/same-origin Markdown `img-src` CSP, `GET /api/ready`, and time-boxed `expires_at` allow exceptions.
- **Local & hosted model routing:** One-click local model runtime presets and discovery on the operator's own machine (Ollama, LM Studio, llama.cpp server / LocalAI, vLLM, LiteLLM, Jan, KoboldCpp, Text generation web UI) in **System → LLM**, alongside Anthropic, OpenAI (Chat/Responses), Gemini, and OpenAI-compatible gateways.
- **Out-of-band callback fabric (OAST):** Opt-in loopback HTTP callback listener (`ARTEX_OAST=1`) exposing `oast_token` and `oast_poll` for blind SSRF, XXE, and OOB injection confirmation.
- **Evidence-backed findings, cases & retests:** Findings retain task/asset lineage, bound HTTP traffic, reproduction screenshots, AI auto-merge into unified cases, remarks/editing, IM/email/webhook notifications, and a dedicated retest workflow (`reproduced`, `fixed`, `inconclusive`).
- **Task intelligence & isolation:** Automatic per-task credential/lead recording, per-task asset isolation by default (`share_global_assets = false`), topology visualization, task file browser, calendar schedules, proxy pool with failover, and one-click backup/restore.
- **Operational & external controls:** Admin JWT auth, optional HTTP Basic Auth gate, optional scoped `/mcp` server (off by default), configurable command/asset intercept rules, optional LLM/Jev judge approvals, and fast Brotli/gzip + ETag static UI delivery.
- **Full English experience:** Web console, agent prompts, tool descriptions, skills, and documentation are in English — guarded in CI by `internal/englishguard`.

## Architecture

```mermaid
flowchart TD
    OP["Operator / API / Optional MCP"] --> GOALS["Goals Agent<br/>(objective & constraints)"]
    GOALS --> GRAPH[("PostgreSQL<br/>Exploration Graph · 9-Domain Coverage · Findings")]
    GRAPH --> PLAN["Event-Driven Planner<br/>(gap-driven dispatch)"]
    PLAN -- "Intents" --> WORK["Concurrent Workers (1–50)<br/>Multi-Model Pool · Prompt-Injection Taint Guard"]

    WORK --> TOOLS["Pinned Toolchain · Deterministic Verifiers<br/>(verify_jwt · verify_graphql · race_http · OpenAPI · Browser)"]
    WORK --> OAST["Opt-in OAST Fabric<br/>(HTTP + Native UDP/TCP DNS)"]
    TOOLS --> GOV["Target Noise Governor &<br/>AST Shell-Decoded Intercept Gate"]
    GOV --> PROXY["Loopback MITM Recording Proxy<br/>(SQLite WAL + FTS5 + Passive WAF)"]
    PROXY --> TARGET["Authorized Target"]

    WORK -- "Assets · Honeypot Signals · Facts · PoCs" --> GRAPH
    PROXY -- "Bound HTTP Evidence · diff_identity" --> GRAPH
    GRAPH --> REP["Reporter & Retester<br/>CVSS 3.1/CWE · Proof-Carrying PoC Bundles"]
    OP <--> MAIN["Main Conversation Agent<br/>(live steering & hints)"]
    MAIN <--> GRAPH
```

1. **Goal decomposition:** Turns the engagement description into structured goals and operational constraints.
2. **Event-driven planning:** Wakes on new facts, assets, findings, or operator hints, folds cold exploration branches into digests, and dispatches focused intents.
3. **Concurrent execution:** Workers run in isolated per-intent directories through the recording proxy, browser stack, OAST fabric, and custom tools, writing discoveries back continuously.
4. **Evidence & reporting:** Confirmed findings bind recorded traffic exchanges, deduplicate into cases via Reporter auto-merge, export cleanly, and support deterministic retests.

## What Is Different From Upstream

| Area | Upstream `v0.3.32` default | FailSafe ARTEX (`v0.5.0-failsafe.1`) |
| --- | --- | --- |
| **Distribution** | Prebuilt images (`tomicdd/artex` had a backdoor in Nov 2026) | Compiled from audited source; digest-pinned base images |
| **Network exposure** | Console on `0.0.0.0:8787`, proxy published on `8788` | Console on `127.0.0.1:8787`; proxy unpublished by default |
| **CORS policy** | Reflects loopback origins with `Allow-Credentials: true` | Wildcard origin, never `Access-Control-Allow-Credentials` |
| **Static UI delivery** | Uncompressed, no cache validators | Brotli/gzip compression, content-hash ETags, immutable chunks |
| **Language** | Chinese / bilingual | English-only (enforced by CI `internal/englishguard`) |
| **Browser MCP & screenshots** | Seeded enabled with `--ignore-https-errors`, screenshots on | Seeded disabled with pinned `playwright-mcp --headless --no-sandbox`; screenshots opt-in |
| **Export & pause controls** | Markdown ZIP can read arbitrary data-dir paths; models can lift operator pauses | ZIP export confined to `findings/screenshots` (symlink-checked); models cannot lift operator/schedule/proxy pauses |
| **Online self-update** | Enabled, points upstream | Compiled off (`selfupdate.Enabled = false`); repo fixed to `failsafe-security/artex` |
| **Extra capabilities & ecosystem parity (`BaaRai v0.7.3` + `ARTEX-Ultra`)** | — | Deterministic Go verifiers (`verify_jwt`, `verify_graphql`, `race_http`, `ingest_openapi_surface`, `ingest_scan_output`, `diff_identity`), FIRST CVSS v3.1 + CWE scoring, verified findings & Proof-Carrying PoC Bundles (JSON/ZIP + SHA-256 manifest), HTTP + native UDP/TCP DNS OAST, Target Noise Governor (`off`/`quiet`/`balanced`/`aggressive`), per-asset problem-domain coverage & gap-driven planning, passive WAF classification, time-boxed `expires_at` intercept rules, AST `mvdan.cc/sh` shell-decoded intercept matching, hostile-target defenses (host-escape `v9`, passive honeypot assessment, prompt-injection taint guard, randomized nonce envelopes), workspace symlink confinement, password-version JWT revocation, IPv6 `/64` login throttling, loopback-default `/mcp` allowlist, console same-origin CSP, `GET /api/ready`, local model gateway presets, HAR 1.2 import/export, launch scope & credentials (`list_credentials`), fail-loop guard, finding fingerprint dedup, startup secret scrubbing & LLM key/redirect/proxy pinning |
| **Runtime parity** | Root + Node 22 + Playwright + Chromium + `nmap` | Preserved (`no-new-privileges` + container mem/PID caps added in compose) |
| **Assessment tools** | Prompts and rules name `sqlmap`, `hydra`, `rockyou.txt`, `mysql`, `psql` and `ssh`; the image holds none, so agents install them at run time | Installed at build time from pinned sources, asserted by `make verify`, and listed to the agent ([`image/tool-inventory.txt`](image/tool-inventory.txt)) |
| **Runtime installs & tool limits** | No rule for `apt`, `pip`, `npx` or `curl \| sh`; tools run at their own defaults | Installs held for the operator; lowered tool defaults with denied ceilings; relay, sprays, directory writes and `subfinder` runs held for the operator |

See [`UPSTREAM.md`](UPSTREAM.md), [`audit/artex-v0.3.32-audit.md`](audit/artex-v0.3.32-audit.md), and [`audit/artex-v0.5.0-audit.md`](audit/artex-v0.5.0-audit.md) for the full line-by-line delta and ecosystem parity audit.

## Self-Hosted OSS vs. Managed Runs & GlassBreak

| Option | Best for | What you get |
| --- | --- | --- |
| **FailSafe ARTEX (OSS)** | Teams self-hosting on their own infrastructure | Complete AGPL-3.0 source-built platform. Bring your own LLM keys (Anthropic, OpenAI, Gemini, or compatible gateways). |
| **GlassBreak Model Access** | Self-hosted ARTEX needing a cyber-specialized model | Rent access to **GlassBreak**, FailSafe's cyber-domain model tuned for authorized security testing with minimal false refusals. |
| **Managed ARTEX Runs** | Teams wanting results without operating the runtime | FailSafe hosts and operates ARTEX on isolated infrastructure with GlassBreak, scoping, evidence handling, and guardrails included. |

Interested in managed runs or GlassBreak access? Reach out at **[hello@getfailsafe.com](mailto:hello@getfailsafe.com)** or **<https://getfailsafe.com/contact-us>**.

## Recommended Models

ARTEX plans, calls tools, and iterates across dozens of turns. General consumer chat models routinely refuse legitimate reconnaissance, payload crafting, or exploitation verification even during authorized tests, wasting tokens and missing real bugs.

We recommend a **cyber-specialized model** with minimal refusal behavior on authorized security tasks. **GlassBreak** is FailSafe's cyber-grade model built specifically for this workload. Contact <hello@getfailsafe.com> for managed runs or API access.

## Verify the Build & CI

Verify a locally built Docker image:

```bash
make verify
```

This asserts known implant markers (`verifyCaptcha`, `tomicdd`, `congdonglinux`) are absent from `/app/artex`, validates Node, Playwright MCP/CLI, headless Chromium launch, and `nmap -sS`, and prints the binary SHA-256 and image ID. It also runs `artex-verify-tools` with no network: every line of `image/tool-inventory.txt` against the filesystem, the wordlist and nuclei template hashes, and a start or loopback self-test of each assessment tool.

Every push and pull request runs four GitHub Actions jobs (`.github/workflows/build.yml`):

1. **`test`** — `go vet ./...`, Python entrypoint & `api-recon` preflight suites, every Go test in its own isolated process against fresh PostgreSQL state (`ci/go-tests-isolated.py`), `internal/englishguard`, and worker prompt benchmarks.
2. **`web-e2e`** — `npm ci --ignore-scripts`, static console build, embedded-UI Go binary build, and full HTTP/auth/compression/ETag/task E2E checks (`ci/e2e_binary.py`).
3. **`integration`** — focused PostgreSQL lifecycle, prompt determinism, fail-closed auth, and disabled-updater regressions.
4. **`build`** — verification-failure tests, full `Dockerfile.safe` build, `make verify`, preinstalled `api-recon` smoke test, and isolated internal-network runtime smoke test (`ci/runtime_smoke.py`).

Run local Go checks:

```bash
go vet ./...
ARTEX_PG_DSN=postgres://user:pass@127.0.0.1:5432/artex_test?sslmode=disable go test ./...
```

## Documentation

| Guide | Purpose |
| --- | --- |
| [`audit/artex-v0.5.0-audit.md`](audit/artex-v0.5.0-audit.md) | `v0.5.0` full security pass (`F1`–`F8` fixes) and adversarial parity review vs. `BaaRai/ARTEX v0.7.3` & `ARTEX-Ultra` |
| [`UPSTREAM.md`](UPSTREAM.md) | Upstream provenance, deliberate changes from `RuoJi6/ARTEX`, every pin of the image build, and update policy |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure, deployment hardening, supply chain, and residual risks |
| [`audit/artex-v0.3.32-audit.md`](audit/artex-v0.3.32-audit.md) | Full source-import security audit of upstream `v0.3.15` → `v0.3.32` |
| [`audit/artex-v0.3.15-audit.md`](audit/artex-v0.3.15-audit.md) | Initial `v0.3.15` source audit and November 2026 implant analysis |
| [`docs/oast.md`](docs/oast.md) | Configuring and using the opt-in HTTP + native UDP/TCP DNS OAST callback fabric |
| [`docs/searxng.md`](docs/searxng.md) | Sending web search to your own SearXNG instance |
| [`docs/vulnerability-traffic-evidence.md`](docs/vulnerability-traffic-evidence.md) | How recorded HTTP evidence binds to findings and exports |
| [`docs/proof-carrying-findings.md`](docs/proof-carrying-findings.md) | How the server verifies a finding itself: claims, oracles, proof states and their limits |
| [`HTTP_USER_AGENT.md`](HTTP_USER_AGENT.md) | Outbound HTTP User-Agent randomization and `ARTEX_HTTP_USER_AGENT` override |
| [`CHANGELOG.md`](CHANGELOG.md) | Release-by-release changelog |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contributor workflow, testing requirements, and gatekeeper invariants |
| [`llms.txt`](llms.txt) | Concise repository index for AI coding assistants and LLMs |

## Safety, Scope, and Limitations

- **Active testing tool:** Workers can mutate target state, create accounts, submit forms, and trigger outbound requests. Test only authorized targets (preferably staging/sandboxed environments).
- **Treat the console as admin-equivalent:** Custom Python tools, shell execution, and MCP stdio servers execute code by design. Keep `:8787` loopback-only or behind strong external auth + TLS.
- **Root inside the container:** Preserved for `nmap` raw scans and runtime tool parity; rely on host/container isolation (`no-new-privileges`, loopback binding, egress filtering), not Chromium's internal sandbox.
- **Human verification:** LLM-generated findings and reports should be reviewed before client delivery.

Read [`SECURITY.md`](SECURITY.md) before deploying.

## Data and Secrets

- Keep `.env.safe` at `0600` and out of version control.
- Back up all three persistent Docker volumes: `pgdata` (PostgreSQL), `artex_data` (workspaces, traffic, evidence, archives), and `artex_key` (persisted JWT signing key).
- Captured traffic, task intelligence, and backups may contain target credentials, cookies, tokens, and the MITM CA key — treat them as highly sensitive.

## Roadmap & Ways to Contribute

FailSafe ARTEX is actively maintained as the top open-source derivative of ARTEX, and we welcome contributions, forks, and community skills that make autonomous security testing faster and sharper without compromising operator safety.

High-impact areas where PRs are especially welcome:

- **OAST Phase 3 (`oast/`):** SMTP callback listener, external/interactsh-compatible provider mode for non-inbound environments, and automatic finding verification promotion.
- **Reporting & CI/CD outputs:** SARIF 2.1.0 finding export for GitHub Code Scanning and CI security gates.
- **Additional deterministic verifiers (`agent/`):** SQLi timing/boolean verifier, multi-identity `AuthMatrix` replay, and GraphQL batching/authorization matrix probes.
- **Skills & recon workflows (`skills/`):** modular, locked-dependency security testing skills for APIs, auth flows, cloud misconfigurations, and modern SPAs.
- **Performance & reliability:** faster graph queries, deferred built-in tool schema compression, and regression coverage across providers.

Browse [`good first issue`](https://github.com/failsafe-security/artex/labels/good%20first%20issue) and [`help wanted`](https://github.com/failsafe-security/artex/labels/help%20wanted) issues, read [`CONTRIBUTING.md`](CONTRIBUTING.md), and open a PR. If FailSafe ARTEX helps your team, consider starring or forking the repository to help more security engineers find an audited, English-first build.

## License and Provenance

ARTEX is licensed under the **[GNU Affero General Public License v3.0](LICENSE)** (AGPL-3.0). All FailSafe modifications are released under the same license. The original upstream README is preserved (in English) in [`README.upstream.md`](README.upstream.md).

## Common Questions

### Can I self-host FailSafe ARTEX completely privately?
Yes. Everything runs on infrastructure you control (Docker Compose + PostgreSQL). FailSafe never sees your targets, findings, or model traffic. Point ARTEX at a local OpenAI-compatible runtime (Ollama, vLLM, LM Studio) to keep model traffic inside your network too.

### Does FailSafe ARTEX support Bring Your Own Key (BYOK)?
Yes. You configure Anthropic, OpenAI (Chat or Responses API), Google Gemini, or any OpenAI/Anthropic-compatible gateway directly in `.env.safe` or **System → LLM**, with per-agent and multi-model worker pool routing.

### Why is the browser MCP disabled by default?
Because Chromium runs as root with `--no-sandbox` inside the container to match upstream capability. Enabling it is a one-click opt-in in **System → MCP** (or via **Report screenshots** in Settings), while `playwright-cli` and the preinstalled `api-recon` runtime work out of the box via Bash.

### How does FailSafe ARTEX prevent cross-engagement leakage?
Tasks isolate assets and companies per task by default (`share_global_assets = false`), and agents on isolated tasks cannot attach unlinked companies via `add_task_scope`. Operators can explicitly opt a task into shared global assets when needed.

### Where can I report a security vulnerability?
Please do **not** open a public GitHub issue. Follow [`SECURITY.md`](SECURITY.md) to report privately via GitHub's private vulnerability reporting form or email.

---

<div align="center">
  <strong>Maintained by <a href="https://getfailsafe.com">FailSafe Cyber Frontier Labs</a></strong> · <a href="mailto:hello@getfailsafe.com">hello@getfailsafe.com</a>
</div>