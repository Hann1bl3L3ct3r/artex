# FailSafe ARTEX v0.5.0-failsafe.1 — Security Audit & Ecosystem Parity Review

**Date:** 2026-12-31  
**Release:** `v0.5.0-failsafe.1`  
**Scope:** Full Go backend (~60k LOC), Next.js console, `Dockerfile.safe`, `docker-compose.safe.yml`, PR `#37` & PR `#38` supply-chain audit, and adversarial comparison against `BaaRai/ARTEX v0.7.3` and `markmini1234/ARTEX-Ultra`.

---

## 1. Pre-Release Security Findings (F1–F8) — All Resolved

No pre-auth critical or high vulnerabilities were found in FailSafe ARTEX `v0.4.0-failsafe.1`. Eight real defense-in-depth weaknesses identified in full-codebase review were patched and covered by regression tests in `v0.5.0-failsafe.1`:

| ID | Severity | Finding | Resolution & Regression Test |
| --- | --- | --- | --- |
| **F1** | Medium | Workspace file manager (`server/workspace.go`) used `filepath.Clean` + `Join` without symlink resolution, allowing an agent-created symlink inside `data/` to read/list/write outside `s.m.dir`. | `wsResolve` now resolves symlinks strictly inside `s.m.dir` (including dangling symlinks via `os.Lstat` + `os.Readlink` bounded at 40 hops), and `wsList` omits external symlinks. Covered by `server/workspace_symlink_test.go`. |
| **F2** | Low/Med | Archive extraction ceiling in `server/task_archive_package.go` was 128 TiB (`1 << 47`) / 1,000,000 files, allowing a zstd bomb to fill disk before tripping. | Reduced to 16 GiB (`16 << 30`) and 200,000 files. |
| **F3** | Low | `composeAgentMessage` (`server/chatupload.go`) joined client-supplied `a.Path` without validation. | Added `validateChatAttachmentPath` restricting attachments strictly to `uploads/<filename>` inside the session base directory with symlink confinement. Covered by `server/chatupload_path_test.go`. |
| **F4** | Low | HTTP server (`cmd/artex/main.go`) set `ReadHeaderTimeout` only, leaving keep-alive idle connections and headers unbounded. | Added `IdleTimeout: 120 * time.Second` and `MaxHeaderBytes: 1 << 20` (deliberately omitting `ReadTimeout` so SSE streams remain unbroken). |
| **F5** | Low | `Dockerfile.safe` overrode `-proxy` to `:8788` (all interfaces inside the container) instead of loopback. | Changed `Dockerfile.safe` default CMD to `-proxy 127.0.0.1:8788`. |
| **F6** | Info | Unauthenticated first-run `/api/auth/init` takeover window if exposed before setup completes, plus lack of password-change session revocation and login throttling. | Added optional `ARTEX_SETUP_TOKEN` constant-time first-run guard (scrubbed from `os.Environ()` at startup), monotonic `auth.password_version` JWT revocation on password change, and IPv4 `/32` + IPv6 `/64` failed-login rate limiting (20 failures / 5 min → `429`). Covered by `server/auth_hardening_test.go`. |
| **F7** | Info | `/mcp` with an empty `allowed_ips` allowlist permitted any remote source. | Empty `allowed_ips` now defaults to loopback-only (`127.0.0.1`, `::1`); remote callers require explicit IPs/CIDRs. Covered by `TestMCPAccessEmptyAllowlistDefaultsToLoopback` & `TestMCPServerSourceAllowlist`. |
| **F8** | Info | `wsPreview` accepted absolute paths under `s.m.dir` redundantly with `wsResolve`. | Removed absolute-path acceptance in `wsPreview`; all previews flow through symlink-confined `wsResolve` and `findSessionPreview`. Covered by `server/workspace_symlink_test.go`. |

---

## 2. Adversarial Audit: `BaaRai/ARTEX v0.7.3` & `ARTEX-Ultra` vs. FailSafe ARTEX

We compared FailSafe ARTEX directly against the two most active ecosystem forks (`BaaRai/ARTEX v0.7.3` and `markmini1234/ARTEX-Ultra`) and ported their strongest, cleanest capabilities without importing multi-container orchestrator complexity or enterprise SIEM bloat:

| Capability Area | Adopted into FailSafe ARTEX (`v0.4`–`v0.5`) | Deliberately Excluded (Why) |
| --- | --- | --- |
| **Shell & Prompt Boundaries** | AST-based `mvdan.cc/sh/v3` shell-decoded intercept matching (`intercept/shell_decode.go`), randomized 128-bit nonce untrusted data envelopes (`agent/data_envelope.go`), post-tool JSON-decoded prompt-injection scanning & 15m task tainting (`guard/content.go`, `guard/taint.go`), console `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, and Markdown same-origin CSP (`img-src 'self' data: blob:`, `frame-ancestors 'self'`). | Hard-coded static command blocklists (intercept rules remain DB-driven and operator-editable). |
| **Finding Proof & Scoring** | Zero-dependency FIRST CVSS v3.1 base-metric parser/scorer & CWE normalizer (`cvss/`), deterministic quote-in-bound-traffic finding verification (`verified` / `partial` / `unverified`), and self-contained Proof-Carrying PoC Bundle exports (`GET /api/exploration/findings/{id}/poc-bundle` JSON & ZIP with `reproduce.sh` and `MANIFEST.sha256`). | — |
| **Deterministic Protocol Verifiers** | Native Go worker tools (`agent/verifiers.go`): `verify_jwt`, `verify_graphql`, `race_http` (2–20 barrier-synchronized requests), and `ingest_openapi_surface` (OpenAPI 3.x / Swagger 2.0 JSON), plus `ingest_scan_output` (`nmap`/`nuclei`/`httpx`/`ffuf`) and `diff_identity`. | Android ADB broker, Ghidra server, offline code/AD/cloud graphs, JEPA sidecar (heavy vertical surface; keep core lean). |
| **Out-of-Band & Traffic** | OAST Phase 2 native loopback UDP+TCP DNS listener (`oast/dns.go`, `ARTEX_OAST_DNS_BIND`) alongside HTTP OAST; passive WAF classification (`traffic/waf.go`); HAR 1.2 import/export; opt-in per-host Target Noise Governor (`internal/egress/`, `off`/`quiet`/`balanced`/`aggressive` + `429`/`503` backoff). | Multi-container Kubernetes/Helm `artex-runner` split (FailSafe preserves clean single-compose self-hosting). |
| **Supply Chain & Runtime Safety** | Pinned Debian snapshot, SHA-256 Python wheel lockfiles (`--require-hashes`), commit+tree-digest verified Nuclei templates & NetExec sources, SHA-256 SecLists wordlists, `internal/toolinventory` CI guard, `v4`–`v9` intercept rules (runtime installs, rate ceilings, host-escape primitives, ARTEX key protection), `.gov`/`.edu`/`.mil`/`.int` defaults, `/0` wildcard CIDR rejection, `selfupdate.Enabled = false`. | MISP/TAXII/STIX/Sigma/YARA/Suricata SIEM hub, multi-user RBAC, non-English UI locales (violates `internal/englishguard`). |

---

## 3. Guardrail Balance Verification

FailSafe ARTEX enforces operator safety without crippling authorized testing:
- **Blocked or held by default:** Container/host escape (`docker.sock`, `/proc/1/*`, `/proc/*/environ`, `nsenter`, `chroot /`, `mount --bind`), ARTEX runtime secrets (`/app/keys/jwt.key`, `/app/config.json`, `.env.safe`), destructive OS/DB wipes (`rm -rf`, `mkfs`, `DROP DATABASE`, `FLUSHALL`), unpinned runtime package installs (`apt`/`pip`/`npx`/`curl|sh`), extreme tool rate flags, `sqlmap --os-*`/`--file-write`, `nuclei -code`/`dos`, AD relays/sprays/directory writes, `subfinder` third-party disclosure, `/0` wildcard CIDR scopes, and `.gov`/`.edu`/`.mil`/`.int` asset defaults.
- **Preserved for authorized testing:** Full `nmap -sS`, RFC1918 targets, `sqlmap` read-only extraction, pinned `nuclei` + 14k templates, `impacket`/`nxc`/`certipy` enumeration, Playwright/Chromium, Repeater, HTTP+DNS OAST, `diff_identity`, `race_http`, `verify_jwt`, `verify_graphql`, `ingest_openapi_surface`, and operator-editable rules with time-boxed `expires_at` allow exceptions.

---

## 4. Implant & Supply-Chain Checks

- Binary string checks confirm `verifyCaptcha`, `tomicdd`, and `congdonglinux` are absent.
- `selfupdate.Enabled` remains `false` at compile time; `go mod verify` and `go vet ./...` pass cleanly; zero new third-party dependencies were added to `go.mod` or `web/package.json`.
