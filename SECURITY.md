# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately:

- **Email:** security@failsafe.security (replace with the monitored address)
- **GitHub:** use the repository's private vulnerability reporting form

Include the affected version, a description, and a minimal reproduction. We
will acknowledge within 3 business days and coordinate disclosure.

For vulnerabilities in upstream ARTEX itself, also notify the upstream
maintainers. For the November 2026 image backdoor, see the indicators in
[`UPSTREAM.md`](UPSTREAM.md) and [`audit/artex-v0.3.15-audit.md`](audit/artex-v0.3.15-audit.md).
The source review of the `v0.3.32` import is in
[`audit/artex-v0.3.32-audit.md`](audit/artex-v0.3.32-audit.md).

## Supported versions

Only the latest release built from this repository is supported. Upstream tags
that have not been reviewed and rebuilt here are not supported.

## Intended use

ARTEX is an autonomous security testing agent. It can execute shell commands,
run tools, and send arbitrary network traffic. It is intended only for systems
you own or have explicit written authorization to test. You are responsible for
scope, rules of engagement, and applicable law.

## Deployment guidance

- **Bind to localhost.** The default compose file publishes only
  `127.0.0.1:8787`. If you expose the console, put it behind an authenticated
  reverse proxy and TLS. Do not expose the recording proxy.
- **Use a fresh database and keys.** Do not reuse a database or `.env` from a
  host that ran a prebuilt ARTEX image.
- **Treat the console as admin-equivalent.** Custom Python tools and MCP stdio
  servers execute arbitrary code by design. A stolen admin session is code
  execution.
- **Expect root inside the container.** The image runs as root, matching
  upstream, so nmap raw scans work. Root also means an agent can install
  software at run time. The image ships the tools its prompts name so that it
  does not need to (`image/tool-inventory.txt`), and built-in intercept rules
  hold `apt`, `pip`, `npm -g`, `npx`, `go install` and `curl | sh` for your
  approval. Those rules are patterns, not a boundary: disable one and the
  install runs, and a download saved to a file and run later is not matched.
  The same holds for the limits on the assessment tools: `hydra`, `ffuf` and
  `httpx` start at lowered defaults (`image/tool-defaults.txt`), and built-in
  rules deny thread and rate values above a ceiling and `sqlmap` options that
  write to or run commands on the target. Set those numbers for the estate
  you are testing; they are a starting point, not a guarantee that a fragile
  service survives. `nuclei` runs one pinned template set from the image and
  is denied updating it, loading templates from a URL, and the `dos` tag; a
  template an agent writes itself still runs, and the `fuzz` and `bruteforce`
  templates run when a scan asks for them by tag or path. The image also
  holds `impacket`, NetExec and `certipy-ad`: with domain credentials an agent
  can execute on hosts and read secrets, under the approval model as with any
  other command. Built-in rules hold relay, NetExec with a user list and a
  password list, and changes to directory objects for your approval; agree the
  lockout policy and what may be written to the directory with the client
  before you approve one, and note that a single password tried across a user
  list is not held. For the external surface the image holds `testssl.sh`,
  `sslscan`, `dnsx` and `subfinder`. `dnsx` asks the container's own resolver
  and not its built-in list of public ones, so the names it tries go where
  your host's DNS goes; an agent can still point it at another server with
  `-r`. `subfinder` works by sending the client's domain to third-party
  services, and a built-in rule holds each run for your approval: approve it
  only when passive enumeration is in the rules of engagement. Keep
  `no-new-privileges`, do not add `privileged: true`, and never mount the Docker
  socket. Treat the container as a high-value host if it is compromised.
- **Review skills.** `skills/` is copied into the image. A skill can instruct
  the agent to run commands. Review any skill you add or mount.
- **Keep secrets out of images.** The image contains no API keys, database
  passwords, or JWT keys. Pass them at runtime through `.env.safe`. The JWT
  signing key is generated on first boot and stored in the `artex_key` volume.
- **Limit egress.** The agent needs network access to the targets you
  authorize. Egress filtering is recommended for production use.
- **Hostile-target & runtime defenses (`v0.4.0`–`v0.5.0`).** Built-in rules (`v9`) hold
  container/host-escape primitives (`/var/run/docker.sock`,
  `/proc/1/root|ns|fd|environ`, `/proc/<any>/environ`, `nsenter`, `chroot /`,
  `mount --bind`) for the operator, because the same strings are everyday steps
  against an in-scope target (a file-inclusion payload, a shell on a compromised
  container) and a rule cannot tell the two apart; an unanswered request is
  refused. They deny ARTEX container secrets (`/app/keys/jwt.key`, `.env.safe`,
  and `/app/config.json` as a local path); AST-based `mvdan.cc/sh` shell decoding
  unwraps quoted/escaped commands before intercept evaluation; post-tool output
  scanning (`guard/content.go`) marks the agent that read the output for 15
  minutes on suspected agent-directed prompt injection, so that its shell,
  file-write and outbound-request calls, and its calls of custom tools and of
  MCP tools other than the built-in browser, wait for operator approval,
  whatever an allow rule says and until the 15 minutes are over; advisory decoy
  detection (`decoy/`, `docs/decoy-detection.md`) flags hosts that carry the
  defaults of deception software, bait or canary tokens; the workspace file
  manager and chat attachments reject symlink escapes; password changes revoke
  prior JWTs (`auth.password_version`); login failures are throttled per IPv4 /
  IPv6 `/64`, and separately for a browser that has signed in before, so that
  failures from a shared address do not lock the operator out; optional
  `ARTEX_SETUP_TOKEN` guards first-run setup, and the setup page asks for it; `/mcp`
  defaults to loopback-only when `allowed_ips` is empty; the container proxy
  binds `127.0.0.1:8788`; and HTML console responses enforce `X-Frame-Options:
  SAMEORIGIN` and `img-src 'self' data: blob:` CSP. Built-in asset blocklist
  defaults cover `.gov`, `.edu`, `.mil`, and `.int`, wildcard `/0` CIDRs are
  rejected, and only `allow` rules can be time-boxed (`expires_at`): a rule that
  denies, asks or blocks stays in force until it is switched off or removed. The
  verifier tools (`verify_graphql`, `race_http`) send from the server process and
  refuse loopback, link-local and metadata addresses unless an allow rule of the
  task names the address itself. See
  [`audit/artex-v0.5.0-audit.md`](audit/artex-v0.5.0-audit.md).

## Supply chain

- Base images are pinned by digest in `Dockerfile.safe`.
- The application is built from source in this repository; no prebuilt ARTEX
  image is pulled.
- Go module checksums are verified with `go mod verify`; there are no `replace`
  directives in `go.mod`.
- Node 22 is copied from the pinned `node:22-slim` stage. `@playwright/mcp`,
  `@playwright/cli`, and `playwright` are installed at pinned versions, and
  Chromium is installed with `playwright install --with-deps chromium`.
- Every Debian package comes from one `snapshot.debian.org` timestamp, the
  one the base image was built from. A Debian security update published after
  that date is not in the image until the snapshot is moved.
- The assessment tools are installed at build time: Go tools built from
  source at exact versions, Python tools from PyPI wheels by SHA-256 in a
  virtual environment each, NetExec and the nuclei templates from one commit
  each with a digest of the source tree, wordlists by SHA-256. `make verify`
  asserts the set against `image/tool-inventory.txt` with no network.
- Not pinned by a hash in this repository: the Dockerfile frontend
  (`docker/dockerfile:1.7`), the three Playwright packages and the Chromium
  build they download, and the Go tools, which are checked against
  sum.golang.org by version. [`UPSTREAM.md`](UPSTREAM.md) lists every pin and
  how to move it.
- Release artifacts should be published with SHA-256 checksums and, once
  available, a signed image and SBOM. Signing is not yet automated.

## Known residual risks

1. **Source provenance.** The `v0.3.15` and `v0.3.32` source comes from a mirror of the
   original project because the original upstream is unavailable. The build is
   reproducible from this tree, but that proves the binary matches the tree,
   not that the tree matches the original author's last release.
2. **Dependency trust.** Third-party Go modules, apt packages, npm packages,
   and Chromium are verified by their ecosystems but not audited line by line.
   The browser stack is the largest third-party surface in the image.
3. **Root runtime and browser surface.** The container runs as root to preserve
   upstream capability, and Chromium parses untrusted web content. Do not run it
   on a host with sensitive data, and keep the console loopback-only.
4. **No signature verification on self-update.** Online update checks and downloads are disabled
   by the compile-time `selfupdate.Enabled = false` constant. Do not re-enable it against an untrusted
   feed.
5. **Browser sandboxing.** Chromium runs as root with `--no-sandbox` for
   reliable startup, so the browser's own sandbox is not a security boundary
   here. Rely on the container and host isolation instead.