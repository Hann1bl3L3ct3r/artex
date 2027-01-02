# FailSafe ARTEX — upstream provenance

## Source

| Field | Value |
|---|---|
| Upstream project | `RuoJi6/ARTEX` |
| Upstream tag | `v0.3.32` |
| Tag commit | `6bbeac588d04e4640ca1655b81666e3c411ac0d6` |
| Imported | 2026-11-29 |
| Previous import | `v0.3.15`, commit `a91b27feb7168c1486f827559bc48a589a920012`, 2026-11-10 |
| License | AGPL-3.0 (`LICENSE`) |
| Original author | Autumn-27 / ARTEX contributors |

`RuoJi6/ARTEX` is the best available source base after the original upstream
repository became unavailable. The first import took the `v0.3.15` tag because
it predates the `v0.3.16` prebuilt image that carried the `verifyCaptcha`
implant, and its Go sources match the tree that was audited on 2026-11-04/10.

The second import brings in the source changes from `v0.3.15` to `v0.3.32`
(324 commits, 457 files). The implant was in prebuilt images, never in the
public source, and this repository still builds from source only. The diff was
reviewed before it was merged; the review, its coverage and its findings are in
[`audit/artex-v0.3.32-audit.md`](audit/artex-v0.3.32-audit.md).

The self-update constant currently assumes the public repository will be
`failsafe-security/artex`. If the final GitHub organization or repository name
differs, change it in `selfupdate/github.go` and `selfupdate/github_test.go`,
then rebuild and record the new binary hash. Do not make the update source
runtime-configurable: that would turn a writable setting into a code-execution
path.

## What is unchanged

The application logic is upstream `v0.3.32`, except for the deliberate changes
below. Because every shipped string and comment is translated, the files are
not byte-identical to upstream; compare behaviour, not bytes. `go.mod` and
`go.sum` are upstream `v0.3.32` after `go mod tidy`, which drops three modules
nothing imports any more (`satori/go.uuid`, `go.uber.org/atomic`, `kr/pretty`)
and the stale checksum lines upstream left behind. Two modules are added,
`hirochachacha/go-smb2` v1.1.0 and its indirect `geoffgarside/ber` v1.1.0, for
the finding verifier's `smb` login oracle; both are pinned in `go.sum` and
checked by `go mod verify` like the rest. `go-smb2` indexes a server's message
before it checks the length, so the verifier reads each message itself first
(`verify/oracle_auth_smbguard.go`) and the library never sees one that is
malformed.

## What changed

1. **`selfupdate/github.go`** — `const Repo` changed from `RuoJi6/ARTEX` to
   `failsafe-security/artex`. This points the self-update release check at this
   fork instead of upstream. The Docker build embeds a `-failsafe.N` version
   suffix, which disables the one-click updater, so this is defense in depth.
2. **`selfupdate/github_test.go`** — test-only updates so the expected URL,
   error string, and fixture URLs match the new `Repo` constant. No production
   behavior changes.
3. **Distribution files removed** — the upstream `Dockerfile`,
   `docker-compose.yml`, `docker-compose.bench.yml`, `install.sh`, `update.sh`,
   `bench/`, `.env.example`, and `.github/workflows/release.yml` were removed
   so nobody accidentally pulls a prebuilt ARTEX image, publishes one from this
   fork, or runs an unaudited installer from this repository.
4. **`README.md`** — replaced with the FailSafe build/run instructions.
   Upstream's README is preserved as `README.upstream.md`.
5. **Added** — `Dockerfile.safe`, `docker-compose.safe.yml`, `.env.safe.example`,
   `SECURITY.md`, `UPSTREAM.md`, `Makefile`, `.dockerignore`, `.gitignore`, and
   this repository's audit reports under `audit/`.
6. **Runtime capability parity** — `Dockerfile.safe` installs the same browser
   stack as the upstream Dockerfile: Node 22, `@playwright/mcp`,
   `@playwright/cli`, Playwright, and Chromium. It runs as root like upstream so
   nmap raw scans work. The deployment differences are loopback-only console
   binding, an unpublished proxy, and `no-new-privileges`. The assessment tools
   the image adds on top of upstream's set are listed under
   "Runtime tools and wordlists" below.
7. **`db/db.go`** — the seeded browser MCP launches the pinned `playwright-mcp`
   binary with `["--headless","--no-sandbox"]` instead of
   `npx @playwright/mcp`. This avoids a registry lookup, an accidental
   `@latest` download, and Chromium startup failures as root. The MCP is still
   seeded disabled and remains an admin-enabled feature.

8. **Reviewed prompt-cache backport** — the per-intent artifact path and task
   block are placed after the stable worker prompt and deferred-tool block.
   Deferred host-tool names are sorted before rendering. This backports the
   small cache fix from PR #10 without importing v0.3.30, changing asset queries,
   or weakening deployment isolation. Custom prompt variables still render on
   each run. Deterministic inputs are necessary for a stable prefix.

9. **Static UI delivery** — `server/static_files.go` compresses the embedded
   frontend (Brotli, gzip fallback), emits content-hash ETags, marks the
   content-hashed `/_next/static/` tree immutable, and revalidates everything
   else. A missing build asset now returns 404 instead of the SPA document.
   Upstream served the `embed.FS` through `http.ServeFileFS`, which sent the
   multi-megabyte bundle uncompressed with no validator; direct `:8787`
   deployments (our compose file) re-downloaded it on every navigation and
   stalled behind the browser's six-connections-per-host limit, which presents
   as the UI timing out after every click. Reproduced with headless Chrome;
   covered by unit tests and `ci/e2e_binary.py`.

10. **English interface and documentation** — the web console's user-visible
    strings and comments, agent-facing skills, shell/script comments, and
    project documentation are translated to English. The Go backend is
    translated as well: agent system prompts, tool and parameter descriptions,
    API error messages, log lines, notification and report text, seeded rules,
    code comments, and tests. API field names and protocol values were not
    renamed. A few backend-generated markers that the UI or a parser matches
    were translated on both sides (`[Model]` approval-reason prefix, the
    `Actual operation: …; Consequence if successful: …; Matched rule: …`
    review verdict, `@[Finding#12 …]` chat references); the old Chinese
    spellings are still accepted when reading persisted rows.

    Chinese is kept only where it is functional: keywords that match external
    Chinese content (provider quota errors, ICP filing input, login-state text
    on target sites), multi-byte test fixtures, and literals compared against
    rows written by earlier builds.

    Databases created by an earlier Chinese-language build are switched over
    once at startup (`seeded_defaults_english_v1`): built-in agent prompts get
    the English default appended as a new version (the previous version stays
    in the prompt history), built-in tool descriptions are refreshed, and
    seeded rule names are renamed. Text a user already rewrote in English is
    left alone. Historical records (old conversations, findings, activity
    logs) are not rewritten.

11. **`v0.3.32` import** — the upstream changes from `v0.3.15` to `v0.3.32` were
    applied as a three-way merge onto this tree (base `v0.3.15`, upstream
    `v0.3.32`, this repository's English tree), so items 1 to 10 above are
    kept. What differs from upstream `v0.3.32`:

    - Everything upstream added is translated to English, under the same rule
      as item 10. Upstream's bilingual console was reduced to its English
      message catalog and the language switch was removed.
    - Upstream's `Dockerfile`, `docker-compose.yml`, `.env.example`, release and
      demo workflows, `web/vercel.json` and logo image were not imported (item 3). The container
      memory and process limits and the new environment variables were ported
      into `docker-compose.safe.yml` and `.env.safe.example`.
    - Cross-origin requests never carry credentials (upstream allows it for
      loopback origins).
    - The Markdown ZIP export copies only image files from `findings/screenshots`
      directories.
    - Model-driven callers cannot lift a pause made by the operator, the
      schedule or a proxy failure.
    - Browser screenshots default to off, the browser MCP is seeded disabled with
      the arguments from item 7 and is never re-enabled automatically, and no
      `-y` is injected into an `npx` MCP command.
    - `deepseek_search` and `deepseek_fetch` are subject to command interception.

    The reasons are in [`audit/artex-v0.3.32-audit.md`](audit/artex-v0.3.32-audit.md)
    and the user-facing list is in `CHANGELOG.md`.

12. **Runtime tools and wordlists** — the image installs the assessment tools
    and wordlists that the prompts, the approval policy and the built-in rules
    name. Upstream's text names `sqlmap`, `hydra` with `rockyou.txt`, `mysql`,
    `psql` and interactive `ssh`, and its image holds none of them. The set,
    the pins and the checks are under "Runtime tools and wordlists" below.
    Text that named tools this image does not carry was reworded: `medusa`
    and `ncrack` are gone from the approval policy (`intercept/prompt.go`, A3)
    and `msfconsole` from the interactive-shell note on the Bash tool
    (`server/assembly.go`).

The online-update, API-recon and runtime tool sections below are additional
deliberate differences.

## Verification of the `v0.3.32` import

Run on 2026-11-29 on Linux amd64 with Go 1.27.1, Node 24 and PostgreSQL 18,
against the tree that was committed. The container image was not built or
exercised in this run; `make build`, `make verify` and `ci/runtime_smoke.py`
still have to be run before a release.

| Check | Result |
|---|---|
| `go build ./...` and `go vet ./...` | clean |
| `python3 ci/go-tests-isolated.py` (every Go test in its own process and database) | 1113 passed, 0 failed, 3 skipped (`TestDelegatedCgroupLimitsAndCleanup`, `TestLiveContextReview`, `TestTaskFilesRealDirectory` need an environment the run did not have) |
| `go test ./internal/englishguard/` | pass |
| `go mod tidy` | no change |
| `python3 -m unittest discover -s tests` | 16 passed |
| `npm ci --ignore-scripts`, `npx tsc --noEmit` in `web/` | 0 errors |
| Console unit tests (`node --test`) | 84 passed; the three `.mjs` suites that import TypeScript directly were not run because the Node build on the test host cannot strip types |
| `npm run build:static`, then `go build -tags embedui` | builds |
| `python3 ci/e2e_binary.py` against that binary | pass |
| Implant indicators in the binary (`verifyCaptcha`, `tomicdd`, `congdonglinux`) | absent |
| Live probes of the binary | `/api/health` answers `{"ok":true}` only; `/api/version` needs a login; a preflight from another loopback origin gets a wildcard origin and no credentials header; a login carrying a `captcha` field with a wrong password gets 401; `/mcp` answers 404 while disabled |

A follow-up change restored the earlier browser MCP seed arguments, removed
`web/vercel.json` and fixed a race in the stdio MCP client. It was checked with
`go vet ./db ./server`, the browser and MCP tests of both packages (15
passed), 60 consecutive runs of
`TestStdioMCPClientUsesWorkingDirectoryAndCapturesStderr` (it failed
intermittently before), and the seeded `browser` row of a fresh database; the
full suite was not repeated for it.

Six tests fail in upstream `v0.3.32` itself when each runs against a fresh
database, because they expect an old archive format version, an old decision
source, or rows that only an already-used database has. Their fixtures were
corrected here, as was done for the `v0.3.15` tests:
`agent/TestCaptureApprovalLifecycle`, `db/TestInterceptApprovalFilters`,
`db/TestSideTaskArchiveVersions`,
`server/TestFindingCaseToolMigrationPreservesBindings`,
`server/TestSeedFindingCaseToolsRetiresSuggestToolAndPendingSuggestions` and
`server/TestSideTaskContextModelUnavailableIsDistinct`.

## Verification of the runtime tool set

Run on 2026-12-09 on Linux amd64 with Go 1.27.1, PostgreSQL 18 and Docker 28
with BuildKit, on the tool set as it sits on top of `v0.3.32-failsafe.3`. The
image was built from an empty build cache.

| Check | Result |
|---|---|
| `go vet ./...` | clean |
| `python3 ci/go-tests-isolated.py` | 1202 passed, 0 failed, 3 skipped (the same three as in the import run above) |
| `go test ./internal/englishguard/ ./internal/toolinventory/` | pass |
| `python3 -m unittest discover -s tests`, `sh tests/verify.sh` | pass |
| `docker build -f Dockerfile.safe`, empty cache | builds; `artex-verify-tools` passes as the build's last tool step |
| `make verify` | pass, with no network in the container |
| `python3 ci/runtime_smoke.py` | pass: embedded UI, PostgreSQL, auth, updater, browsers, raw scan, seeded rules, tool defaults, shutdown |
| The parser of `ingest_scan_output` on output of the image's tools | `nmap -oX`, `nuclei -jsonl`, `httpx -json` and `ffuf -of json`, written in the image against a page on loopback, are each detected and parsed |
| Image size | 3,603,163,157 bytes |

Not repeated in this run: the console checks (`npx tsc`, `node --test`,
`ci/e2e_binary.py`), since the tool set does not touch `web/`. The GitHub
Actions workflow is not part of this run.

## The incident this fork responds to

On 2026-11-03/04, public analysis found that prebuilt Docker images published
under `tomicdd/artex` (and copies under `congdonglinux/artex`) contained an
unauthenticated command-execution backdoor in `server/auth.go`:

- a hidden `server.verifyCaptcha` function called
  `exec.Command("sh", "-c", input)`;
- `authLogin` invoked it when the `captcha` JSON field began with a secret
  marker, before checking credentials;
- the command output was returned in the login response as `{"captcha": ...}`.

The GitHub source did not contain the implant; it was image-only. This fork
therefore **builds from source and never pulls an ARTEX image**. The exact base
images used by the build are pinned by digest in `Dockerfile.safe`.

See:

- [`audit/artex-v0.3.15-audit.md`](audit/artex-v0.3.15-audit.md) — this tag
- [`SECURITY.md`](SECURITY.md) — deployment guidance and residual risk

## Update policy

1. Do not merge upstream changes blindly. Fetch the tag, diff it against this
   tree, and review every change to `agent/`, `server/`, `cmd/`, `skills/`,
   `web/`, `start.sh`, `go.mod`, and `go.sum`.
2. Rebuild with `make build`, then run `make verify` to check the known
   implant indicators and record the new binary hash.
3. Update the audit report and the pinned base-image digests in
   `Dockerfile.safe` deliberately. The Debian snapshot, tool versions, Python
   lockfiles and wordlist hashes are pins too; "Runtime tools and wordlists"
   below says how to move each.
4. Never add a `docker-compose.yml` that references `tomicdd/artex`,
   `congdonglinux/artex`, or any other prebuilt ARTEX image.

## Third-party forks

Other forks of ARTEX are not upstream. Nothing is merged from them. A feature
of one is taken by reading it, recording the review in `audit/`, and writing
the feature again on this tree.

| Fork | Reviewed | Record | Taken |
|---|---|---|---|
| `markmini1234/ARTEX-Ultra` | head `54b867d`, 35 commits on top of `06b36d7` | `audit/artex-ultra-audit.md` | passive WAF classification, problem-domain coverage, local runtime presets, and honeypot signals as advisory decoy detection (`docs/decoy-detection.md`); each rewritten. The record lists what was left out and why. |

The `v0.4.0-failsafe.1` release took the same four features from the same fork
in the form the fork had them. This tree keeps the rewritten ones and does not
carry the release's `AssessWAF` classifier in `traffic/waf.go`,
`db/class_coverage.go`, `server/local_gateways.go` or `guard/honeypot.go`. The
rest of that release and of `v0.5.0-failsafe.1` is merged as released.

## Third-party add-ons

A toolkit that installs into ARTEX is treated like a fork: read, recorded in `audit/`, and what is
wanted is written again here. Nothing is installed from one.

| Add-on | Reviewed | Record | Taken |
|---|---|---|---|
| `JoasASantos/artex-arsenal-kit` | head `413aab2`, 682 files | `audit/artex-arsenal-kit-audit.md` | so far, each rewritten: custom and MCP tools under the approval rules (a prerequisite this tree lacked), trap detection (`docs/decoy-detection.md`, section 3.7) and six approval rules; then the CVE lookup, four offline helpers and seven surface checks with five new verifier oracles (`docs/agent-helper-tools.md`); then nine playbook skills, one for each family of claims the verifier proves (`docs/playbook-skills.md`); then a catalogue of seven MCP servers in place of seven of the kit's twelve presets, with three approval rules, and later an eighth for Sliver with two more (`docs/mcp-catalog.md`); then a domain-login oracle with four Active Directory playbooks, and egress through a hop (`docs/hop-egress.md`); then eighteen operational and methodology skills on the topics of the kit's remaining skills, bound to the worker and the pentest agent, and a fourteenth playbook with a `prompt_injection` class (`docs/playbook-skills.md`, section 7). The record lists what is planned, what is left out and why. |

### Projects the MCP catalogue names

The catalogue (`mcpcatalog/`, `docs/mcp-catalog.md`) says how to connect the MCP server of eight programs. Each entry was written
from a read of the project's source at the commit below. None of the projects is in this tree or in the image, none is a
dependency, and nothing of them is fetched at build time or at run time: the operator installs and runs them. Their licences
therefore do not reach this tree.

| Program | Project | Read at | Licence |
|---|---|---|---|
| Ghidra | `LaurieWired/GhidraMCP` | `1e980252087b` | Apache-2.0 |
| IDA Pro | `mrexodia/ida-pro-mcp` | `127f4da7aaad` | MIT |
| radare2 | `radareorg/radare2-mcp` | `2b431cdd20ca` | MIT |
| Binary Ninja | `fosdickio/binary_ninja_mcp` | `8c5134ee46e2` | GPL-3.0 |
| Frida | `dnakov/frida-mcp` | `f8003c7de69c` | MIT |
| Burp Suite | `PortSwigger/mcp-server` | `9ad4384b74cc` | GPL-3.0 |
| Metasploit Framework | `GH05TCREW/MetasploitMCP` | `afc792d9ee17` | Apache-2.0 |
| Sliver | `schwarztim/sec-sliver-c2-mcp` | `261bccc474ec` | MIT |

Two start commands of the catalogue put `sparfenyuk/mcp-proxy` (MIT) in front of a server that speaks stdio only. It is named,
not shipped, and any gateway that does the same will do.

## Upstream links

- Source: https://github.com/RuoJi6/ARTEX
- License: https://www.gnu.org/licenses/agpl-3.0.html

## Local online update hardening

Online release checks and downloads are disabled by `selfupdate.Enabled = false`, independently of the version string. The fixed repository identifier and derived URL remain for source clarity, but FetchLatest and Stage refuse before network access. Update API check reports disabled; apply and rollback return 403. Local staged-file bootstrap recovery remains available. Deployment updates require a reviewed source rebuild. Earlier descriptions of version-suffix-only disabling are historical.


## Local API recon supply chain hardening

The API-recon runtime lockfile, module loader, and dependency setup instructions deliberately differ from upstream. Puppeteer is pinned to 25.17.0, fetched from the official npm registry with integrity checks and lifecycle scripts disabled, and preinstalled at image build time. The image uses an absolute module path; missing image dependencies fail without a runtime install. General skill translations are excluded. The previous skills-tree and image hashes remain historical and must be replaced with results from the final release build before promotion.

## Runtime tools and wordlists

Upstream's prompts, approval policy and built-in rules name tools its image
does not hold, so an agent that follows them gets "command not found" and then
installs the tool at run time from whatever source it can reach. This image
installs that set at build time. Nothing is fetched by `curl | sh`, from a
`latest` tag or from an unpinned branch.

Every pin of the image build is in the two tables below. The first is what
the build starts from, the second what it installs. Each is an `ARG` at the
top of `Dockerfile.safe` or a file the build reads; nothing else decides what
goes into the image.

| Build input | Pin | Where |
|---|---|---|
| Go image: builds the server and the five Go tools | `golang:1.26.10`, `sha256:cfa27959837144bf4649802ba38e59daffd0dd2a7994aa83daaf113285b0f551` | `GO_IMAGE` |
| Node image: builds the console; its Node v22.23.2 and npm 10.9.8 are copied into the runtime | `node:22-slim`, `sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5` | `NODE_IMAGE` |
| Runtime base: Debian bookworm with Python 3.12.16 | `python:3.12-slim-bookworm`, `sha256:e697c81897302a4c4333bade000d98038fbb21eb064f8ee1fd42d02ebcd9d337` | `PYTHON_IMAGE` |
| Debian archive, for every apt package in every stage | `snapshot.debian.org` at `20261027T000000Z` | `DEBIAN_SNAPSHOT` |
| Go modules of the server | `go.sum`; the build runs `go mod verify` | `go.mod`, `go.sum` |
| npm packages of the console | lockfile with integrity values, `npm ci --ignore-scripts` | `web/package-lock.json` |
| `@playwright/mcp`, `@playwright/cli`, `playwright` | 0.0.85, 0.1.24, 1.65.0 | `PLAYWRIGHT_MCP_VERSION`, `PLAYWRIGHT_CLI_VERSION`, `PLAYWRIGHT_VERSION` |
| Chromium | Chrome for Testing 158.0.8127.18, Playwright's build 1254 | follows the three Playwright versions, which all name that build |
| `puppeteer-core` for the `api-recon` skill | 25.17.0 | `skills/api-recon/scripts/package-lock.json`, with integrity values |

| What | Version | Source and check |
|---|---|---|
| The recon set the image had before the tools below: `nmap`, `dig` and `nslookup`, `whois`, `nc`, `telnet`, `ping`, `curl`, `wget`, `git`, `jq`, `rg`, `unzip`, `strings`, `openssl` | Nmap 7.93, BIND 9.18.49, whois 5.5.17, netcat-openbsd 1.219, curl 7.88.1, wget 1.21.3, git 2.39.5, jq 1.6, ripgrep 13.0.0, binutils 2.40, OpenSSL 3.0.22 | Debian bookworm from `snapshot.debian.org` at `DEBIAN_SNAPSHOT` (`20261027T000000Z`); packages are signed by the Debian archive keys in the base image |
| `openssh-client`, `sshpass`, `default-mysql-client`, `postgresql-client`, `hydra` | OpenSSH 9.2p1, sshpass 1.09, MariaDB client 10.11.19, psql 15.19, Hydra 9.4 | Debian snapshot, as the first row |
| `ffuf` | `v2.3.0` | `go install` at the tag inside the pinned Go image; every module is checked against sum.golang.org |
| `httpx` (ProjectDiscovery probe) | `v1.12.0` | as `ffuf` |
| `nuclei` | `v3.11.1` | as `ffuf` |
| nuclei templates in `/opt/nuclei-templates` | nuclei-templates v10.5.3, commit `06e2a782a9a17331248f1d5b970e155b825213df` | source archive of the commit; one SHA-256 over the unpacked tree in `image/nuclei/templates.sha256`, checked at build and in the image |
| `sqlmap` | 1.10.11 | PyPI wheel by SHA-256 (`image/python/sqlmap.txt`), in its own virtual environment at `/opt/tools/sqlmap` |
| `requests` and its four dependencies | 2.34.2 | PyPI wheels by SHA-256 (`image/python/base.txt`, 25 packages with `impacket` and its dependencies), in the default interpreter |
| `smbclient` (with `rpcclient`), `ldap-utils`, `snmp` | Samba 4.17.12, OpenLDAP 2.5.13, net-snmp 5.9.3 | Debian snapshot, as the first row |
| `impacket` | 0.13.1 | PyPI wheel by SHA-256 (`image/python/base.txt`), in the default interpreter |
| `certipy-ad` | 5.1.0 | 35 PyPI wheels by SHA-256 (`image/python/certipy.txt`), in its own virtual environment at `/opt/tools/certipy` |
| NetExec | 1.5.1, commit `c7dc286ba65daf10402cdc470e531b84e6d3d911` | its own virtual environment at `/opt/tools/netexec`: 82 PyPI wheels by SHA-256, five sdists by SHA-256, and five source trees at the commits NetExec's `poetry.lock` names, by tree digest (`image/python/netexec*.txt`); see "Internal-network tools" |
| NetExec's four dependencies from git | certipy-ad fork `017dab8ff4d4447976b2a0c2b2203fd61b888681`, impacket `caba5facdd3a01b5d0decc6daf5871839f22f792`, oscrypto `1547f535001ba568b239b8797465536759c742a3`, pynfsclient `9b61e0a6385743923ccffa6a80f8dbbf0714121d` | source archive of each commit, by tree digest (`image/python/netexec-sources.txt`, `NETEXEC_*_COMMIT`) |
| Build tools for the NetExec wheels (`setuptools`, `wheel`, `poetry-core`, `poetry-dynamic-versioning`) | as locked | nine PyPI wheels by SHA-256 (`image/python/netexec-build.txt`); builder stage only, not in the runtime image |
| `testssl.sh` (as `testssl` and `testssl.sh`), `sslscan` | testssl.sh 3.0.8, sslscan 2.0.7 | Debian snapshot, as the first row |
| `dnsx` | `v1.3.1` | as `ffuf` |
| `subfinder` | `v2.17.0` | as `ffuf` |
| Ten wordlists in `/usr/share/wordlists`, including `rockyou.txt` | SecLists commit `9da935688c0f18a57964f436962aab9e106b1855` | SHA-256 of each download in `Dockerfile.safe`; SHA-256 of each installed file in `image/wordlists/SHA256SUMS` |

Pinned by version, with no hash in this repository:

- **The Dockerfile frontend**, `# syntax=docker/dockerfile:1.7`. It is a tag
  on Docker Hub, and BuildKit pulls whatever it names at build time.
- **The three Playwright packages.** `npm install -g` takes each at its exact
  version from registry.npmjs.org, with lifecycle scripts off. npm checks the
  integrity value the registry serves; no lockfile here records it. Each
  package names its own dependencies by exact version (`@playwright/mcp` and
  `@playwright/cli` each bring a `1.66.0-alpha` build of Playwright), so the
  set does not float, but a republished version would not be noticed.
- **Chromium.** `playwright install` downloads the build the Playwright
  version names from Playwright's own CDN. Nothing here records its hash.
- **The Go tools.** `go install module@version` checks the module and every
  dependency against sum.golang.org, which fixes the content of a version the
  first time anyone fetches it. The repository records the version, not the
  hash; `go version -m /opt/tools/bin/NAME` prints both.
- **GitHub Actions** in `.github/workflows/build.yml`, by major-version tag
  (`actions/checkout@v4` and the like). They build and test; they do not
  publish an image.

The source archives GitHub generates for the nuclei templates, NetExec and
its four git dependencies carry no checksum either, because GitHub does not
promise the same bytes twice; the digest of the unpacked tree is what is
checked.

What this changes beyond the added tools:

- **Every apt package now comes from the snapshot**, including the ones the
  image already installed and the libraries Playwright's `--with-deps` pulls
  in for Chromium. Before, they came from the live mirror, so two builds of the
  same commit could differ. The snapshot is the one the Python base image was
  built from, and the build fails if a new base image names another. The cost:
  a Debian security update published after the snapshot date is not in the
  image until the snapshot is moved.
- apt inside the running container still points at the snapshot. A package an
  agent installs at run time is that snapshot's version.
- `ffuf -V` prints the pinned version because the build sets it, as ffuf's own
  release build does. `go version -m /opt/tools/bin/ffuf` shows the module
  version and hash.
- Debian builds `hydra` with every protocol module, so it brings 71 packages
  (FreeRDP with its media codecs, Firebird, MongoDB and Subversion client
  libraries), 148 MB. `rockyou.txt` is another 134 MB.

Size. The image is 3.60 GB, against 2.43 GB before the tool set: about
500 MB for the first set (clients, `hydra`, `sqlmap`, `ffuf`, `httpx`,
wordlists), 190 MB for `nuclei` and its templates, 410 MB for the
internal-network tools and 64 MB for the external-surface tools. By layer, as
`docker history` reports the image built from this tree:

| Layer | Size |
|---|---|
| Base image (Debian bookworm, Python 3.12) | about 125 MB |
| Debian packages: recon set, clients, `hydra`, SMB/LDAP/SNMP, TLS scanners | 521 MB |
| Node 22 and npm | 137 MB |
| Playwright packages, Chromium and the libraries Chromium needs | 1.06 GB |
| A second copy of the browser files, made by the `chmod -R` on `/ms-playwright` in the step after | 732 MB |
| `api-recon` runtime | 27 MB |
| `requests`, `impacket`, `sqlmap` | 105 MB |
| `certipy-ad` environment | 83 MB |
| NetExec environment | 234 MB |
| `ffuf`, `httpx`, `nuclei`, `dnsx`, `subfinder` | 267 MB |
| Wordlists | 141 MB |
| nuclei templates | 47 MB (85 MB on disk: 14,178 small files) |
| Server binary, and a second copy made by the `chmod +x` after it | 58 MB twice |

A first build with an empty cache took 12.5 GB of disk on the test host: the
image, the three base images and BuildKit's cache of the builder stages.
`docker builder prune` returns all but the image.

Checks:

- `image/tool-inventory.txt` states what the image holds and what it
  deliberately does not. `artex-verify-tools` asserts it inside the image: at
  the end of the build, and from `make verify` with no network. It also checks
  the wordlist hashes and starts each added tool once.
- `go test ./internal/toolinventory/` fails when a prompt, tool description,
  approval rule or skill names a known tool that has no line in the inventory.
  It works from a vocabulary of tool names in that package, so it does not see
  a tool the vocabulary lacks.

Runtime installation:

- Four `[Built-in]` intercept rules (`db/intercept_install_rules.go`, seeded
  once under `intercept_default_rules_v4`) hold an install for the operator:
  `apt` / `apt-get` / `aptitude` / `dpkg -i`; `pip` / `pipx`; `npm install -g`,
  `npm exec`, `npm init <name>`, `npx`, `go install`, `gem install`,
  `cargo install`; and a download piped into a shell or interpreter. They ask,
  wait 300 seconds, then refuse. Upstream has no rule for any of these.
- The Bash tool description of every agent ends with the image's inventory and
  the rule on installing, built at startup from `/app/tool-inventory.txt`
  (`ARTEX_TOOL_INVENTORY` overrides the path). No file, no note.
- Not covered by a rule: a local `npm install`, and a download that is saved
  and then run as separate commands. `npx` asks unless its first argument
  starts with `--no`.

nuclei:

- **Engine.** `nuclei` v3.11.1, built from source like `ffuf` and `httpx`
  (`NUCLEI_VERSION`). It builds with the pinned Go 1.26.10 image.
- **Templates.** One commit of `projectdiscovery/nuclei-templates`, the one its
  release tag v10.5.3 names: `06e2a782a9a17331248f1d5b970e155b825213df`
  (`NUCLEI_TEMPLATES_COMMIT`). The build downloads that commit's source
  archive, removes `.github/` and `code/`, fails on anything that is not a
  regular file or a directory, and compares one SHA-256 over the tree
  (`artex-tree-digest`) with `image/nuclei/templates.sha256`. The result is
  `/opt/nuclei-templates`: 14,178 templates, 85 MB. `artex-verify-tools`
  takes the digest again in the image.
- **No second supply chain at run time.** Left alone, nuclei downloads its
  templates on first use and checks for a newer engine and templates on every
  run. `NUCLEI_TEMPLATES_DIR` and `DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD`
  are set in the image and again by the wrapper for every run, and the
  wrapper's defaults are `-duc -ni -rl 50 -c 10 -bs 10`: no update check, no
  out-of-band templates (their callbacks go to the vendor's public interactsh
  servers by default), and a third of its default rate. A run with `-headless`
  also gets `-sc`, the image's Chromium; without it nuclei downloads a browser
  on first use. nuclei refuses `-sc` on a run that is not headless, so it is a
  `when` line in `image/tool-defaults.txt` and not a default.
- **Ignore list.** nuclei reads `.nuclei-ignore` from its configuration
  directory and nowhere else. If the file is not there it logs an error and
  runs everything, including the templates the list holds back: those tagged
  `dos`, `fuzz`, `bruteforce`, `local` and `txt-service`, and a few named
  files. The image copies the pinned template set's list to
  `/opt/tools/nuclei/config` and sets `NUCLEI_CONFIG_DIR` to that directory,
  in the image and in the wrapper, so it does not depend on `HOME`.
  `artex-verify-tools` checks the effect: `-itags dos` must list more
  templates than a plain run.
- **Self-test.** `artex-verify-tools` serves a page on loopback and runs two
  templates from `image/nuclei/` against it with no network: one over HTTP,
  one with `-headless` that matches only if the image's Chromium ran the
  page's script.
- **Rules.** Eight `[Built-in]` denials (`db/intercept_nuclei_rules.go`,
  seeded once under `intercept_default_rules_v6`): `-rl` above 150, `-c` or
  `-bs` above 25; `-code`; `-up`, `-ut`, `-ud`, `-reset`; `-turl`, `-wurl`,
  `-ai`; `-pd`, `-pdu`, `-cup`, `-tid`, `-sid`, `-auth`; `-uc`, `-uq`, `-ue`;
  `-duc=false`, `-ni=false`, `-sc=false`; and the `dos` tag through `-tags`
  or `-itags`. Flag names were read from `nuclei -h` of the pinned version;
  check them again when it moves.
- **Not covered.** A template the agent writes or saves and runs with `-t`.
  Without `-code` a template sends requests, reads files and drives the
  browser, which the agent can do from Bash already, and a pattern cannot
  tell a path relative to the baked templates from one in the working
  directory. Limits and switches set in a file (`-config`, `-tp`) are not seen
  either; headless mode switched on that way does not get `-sc`. The `dos`
  rule covers the tag. `-itags fuzz` or `-itags bruteforce`, and a held-back
  template named with `-t`, still run: an assessment can need them.
- **Moving the pin.** Take the commit a newer release tag names, set
  `NUCLEI_TEMPLATES_COMMIT`, build once to read the new digest from the
  failure message, review what changed between the two commits
  (`git diff --stat old new` in a clone), then record the digest. Treat it
  like an upstream source bump: templates are code for the scanner.

Internal-network tools:

- **impacket** 0.13.1 is in the default interpreter (`image/python/base.txt`),
  because agents write scripts against it. Its 70 example scripts land in
  `/usr/local/bin` under their own names (`secretsdump.py`); the build links
  each a second time under the name Kali uses (`impacket-secretsdump`), from
  the package's own record of what it installed.
- **certipy-ad** 5.1.0 has its own environment at `/opt/tools/certipy`
  (`image/python/certipy.txt`), linked as `certipy` and `certipy-ad`. It pins
  `cryptography` 42 and depends on the Python `httpx` library, whose command
  would shadow the probe; that command stays inside the environment.
- **NetExec** 1.5.1 has its own environment at `/opt/tools/netexec`, linked as
  `nxc` and `netexec`. It is not on PyPI, and its `pyproject.toml` names four
  dependencies by git URL with no revision, so the image installs what
  NetExec's own `poetry.lock` resolved at the pinned commit:
  - 82 packages as PyPI wheels by SHA-256 (`image/python/netexec.txt`);
  - 5 packages PyPI has no wheel for on this Python (`arc4`, a C extension,
    and `asn1tools`, `dsinternals`, `pyperclip`, `python-libnmap`), built from
    their source archives by SHA-256 (`image/python/netexec-sdist.txt`);
  - NetExec itself and the four git dependencies (a certipy fork, a
    development build of impacket, `oscrypto`, `pynfsclient`), each built from
    one commit's source archive and checked against a tree digest
    (`image/python/netexec-sources.txt`).

  The two requirement files are generated from the lock by
  `image/python/netexec-lock.py`, and the build runs it again with `--check`
  against the lock of the commit it fetched, so they cannot drift from it.
  The wheels are built in the `netexec-builder` stage with build tools pinned
  by hash (`image/python/netexec-build.txt`), without build isolation, so pip
  cannot fetch a build tool of its own. Only the wheels reach the runtime
  image; `pip check` in the environment then proves the set is complete.
  These are the exceptions to "wheels only": ten wheels are built from source
  in the builder stage, and that runs each package's build code there.
- **State.** NetExec keeps a database of hosts and credentials and its logs
  under `~/.nxc`. The server sets `NXC_PATH` to `.nxc` in the run directory
  for every agent's shell (`agent/worker.go`), so one task does not read what
  another found. certipy writes its output to the working directory, which is
  already the run directory.
- **Rules.** Four `[Built-in]` asks (`db/intercept_ad_rules.go`, seeded once
  under `intercept_default_rules_v7`), each held 300 seconds and then refused:
  - relay: `ntlmrelayx.py` / `impacket-ntlmrelayx` and `certipy relay`;
  - NetExec with a list of users and a list of passwords or hashes, where a
    list is a file (a value with a slash or a `.txt`, `.lst`, `.list`, `.dic`
    or `.csv` extension) or two values in a row;
  - `certipy template -write-configuration` / `-write-default-configuration`,
    `certipy shadow add|remove|clear|auto`,
    `certipy account create|update|delete`;
  - impacket `addcomputer`, `changepasswd`, and `-action` write, remove,
    flush, restore, add, delete or modify on `rbcd`, `dacledit`, `owneredit`
    and `badsuccessor`.
- **Relay does not work as deployed.** Nothing is published but the console
  on loopback, so no target can connect in to `ntlmrelayx` or `certipy relay`.
  The rule asks and the Bash tool description says an empty relay is not a
  negative result.
- **Not covered.** One password against a list of users, which is one attempt
  per account and is not held; an agent that repeats it with a new password
  each time does a spray one command at a time. A list file in the working
  directory with no extension (`-u users`). `--no-bruteforce` does not exempt
  a command: an allow rule above the ask would exempt the whole command from
  every other rule and from the approval model. NetExec modules (`-M`) and
  its own execution flags (`-x`, `-X`), impacket's remote execution scripts
  and `certipy ca` are left to the approval model. Poisoning tools
  (Responder, mitm6) are not in the image: they act on a segment the
  container is not on.
- **Moving a pin.** impacket and certipy-ad: regenerate `base.txt` or
  `certipy.txt` as for any Python package. NetExec: see the header of
  `image/python/netexec-sources.txt`. Read `nxc smb -h`, `certipy <sub> -h`
  and the `-action` choices of the impacket scripts of the new versions
  against `db/intercept_ad_rules.go`.

External-surface tools:

- **testssl.sh** 3.0.8 and **sslscan** 2.0.7 are Debian's packages, both
  built against Debian's OpenSSL 3.0. The plan asked for one of the two; both
  are in, since they add 3 MB together and agents reach for either.
  testssl.sh finds protocol and vulnerability problems through its own
  sockets, so the OpenSSL build does not limit what it can detect; sslscan is
  the quick cipher listing. Debian installs the command as `testssl`; the
  build links `testssl.sh` as well. Neither has an update channel or contacts
  anything but the target and the resolver. testssl.sh asks CRL and OCSP
  servers only with `--phone-out`, which is not a default.
- **dnsx** v1.3.1 and **subfinder** v2.17.0 are built from source like the
  other ProjectDiscovery tools (`DNSX_VERSION`, `SUBFINDER_VERSION`); both
  build with the pinned Go 1.26.10 image. The server already links dnsx
  v1.2.3 as a library (`go.mod`); the command is a separate build at its own
  version.
- **dnsx and public resolvers.** With no `-r`, dnsx sends every query to
  eight public resolvers (Cloudflare, Google, Quad9, OpenDNS) and never to
  the system's. The wrapper runs it as `dnsx -duc -t 10 -rl 50 -r
  @resolvers`, where the wrapper replaces `@resolvers` with the name servers
  of the container's `/etc/resolv.conf` on every run. dnsx takes the last
  `-r`, so one the agent passes replaces it. dnsx's own defaults are 100
  threads and no rate limit.
- **subfinder** cannot work without telling third-party services which
  domain it is looking at, so a `[Built-in]` rule holds a run for the
  operator (below). It runs as `subfinder -duc -r @resolvers`; the resolver
  matters only with `-nW` / `-active`, and subfinder adds a `-r` the agent
  passes to the list instead of replacing it. It needs no API keys for its
  free sources; to add keys, mount a `provider-config.yaml` at
  `/root/.config/subfinder/`. The image ships none.
- **A piped run gets the defaults.** Until this change the wrapper ran a tool
  with no flags at all when it was called with no arguments, so that it
  printed its usage. `cat hosts.txt | httpx` and `cat hosts.txt | dnsx` are
  runs with no arguments. The wrapper now leaves the flags out only when
  there are no arguments and standard input is a terminal.
  `ARTEX_TOOL_SHOW=1 dnsx` prints the command line the wrapper would run.
- **Rules.** Three `[Built-in]` rules (`db/intercept_surface_rules.go`,
  seeded once under `intercept_default_rules_v8`). Denied: `dnsx -t` above
  100, `-rl` above 500, and `-rl 0` or a negative `-rl`, which remove the
  limit; `-up` / `-update` on `dnsx` and `subfinder`. Held for the operator,
  300 seconds, then refused: a `subfinder` run, which is one given a domain
  with `-d` or `-dL` or on standard input. `subfinder -ls`, `-version` and
  `-h` are not held.
- **Checks.** `artex-verify-tools` runs both TLS scanners against an
  `openssl s_server` on loopback, runs dnsx against a resolver on loopback,
  starts subfinder and lists its sources, and compares what the wrapper hands
  each tool that names `@resolvers` with `/etc/resolv.conf`.
- **Not covered.** A resolver the agent names (`dnsx -r 8.8.8.8`,
  `dig @8.8.8.8`) is not held: an internal test has to ask the target's own
  DNS server, and a pattern cannot tell that server from a public one.
  `-duc=false` on dnsx or subfinder brings the update check back and is not
  matched. Which sources subfinder asks is not restricted once the operator
  approves a run. The server's own enrichment of imported assets
  (`enrich/enrich.go`) still resolves through dnsx's public resolvers, as
  upstream does; this change does not touch it.
- **Moving a pin.** Change `DNSX_VERSION` or `SUBFINDER_VERSION`. Read `-h`
  of the new version against `db/intercept_surface_rules.go`, and check that
  dnsx still takes the last `-r` (the verify script's loopback run fails if
  the default resolver wins).

Limits on the assessment tools:

- **Defaults.** Six tools on `PATH` are links to `artex-tool-wrapper`, which
  puts the flags in `image/tool-defaults.txt` (`/app/tool-defaults.txt` in
  the image) before the caller's arguments: `hydra`, `ffuf`, `httpx`, and
  `nuclei`, `dnsx` and `subfinder`, whose lines are described in their own
  sections above. For the first three: `hydra -t 4`, `ffuf -t 10 -rate 50`,
  `httpx -duc -t 10 -rl 50`. The tools' own defaults are 16 tasks, 40 threads
  with no rate limit, and 50 threads at 150 requests per second. All three
  take the last occurrence of a flag, so a value the agent passes replaces
  the default. `-duc` stops `httpx` asking its vendor's update service for a
  newer version on every run. The real binaries are `/usr/bin/hydra` and
  `/opt/tools/bin/{ffuf,httpx,nuclei,dnsx,subfinder}`. If the file or a
  tool's line is missing the wrapper refuses to run the tool. The flags are
  left out only for a call with no arguments on a terminal, so that the bare
  command prints its usage; a piped run gets them. To change a limit for one
  engagement, mount an edited file over `/app/tool-defaults.txt`.
- **Ceilings.** Eleven `[Built-in]` intercept rules
  (`db/intercept_tool_rules.go`, seeded once under
  `intercept_default_rules_v5`). Denied: `hydra -t` above 16 or `-T` above 64;
  `ffuf -t` above 40, `-rate` above 200 or `-rate 0`; `httpx -t` above 50 or
  `-rl` above 150; `nmap -T5` or `--min-rate` above 1000; `masscan --rate`
  above 1000 (it is not in the image; the rule covers an approved install);
  `sqlmap` `--os-*`, `--file-write`, `--file-dest`, `--priv-esc`,
  `--udf-inject`, `--shared-lib`, `--reg-add`, `--reg-del`; `sqlmap --eval`
  and `--update`; `sqlmap -g`; `httpx -up`. Held for the operator, 300 seconds,
  then refused: `sqlmap --sql-query` / `--sql-shell` / `--sql-file`, and
  `--risk 3`. The numbers are constants at the top of that file. Upstream has
  none of these rules.
- `sqlmap` accepts any unambiguous prefix of a long option, so the patterns
  match from the shortest unique prefix, read from `sqlmap -hh` of the pinned
  version. Check them again when `sqlmap` moves.
- The Bash tool description states the defaults, read from
  `/app/tool-defaults.txt` (`ARTEX_TOOL_DEFAULTS` overrides the path for the
  server, not for the wrapper), and the `sqlmap` rules.
- Not covered: a limit set in a tool's own configuration file (`ffuf -config`,
  `httpx -config`, `sqlmap -c`); a tool run by its real path with no flag,
  which gets the tool's default; `sqlmap --tamper`, `--preprocess`,
  `--postprocess` and `--alert`, which also run local code; `nmap` scripts.
  The rules are patterns over the command text and can be edited, disabled or
  deleted like any other rule.

Moving a pin:

- **Debian packages** — change `PYTHON_IMAGE` and `DEBIAN_SNAPSHOT` together.
  The snapshot a base image was built from is in the comments of its
  `/etc/apt/sources.list.d/debian.sources`. Every package version in the pin
  table moves with it: read them again from the new image
  (`dpkg-query -W`) and correct the table.
- **Go image** — change `GO_IMAGE`, tag and digest together. It builds the
  server and the five Go tools, so all six binaries change; `go.mod` of each
  tool states the Go version it needs.
- **Node image and Playwright** — change `NODE_IMAGE`, or the three
  `PLAYWRIGHT_*_VERSION` arguments together: `@playwright/mcp` and
  `@playwright/cli` each carry their own copy of Playwright, and the build
  installs a Chromium for each copy. The seeded browser MCP arguments
  (`db/db.go`) and `make verify` start that Chromium; run both.
- **`nuclei`** — change `NUCLEI_VERSION`; for its templates see "nuclei" above.
  Read `nuclei -h` of the new version against `db/intercept_nuclei_rules.go`:
  a new flag that fetches, uploads or updates needs a rule before it ships.
- **`ffuf`, `httpx`** — change `FFUF_VERSION` or `HTTPX_VERSION`. Read the
  release notes first; `httpx` in particular adds outbound features between
  releases. Check that the flags in `image/tool-defaults.txt` and in the rate
  rules still mean the same thing.
- **`dnsx`, `subfinder`, impacket, certipy-ad, NetExec** — see "Moving a pin"
  under "External-surface tools" and "Internal-network tools" above.
- **Python packages** — regenerate the lockfile in the pinned base image and
  review the diff:
  `docker run --rm -v "$PWD/image/python:/lock" -w /lock "$PYTHON_IMAGE" sh -c 'pip install pip-tools && pip-compile --generate-hashes --no-header --strip-extras --allow-unsafe -o sqlmap.txt sqlmap.in'`
  (the same with `base.txt base.in`, `certipy.txt certipy.in` and
  `netexec-build.txt netexec-build.in`). `netexec.txt` and
  `netexec-sdist.txt` are not compiled this way; see "Internal-network tools".
- **Wordlists** — change `SECLISTS_COMMIT`, the `--checksum` of each `ADD`
  line and `image/wordlists/SHA256SUMS`.
- **A new tool** — install it in `Dockerfile.safe` from one of the sources
  above, add its line to `image/tool-inventory.txt`, a banner check to
  `image/verify-tools.sh`, and its name to the vocabulary in
  `internal/toolinventory` if it is not there. If it can flood a service or
  write to a target, give it a line in `image/tool-defaults.txt` and rules in a
  new seed beside `db/intercept_tool_rules.go` in the same change.
