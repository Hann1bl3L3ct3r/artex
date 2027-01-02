# Playbook skills

Fifteen skills that tell an agent how to test for one family of flaws, or one
phase of an Active Directory engagement, and how to end the test in a claim the
server proves (`docs/proof-carrying-findings.md`). Fourteen are the curated set
taken from the review of a third-party toolkit
(`audit/artex-arsenal-kit-audit.md`); the fifteenth, `playbook-cloud-credentials`,
came with a later oracle (section 8). Each was written for this tree.

A skill is a directory under `skills/` with a `SKILL.md`. An agent that can
see a skill is shown its name and description on every turn and loads the
instructions with the `Skill` tool when the work in front of it matches.

## 1. The set

| Skill | Claim classes | Oracles its claims use |
| --- | --- | --- |
| `playbook-code-execution` | `ssti`, `command_injection`, `code_injection`, `rce` | `computed_marker`, `oast_callback` |
| `playbook-query-injection` | `sqli`, `nosqli`, `xpath_injection`, `ldap_injection` | `computed_marker`, `boolean_differential`, `timing_differential` |
| `playbook-ssrf-xxe` | `ssrf`, `xxe` | `oast_callback`, `content_match` |
| `playbook-prompt-injection` | `prompt_injection` | `oast_callback` |
| `playbook-file-read` | `path_traversal`, `lfi`, `file_read` | `content_match` |
| `playbook-access-control` | `bola`, `idor`, `broken_access_control` | `identity_diff` |
| `playbook-xss` | `xss_reflected`, `xss_stored`, `xss_dom` | `browser_exec` |
| `playbook-credentials` | `default_credentials`, `weak_credentials`, `credential_reuse` | `auth_check` |
| `playbook-ad-enumeration` | `default_credentials`, `weak_credentials`, `credential_reuse` | `auth_check` (`ldap`, `smb`) |
| `playbook-ad-password-attacks` | `weak_credentials`, `credential_reuse` | `auth_check` (`ldap`, `smb`) |
| `playbook-ad-credential-access` | `credential_reuse`, `weak_credentials` | `auth_check` (`smb` with `nt_hash`, `ldap`) |
| `playbook-ad-privilege-escalation` | `credential_reuse`, `weak_credentials` | `auth_check` (`smb` with `nt_hash`, `ldap`) |
| `playbook-exposed-surface` | `cors_misconfiguration`, `open_redirect`, `graphql_introspection`, `public_bucket_listing`, `dns_zone_transfer`, `deprecated_tls` | `cors_grant`, `redirect_target`, `schema_introspection`, `bucket_listing`, `zone_transfer`, `tls_handshake` |
| `playbook-known-cve` | the class of the flaw a CVE describes | by class |
| `playbook-cloud-credentials` | `exposed_cloud_credentials` | `cloud_api_assert` |

Together they name every class the verifier knows and show a claim for every
oracle it has. A test holds that true (section 4), so a class or an oracle
added to the verifier without a playbook that teaches it fails the build.

The four `playbook-ad-*` skills share the credential classes and the
`auth_check` oracle with `playbook-credentials`; they are separate because a
domain engagement moves through distinct phases - enumeration, password
attacks, credential access and privilege escalation - and each ends the same
way, an `ldap` bind to prove a recovered password and an `smb` login to prove a
recovered NT hash by passing it.

## 2. What a playbook holds

Each has the same parts, in this order:

1. **Where to look**: the inputs and features where the flaw lives.
2. **Method**: numbered steps from a baseline to proof, with the payloads and
   the commands. Every program named is in the image
   (`image/tool-inventory.txt`). Every step stops at proof: arithmetic, a
   callback, one harmless read. What changes the target (writes, shells,
   denial of service) is left to the task's constraints.
3. **What is not this bug**: the look-alikes that produce false findings.
4. **Proof**: the claim, as JSON an agent can copy the shape of, and the rules
   that make the server accept it. Where a result of the method has no oracle
   (a forged token that is accepted, a login form, a blind stored script), the
   playbook says so and says how to report it without a claim.

What the playbooks add over the general guidance an agent already has is the
detail that decides whether a claim is proven. Some examples:

- A shell variable written with braces is read by the server as a placeholder
  and rejected, so a command injection payload uses `$IFS` without them.
- A payload inside base64 or a binary serialization cannot carry a
  placeholder, so that finding is reported without a claim.
- A forged token is not a second user and must not be offered to
  `identity_diff`, whose verdict tells the reviewer that two users were
  compared.
- `auth_check` sends one login with a wrong password, so the claim is left
  out where one failure locks the account.
- A stored script claim repeats the request that stores the payload and
  leaves a copy behind.

## 3. Who sees them

The fifteen playbooks are visible to the **worker** and to the **pentest**
agent in a new installation, and on an existing one from the first start after
the upgrade. Other agents do not get them: a planner plans, and an assistant
has no use for a test method.

The listing of the playbooks costs each of those agents about 4.2 KB of prompt
on every turn, the earlier `api-recon` entry included. The operational skills
of sections 7 and 8 add 2.6 to 2.8 KB, which makes 6.8 KB for the worker and
just under 7.0 KB (6,962 bytes) for the pentest agent. The `Skill` tool lists 8 KB in full (`MaxListing`) and
shows every skill past that by name only, so that the agent no longer knows
when to use it. A test therefore holds the default listing of every agent to
7 KB (`MaxListing` less `ListingReserve`, section 4), which leaves 1 KB, four
or five skills, for what the operator adds. The pentest agent's default
listing is within 40 bytes of that line, so adding another default skill for
these agents, or widening a description, means trimming one first. A playbook
itself is between 4 and 7 KB and is loaded only when the agent asks for it;
once loaded it stays in the conversation.

To switch one off, open the **Skills** page of the console, select the skill
and switch it off for the agent. The choice is kept: default
bindings are made once for each skill and agent, recorded in the setting
`builtin_skill_visibility_seeded`, and never made again. Before this record
existed, a default binding that an operator removed came back at the next
start; that is fixed with this change.

A skill directory can be replaced by mounting your own over `/app/skills`
(`docker-compose.safe.yml`). A mounted directory that lacks the playbooks
leaves their bindings pointing at nothing, which is harmless.

## 4. The rules, and the test that holds them

`internal/skillcheck` reads `skills/` the way the server does and fails the
tests when a rule is broken. For every skill:

- the frontmatter parses and has a name and a one-line description;
- the description is at most 500 bytes, the length at which the `Skill` tool
  cuts it;
- the directory name is one the server accepts.

For a playbook (a directory named `playbook-*`), in addition:

| Rule | Why |
| --- | --- |
| The frontmatter name is the directory name | The name an agent passes to `Skill` is the name the operator sees and binds. |
| Printable ASCII only | The repository's English and ASCII rule for shipped text. |
| No fill-in field such as `{target}` | The toolkit's files were prompt templates of another framework; a field nobody fills in reaches the agent as text. |
| No placeholder but the verifier's | A claim that holds any other is rejected (`verify.Placeholders`). |
| At least one claim, and every claim shown passes `verify.ParseClaim` and `Validate` | A playbook ends in proof, and an example the verifier rejects teaches the agent to write claims that fail. |
| An identifier with an underscore in running text is a tool, a parameter, a class or an oracle of this build | A tool that is renamed or removed does not stay in a playbook. The set is read from the tool definitions, not listed by hand. |
| At most 10 KB | A loaded playbook is paid for on every later turn. |

Across the set:

- every class of `verify.Classes()` is named and every oracle of
  `verify.BuiltOracles()` has a claim;
- every skill bound by default exists, every playbook is bound to the worker
  and the pentest agent, and the default listing of an agent leaves 1 KB of
  what the `Skill` tool shows before it drops descriptions.

`internal/toolinventory` already reads the Markdown under `skills/` and fails
when it names a program the image does not hold.

| Test | What it holds |
| --- | --- |
| `TestShippedSkillsFollowTheRules` | the rules above, on the files in the repository |
| `TestPlaybooksCoverWhatTheVerifierProves` | classes and oracles are covered |
| `TestDefaultBindingsMatchTheSkillsOnDisk` | bindings, and the listing as the `Skill` tool builds it |
| `TestCheckPlaybook`, `TestCheckSkill` | each rule finds a file written to break it |
| `TestBuiltinSkillsAreBoundByDefault` (`db`) | a new database has the bindings |
| `TestASkillSwitchedOffStaysOffAcrossRestarts` (`db`) | a removed binding stays removed |
| `TestSkillVisibilitySeedHandlesNewSkillsAndOldDatabases` (`db`) | a skill added later is bound once; a database from before the record is handled |

## 5. Writing another

1. Create `skills/playbook-NAME/SKILL.md` with `name: playbook-NAME` and a
   description that says what it tests and when to use it. Avoid a colon
   followed by a space in the description: it ends a plain YAML value, and a
   frontmatter that does not parse loads as a skill with no description.
2. Follow the four parts of section 2. Write tools in running text
   (`traffic_search`), and everything else that has an underscore as code.
3. End in a claim. If the flaw has no oracle, the playbook belongs with the
   verifier work that adds one, not in this set.
4. Add the directory to `builtinSkillVisibility` in `db/db.go`.
5. Run `go test ./internal/skillcheck/... ./internal/toolinventory/...`.

## 6. What is not covered

- No playbook was run by a live model against a target. The tests prove the
  claims are well formed and the tools exist; they do not prove an agent
  follows the method well.
- The claims in the playbooks are validated in structure. Whether an oracle
  proves such a claim against a real target is the subject of the verifier's
  own tests (`docs/proof-carrying-findings.md`, section 11).
- Areas the verifier has no oracle for have no playbook: host privilege
  escalation and lateral movement, cloud identity, containers, mobile
  applications, source review, reverse engineering, exploit development and
  post-exploitation. They have a skill of another kind (section 7), which
  ends in a finding that says the server could not check it.

## 7. The operational skills

Eighteen more skills are in the `skills` directory. They are not playbooks:
none ends in a claim of its own, the playbook rules of section 4 do not apply
to them, and the general checks do (a name, a description within the limit,
ASCII, no tool this build lacks).

| Skill | What it is for |
| --- | --- |
| `end-to-end-pentest` | The phases of a whole engagement and the gate between each. |
| `pentest-web-methodology` | Coverage and order for a web application, and which playbook proves each class. |
| `pentest-internal-network` | Discovery and enumeration of an internal network, and which Active Directory playbook proves each class. |
| `bugbounty-hunter` | Working inside the rules of a bounty program. |
| `recon-oneliners` | Rate-capped commands for passive and active recon. |
| `cloud-infra-security` | Cloud inventory, least privilege from the outside in, host privilege escalation. |
| `container-security` | An image as data, then verification, then escape conditions in a lab. |
| `mobile-security` | Static and dynamic review of an Android or iOS application and its API. |
| `code-audit` | Source review from entry point to sink, with a path for every finding. |
| `reverse-engineering` | Binaries, packages, firmware and protocols. |
| `exploit-development` | From a confirmed flaw to a minimal, reproducible exploit. |
| `post-exploitation` | What follows a foothold, inside the rules of engagement. |
| `ai-redteam` | Testing a model or an agent; the callout case goes to `playbook-prompt-injection`. |
| `red-team-operations` | Adversary simulation against agreed objectives. |
| `c2-operations` | Working with a C2 server the operator runs; Sliver is offered as an MCP catalogue entry, and none ships in the image. |
| `redirector-operations` | When to ask for a hop, and what a hop does and does not carry (`docs/hop-egress.md`). |
| `stealth-fingerprint` | What a request gives away, and pacing. |
| `decoy-honeypot-detection` | Reading a target for traps with `decoy_check` (`docs/decoy-detection.md`). |

**What they have in common.** Each starts from the task's scope and says that a
refusal by the platform is not a defence of the target and is not worked
around. Each sends a finding of a class the verifier proves to the playbook
for that class. For everything else it tells the agent to report through the
finding workflow and to say in the finding that the server could not check it:
the evidence is the recorded commands, requests and responses, not a verdict.

**Who sees them.** The worker and the pentest agent, like the playbooks: in a
new installation, and on an existing one from the first start after the
upgrade. `end-to-end-pentest` plans a whole engagement and goes to the pentest
agent only, because a worker executes one intent. The planner gets none. To
let it plan from a route map, switch `pentest-web-methodology`,
`pentest-internal-network` or `end-to-end-pentest` on for it on the **Skills**
page; that is left to the operator because it changes how every task is
planned and no live run stands behind it.

Each description is one short sentence and a trigger, 101 to 133 bytes. It was
longer as first written, and all eighteen did not fit beside the playbooks;
four were trimmed again to make room for the additions of section 8. The
listing is paid for on every turn and now holds thirty-four skills for the
worker and thirty-five for the pentest agent (section 3). A skill an
installation has no use for can be switched off for an agent on the same page,
and stays off.

**Programs that are not in the image.** Several skills name programs this
image does not ship: `adb`, `frida`, `objection`, `jadx` and `apktool`
(mobile), `trivy`, `syft`, `grype`, `docker` and `kubectl` (containers),
`aws`, `az` and `gcloud` (cloud), `radare2`, `gdb`, `binwalk`, `readelf`,
`nm` and `objdump` (binaries), and a C2 server. A skill first uses such a
program behind a `command -v` check and says what to do without it. The test
of `internal/toolinventory` holds only the names in its vocabulary, so it
does not see these.

**Where they come from.** The topics are those of the skills of
`JoasASantos/artex-arsenal-kit` that the review first left out
(`audit/artex-arsenal-kit-audit.md`, section 5). The text was written here:
compared line by line with the kit at the reviewed commit, the eighteen share
skill names and four headings with it and no other line.

They were not run by a live model against a target either.

## 8. Later additions

Three changes came after the eighteen, on the same terms (scope first, a provable
sub-finding to its playbook, an honest "no oracle" note where the verifier has
none):

- **`osint-recon`** is a skill for passive reconnaissance in three phases,
  ordered by who learns of the target. The first tips no one: DNS through the
  engagement's resolver and the material already held. The second asks public
  records at third parties (`subfinder`, certificate transparency through
  crt.sh, whois, public code and paste sites) and needs the client's agreement
  to passive enumeration, which is what an operator gives when approving the
  `subfinder` run the built-in rule holds. The third is the network-space
  search engines (Shodan, Censys, FOFA, ZoomEye, Quake) and breach-exposure
  sources, which need the engagement to authorize the service by name: like
  `cve_lookup`, the skill refuses to send a client identifier to one otherwise
  and prefers the ranges the client owns. It is bound to the worker and the
  pentest agent by default, like the eighteen; the guard is text an agent
  reads, and only the `subfinder` rule enforces any of it, so visibility puts
  the skill in the default listing and the operator can switch it off per
  agent on the Skills page. `theHarvester` is named for a copy an operator
  installed, behind `command -v`; the image does not carry it, and the tool
  inventory records it as absent.
- **`cloud-infra-security`** gains a section of cloud IAM escalation primitives
  for AWS, Azure and GCP (PassRole and assume-role chains, policy self-grant and
  credential graft; managed-identity and role-assignment abuse; service-account
  impersonation and metadata SSH-key addition), each confirmed by exercising it
  and recorded with its reversal in the cleanup ledger, since none has an
  oracle. A standalone credential recovered along the way is different: its
  validity is provable, so the skill routes it to `playbook-cloud-credentials`.
- **`cloud_api_assert`** is a new verifier oracle, with the class
  `exposed_cloud_credentials` and the fifteenth playbook,
  `playbook-cloud-credentials`. It proves a recovered AWS, Azure or GCP
  credential is live by authenticating it at the provider's own endpoint and
  turning away a secret it mints for the same principal; an endpoint that
  authenticates the minted one too is refuted. It names no host (the provider
  maps to one built-in endpoint) and runs only behind the global
  `allow_cloud_credential_checks`, a switch on the console's settings page,
  because it carries the recovered secret to a third party. The playbook tells
  the agent which answers only an operator can change, so that it does not
  spend the claims of a finding on them. Over-broad IAM permissions still have
  no oracle. See `docs/proof-carrying-findings.md` for the oracle.

Neither skill adds a program to the image. Apart from `theHarvester`, both
name only tools already in the inventory. The Sliver C2 server is offered as
an MCP catalogue entry, not as a skill (`docs/mcp-catalog.md`).

Not verified for these additions: no skill was run by a live model, no real
cloud credential was accepted by a provider (the three endpoints were asked
with made-up credentials only, and turned them away), and no Sliver server was
connected.
