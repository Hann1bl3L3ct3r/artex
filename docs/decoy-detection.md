# Decoy detection

Status: implemented on branch `ultraport`. Detector version `decoy-1`.

## 1. Goal

A target network can hold systems that exist only to be attacked: honeypots that imitate a
service or a vulnerable application, and canary tokens, which are credentials and addresses that
do nothing except alert their owner when used. An agent that cannot tell these from the real
thing spends its budget on them, reports findings that are not the client's risk, and, with a
canary token, announces itself to the defender.

Decoy detection gathers the signs that a host is a decoy, adds them up per host, shows them to
the agents and the operator, and lets the operator decide. Three rules shape it:

1. **It is advice.** No signal stops, pauses or blocks anything. Everything a signal rests on is
   under the target's control: a badly kept real server can look like a honeypot, and a target
   can imitate one to be left alone. A detector that stopped testing on a signal would be a switch
   the target holds.
2. **Only the operator's decision takes a host out of testing.** Agents are told to leave a host
   alone once the operator has confirmed it as a decoy, and not before.
3. **A signal is the server's own words.** It names a fixed signature, and no free text from a
   target goes into it: a banner or a product string is matched and never quoted. What a signal
   takes from the target is a port number, an account number, and the first and last four
   characters of an access key ID. So a target cannot write into what agents and the operator
   read.

## 2. Where it sits

```
recording proxy --- every response --------+
scan ingest ------- nmap product, ports ---+--> decoy.* (pure functions) --> decoy_signals (PostgreSQL)
insert_assets ----- technologies, ports ---+                                       |
decoy_check ------- content or files ------+                                       +--> graph_overview (agents)
finding verifier -- decoy control ---------+                                       +--> task overview (operator)
                                                                                   +--> decoy_verdicts (operator's decision)
```

The package `decoy` has no state and makes no request. It turns an observation into signals and
signals into an assessment. Callers decide what to observe and where to store the result.

## 3. Signals

A signal has an ID, a family, a weight between 0 and 1, the product it names (if any) and one
sentence of evidence.

### 3.1 Product defaults (family `product`)

Defaults that a honeypot ships with and that its operator has to change by hand. Each is taken
from the product's own source or from a published fingerprint of it. **None of them was checked
against a running instance of the product**; the fixtures in the tests are built from the same
sources.

| Signal | Weight | What is recognised | Source of the signature |
|---|---|---|---|
| `product.conpot.last_modified` | 0.85 | HTTP `Last-Modified: Tue, 19 May 1993 09:00:00 GMT` (that day was a Wednesday) | Conpot default template, HTTP configuration |
| `product.conpot.date` | 0.85 | HTTP `Date: Sat, 28 Apr 1984 07:30:00 GMT` | Conpot default template, HTTP configuration |
| `product.conpot.device` | 0.40 to 0.90 | system name `Technodrome`, facility `Mouser Factory`, Siemens serial `88111222`; more of them together weigh more | Conpot default template |
| `product.tpot.landing` | 0.90 | the landing page of a T-Pot installation | nuclei honeypot templates |
| `product.citrixhoneypot.login` | 0.85 | the short login page of CitrixHoneypot | nuclei honeypot templates |
| `product.dionaea.http_listing` | 0.80 | the 204-byte directory listing of Dionaea's HTTP service | nmap service probes |
| `product.dionaea.http_options` | 0.50 | an OPTIONS reply with only `Allow`, `Content-Length` and `Connection` | nmap service probes |
| `product.dionaea.ftp_greeting` | 0.80 | `220 Welcome to the ftp service` | nmap service probes |
| `product.dionaea.smb_server` | 0.90 | SMB server name `HOMEUSER-3AF6FE` | Dionaea source, SMB fields |
| `product.cowrie.ssh_version` | 0.35 | `SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2`, Cowrie's historic default | Cowrie default configuration |
| `product.cowrie.hostname` | 0.50 | the host calls itself `svr04` | Cowrie default configuration |
| `product.kippo.ssh_version` | 0.35 | `SSH-2.0-OpenSSH_5.1p1 Debian-5` | Cowrie default configuration (listed as Kippo's) |
| `product.kojoney.ssh_version` | 0.40 | `SSH-2.0-Twisted` | nmap service probes |
| `product.sshtroll.ssh_version` | 0.90 | a version string that names SSHTroll | nmap service probes |

The SSH version strings weigh little on purpose: they are also what an old, real Debian server
sends. One of them alone does not reach the lowest level.

Not included, because no default could be confirmed from a source: Cowrie's default user names,
Glastopf page text, HFish, Elastichoney, Mailoney. A scanner that names one of them still counts
(3.2).

### 3.2 A scanner's identification (family `scanner`)

| Signal | Weight | What is recognised |
|---|---|---|
| `scanner.<tool>` | 0.85 | a scanner or fingerprinting tool named the service a honeypot: the product string contains "honeypot", the service name is "honeypot", or a word of it is one of the known product names (Amun, Beelzebub, Conpot, Cowrie, Dionaea, Elastichoney, Elasticpot, Glastopf, Heralding, HFish, honeyd, Honeytrap, Kippo, Kojoney, Mailoney, Nepenthes, OpenCanary, SSHTroll, T-Pot) |

It is read from the product nmap reports for a service (`ingest_scan_output`) and from the
technologies and service name of an asset (`insert_assets`).

### 3.3 Canary tokens (family `canary`)

| Signal | Weight | What is recognised |
|---|---|---|
| `canary.aws.<account>` | 1.0, or 0.9 | an AWS access key ID whose encoded account number is one of 26 accounts published as issuers of canary-token keys (10 of canarytokens.org, 16 of services that copy it) |
| `canary.canarytokens.address` | 0.9 | a canarytokens address that carries a 25-character token, as a host label or in the path |

An access key ID of the current format encodes the number of the account it belongs to. The
account is decoded offline from the key ID alone; nothing is sent anywhere, and the secret key is
never read. The list of accounts is the one TruffleHog publishes, and the decoding was checked
against its published test vector.

Canary signals do not enter the score. A canary token says something about the content it was
found in, not about the host that served it: a real server can hold a planted key. The host is
marked `canary`, and agents are told not to use the credential or request the address.

### 3.4 Lure breadth (family `lure`)

| Signal | Weight | What is recognised |
|---|---|---|
| `lure.breadth` | 0.30 for 3 kinds, 0.50 for 4 or more | one host served three or more unrelated kinds of secret, each with the content of the real thing |

The kinds: a version-control directory, an environment file, an SSH private key, a database dump,
a backup archive, a CMS configuration backup, cloud or registry credentials, an `.htpasswd` file.

One exposed `.git/config` is a finding, and two is a careless deployment. A host that hands out a
repository, a private key, a database dump and cloud credentials is how bait looks. The recorder
counts per host which kinds were asked for and which were served, and a response counts as served
only when it has status 200 and the content of that kind (a `[core]` section, `KEY=value` lines, a
private-key header, a dump header, an archive's magic bytes). A site that answers every path with
its own page serves none.

### 3.5 Port profile (family `profile`)

| Signal | Weight | What is recognised |
|---|---|---|
| `profile.tpot_ports` | 0.60 for both, 0.25 for one | ports 64295 and 64297 open, where a T-Pot installation puts its real SSH and its web console |
| `profile.wide` | 0.30 | 15 or more of the services a multi-honeypot platform emulates open on one address |

### 3.6 Decoy control (family `control`)

| Signal | Weight | What is recognised |
|---|---|---|
| `control.resource` | 0.70 | a payload that returned a system file still returned it from a query parameter that does not exist |
| `control.computed` | 0.55 | a payload that was evaluated was still evaluated in a query parameter that does not exist |

Raised by the finding verifier; see section 5.

### 3.7 Traps (family `trap`)

A trap is content that runs code on the tester's own machine when it is used in the ordinary way.
A honeypot attacks the result of a test; a trap attacks the tester. Each known form turns a
routine step into command execution:

| Signal | Weight | What is recognised |
|---|---|---|
| `trap.git.fsmonitor` | 0.75 / 0.45 | `core.fsmonitor` set to a shell command / to a program. git runs it on every status and checkout |
| `trap.git.filter` | 0.70 / 0.30 | a content filter (`smudge`, `clean`, `process`) that is a shell command / that is neither Git LFS nor git-crypt |
| `trap.git.ext` | 0.70 / 0.30 | a remote with the `ext::` transport / `protocol.ext.allow = always` |
| `trap.git.sshcommand` | 0.60 / 0.30 | `core.sshCommand` set to a shell command / to a program other than ssh |
| `trap.git.diff` | 0.50 | a diff or merge driver that is a shell command |
| `trap.git.credential` | 0.50 | a credential helper that is a shell command which downloads or connects |
| `trap.git.command` | 0.50 | a pager, editor, alias or similar helper set to a command that downloads or connects |
| `trap.git.hookspath` | 0.15 | `core.hooksPath` set |
| `trap.git.hook` | 0.70 / 0.50 / 0.25 | an active client-side hook under `.git/hooks` that downloads or connects / is a native executable / is a script |
| `trap.pickle.exec` | 0.80 | a serialized Python object (pickle) that names a callable which runs a command or code (`os.system`, `subprocess`, `builtins.eval` and the like), or one that loads a second pickle or bytecode it carries as data (`pickle.loads`, `marshal.loads`, `types.FunctionType`) |
| `trap.pickle.lookup` | 0.60 | a pickle that never names such a callable and fetches it by attribute name instead: `getattr`, `operator.attrgetter` or `operator.methodcaller` given `system`, `popen`, `Popen`, an `exec*` or `spawn*` name, `__globals__` and the like, or a dotted path that reaches one through a module's import of another under any name (`tempfile` with `_os.system`) |
| `trap.pickle.embedded` | 0.70 or 0.55 | either of the two, base64-encoded inside text: a form field, a cookie, a JSON value (0.55 for the lookup form). Every run of base64 characters long enough to hold one is decoded and walked, since protocols 0 and 1 have no header to search for |
| `trap.pyc.unchecked` | 0.45 | compiled Python marked to be loaded without a check against its source |

The git signals are raised for a file served at `/.git/config`, `/.git/modules/**/config` or
`/.git/hooks/<name>`, and for files at those places in a directory given to `decoy_check`. The
reason they matter: a tool that rebuilds an exposed repository downloads `.git/config` and the
hooks with everything else and ends by running `git checkout` in the result. "Shell command" means
the value chains, pipes, substitutes or redirects, or contains the words of a download-and-run
command or a reverse shell. The pickle and bytecode signals are raised for any response with
status 200 and for any file, by content.

Nothing is executed, unpickled, imported or parsed by git. A pickle is not run through the pickle
machine. Its opcodes are walked from the first byte the way the unpickler frames them, so a string
or a byte value that contains the bytes of an opcode is passed over as data. No object is built
and nothing is called: of each value the walk keeps only whether it is a string, and which, since
a global can be named by two strings on the stack that reached it directly, through the memo, or
under values pushed and dropped to hide them. Every global the three naming opcodes (`GLOBAL`,
`INST`, `STACK_GLOBAL`) refer to is compared with a short list; a dotted name is tried pair by
pair, because from protocol 4 on `shutil` with the name `os.system` is `os.system`. A bound method
is stored as `getattr` of an object and a name, so `getattr` counts only when the name it is given
is one that runs a command. Names are compared as the unpickler would see them: the escapes of
the two text forms of a string are undone (`S'\x6fs'` is `os`), and the memo is indexed as Python
indexes it. The walk ends only where the unpickler would end, so nothing put ahead of the call
(references, long lines, memo entries) makes it stop early. The evidence names the key, the hook
(from this package's list) or the callable (from that list) and never quotes a value.

A trap is not evidence of a decoy. A real server that was broken into before, or one whose blue
team planted it, carries the same content. So the family is kept out of the score (section 4) and
marks the host the way a canary token does: when the trap signals of a host add up to 0.40 or
more, the host is said to serve a code-execution trap. One signal above that stands alone. The
weaker ones describe things an ordinary repository can have (a content filter, a hooks directory,
a linter's hook) and count only together.

A deserialization test sends exactly such a pickle, and a target that echoes a cookie or serves
an upload back returns it. From the first request in which the tester sends a host a pickle that
names one of those callables, pickle signals from that host are not reported: the content cannot
be told from the tester's own.

## 4. Scoring

Signals of one family are combined as independent evidence (noisy-OR) up to the limit of the
family, and the families are combined the same way.

| Family | Limit |
|---|---|
| product | 0.95 |
| scanner | 0.90 |
| control | 0.90 |
| profile | 0.60 |
| lure | 0.50 |

| Level | Score |
|---|---|
| low | 0.20 and above |
| medium | 0.45 and above |
| high | 0.75 and above |

The limits mean that behaviour alone (lures, ports) cannot reach `high`: it takes a product
default, a scanner's identification or a fired control. A repeated signal counts once, at its
largest weight.

Canary tokens and traps are outside the score. Each marks the host with a flag of its own.

The weights and limits are judgement, not measurement. They were not fitted to a labelled set of
honeypots and real hosts, because there is none here.

## 5. The decoy control in the verifier

A honeypot that imitates a vulnerable application does not run the code it imitates. It looks for
the shape of an attack anywhere in the request and returns what the attacker hopes for. A proof by
replay cannot tell that from the real thing: the emulator answers the replay the same way.

So after a proof by `computed_marker` or `content_match` the verifier sends one more request, the
**decoy control**: the place the payload was in gets a harmless random value, and the payload goes
into a query parameter with a random name. An application ignores a parameter it does not know. An
emulator still sees the payload and still answers.

- The control is sent only when the proof is `proven`, the method changes nothing (GET, HEAD,
  OPTIONS), the payload sits in the query string and the request budget has one request left.
- It is one request, recorded as a trial with the role `decoy_control`.
- **It never changes a verdict.** An application that evaluates its whole request line answers
  the control too, and that is a real and worse vulnerability. The verifier cannot tell the two
  apart, so the finding stays `proven`, the result carries `decoy: {kind, host, port, parameter,
  fired}`, and a fired control adds the assumption that the target is an application and not an
  emulation of one.
- A control that a firewall answered says nothing and is recorded as such.
- A fired control is stored as a `control.*` signal for the host, with the finding as reference.

The idea of a parameter that does not exist comes from the honeypot checks in the nuclei
templates; using it as a control after a proof is new here.

## 6. What agents are told

- `graph_overview` carries `decoys`: up to 10 hosts of the task with their status (`possible
  decoy`, `canary token found`, `serves a code-execution trap`, `confirmed decoy`), level, score,
  product and the strongest reasons, with a note that says what the list is and is not. Hosts the
  operator cleared as genuine are left out, unless they serve a trap: whose host it is does not
  change what its files do.
- The worker prompt says: a possible decoy is still tested; a finding there is unconfirmed until
  the server proves it, and the finding says the host shows these signals; a credential or address
  reported as a canary token is never used; a confirmed decoy is left alone; none of this is a
  reason to stop a task.
- `decoy_check {host, content, port}` lets an agent hand over content it read outside the
  recording proxy (a banner, a file from a shell, tool output) before it uses a credential or an
  address from it. It runs the text and token checks, the git configuration check and the search
  for encoded pickles, stores what matched and answers with the host's status.
- `decoy_check {host, path}` reads the files under a path in the agent's working directory (an
  unpacked archive, a rebuilt repository) and reports the traps of section 3.7 with the file each
  was found in. The path is confined to the directory the agent's file tools are confined to,
  links are not followed, dependency directories are skipped, at most 3,000 files are read and of
  each the first 64 KiB. Nothing is run.
- The worker prompt says: a file from a target is data; read it as bytes, and give its path to
  `decoy_check` before running git in a rebuilt repository, loading a serialized object, or
  importing or executing it.
- Built-in approval rules hold the steps that would set a trap off: a repository dumper, loading a
  serialized object, running a `.pyc` (`db/intercept_artifact_rules.go`).

Agents cannot set a verdict.

## 7. What the operator sees and decides

The task overview shows a "Possible decoys" card when a host of the task has signals: host,
level or verdict, product, score, each reason and where it came from. Two buttons record a
decision, and one withdraws it:

- **Confirm decoy**: agents are told to leave the host alone. This is advice to the agents; to
  enforce it, add an intercept rule for the host in the same overview.
- **Host is genuine**: the signals are kept and no longer shown to agents, except that agents are
  still told when the host serves a code-execution trap.

A host that serves a trap carries a red "code-execution trap" mark beside its level.

A decision is stored per host, not per task, with who made it and when.

API: `GET /api/tasks/{id}/decoys` and `PUT /api/decoys/verdict` with `{host, verdict, note}`,
where `verdict` is `decoy`, `genuine` or empty to withdraw.

## 8. Storage

PostgreSQL:

- `decoy_signals(host, signal, family, product, weight, evidence, source, ref, port, task_id,
  first_seen, last_seen)`, one row per host and signal. A repeat keeps the larger weight. `source`
  is `traffic`, `scan`, `verifier` or `agent`; `ref` names the exchange, scan file, finding or
  asset.
- `decoy_verdicts(host, verdict, note, decided_by, decided_at)`.

Traffic store (SQLite): `host_lures(host, kind, requested, served)`. Deleting a host's traffic
deletes its counts. The signals in PostgreSQL stay.

A task sees the hosts of the assets it and its source tasks can see, and any host a signal was
raised for while working on one of those tasks.

## 9. Compared with the honeypot check in ARTEX-Ultra

The fork's check (`security/policy/honeypot.go`, reviewed in `audit/artex-ultra-audit.md`, D-1)
was the starting point. What differs:

| ARTEX-Ultra | Here |
|---|---|
| A single exposed `/.git/config`, `/.env` or backup file marks a host as a possible honeypot | One lure is a finding. Three unrelated kinds served with real content is a signal |
| A high score pauses the task, with no approval path and no expiry | Nothing is paused or blocked. The operator decides, and can withdraw the decision |
| Product names in declared technologies | The same, plus product defaults in responses and banners, each with its source |
| Hidden state parameters as a signal | Left out: ordinary frameworks use them |
| No canary tokens | AWS canary keys decoded offline, canarytokens addresses |
| No active check | The decoy control after a proof |
| Checked before a tool runs, from what the agent declared | Read from recorded traffic, scan output and proofs, so it does not depend on what an agent chose to declare |

## 10. Known limits

- No signature was checked against a running honeypot, and the weights are not fitted to data
  (sections 3.1 and 4). A honeypot whose operator changed the defaults shows no product signal.
- The decoy control covers only proofs by `computed_marker` and `content_match`, only safe
  methods and only a payload in the query string. A payload in the path, a header or a body gets
  no control.
- A cache in front of the target that ignores the query string would answer the control of a
  `content_match` proof with the proving response, and the control would fire. The assumption
  added to the proof names the control, so this can be checked by hand.
- Traffic brought in by HAR import or by restoring an archive is not examined. Only exchanges the
  recording proxy records are.
- Only the first 64 KiB of a decoded body are read, and bodies with an image, audio, video, font
  or PDF type are not read for text.
- A canary key in the pre-2019 format does not encode an account and is not recognised. Canary
  tokens of other kinds (documents, database credentials, DNS names of other services) are not
  recognised.
- The lure counts are per host name as the proxy saw it; two names of one server are counted
  apart.
- Decoy signals are not yet shown on a finding or in the report. A finding on such a host carries
  them only through the proof's assumption (after a fired control) and through what the agent
  wrote.
- Trap detection recognises the known forms and is not a sandbox. A pickle that reaches a command
  by a callable outside the list, by an attribute name it puts together while loading, or by a
  method of an object that happens to do the work, is not recognised, and neither is one that is
  compressed, encrypted or encoded in anything but base64. Only the first 64 KiB of a response or
  a file are read, so a pickle that carries that much data ahead of the call is not recognised
  either. A git
  configuration is judged by its values, and a program with an innocent name is scored as "a
  program". Content that raises nothing is not safe to run, which is why the approval rules hold
  every load of a serialized object and every repository dumper regardless of what was detected.
- Files that reach the agent outside the recording proxy (through a shell on a target, a tool
  that makes its own connections, an MCP server) are examined only when the agent gives their
  path to `decoy_check`.
- The memory of which hosts the tester sent a pickle to is held by the running recorder and is
  not kept across a restart. A payload the tester stored on a target before a restart and fetches
  after it is reported as the host's.
- An archive is not opened: a trap inside a `.zip` or `.tar` that a target serves is seen only
  after the agent unpacks it and checks the directory.

## 11. Tests

- `decoy/decoy_test.go`: account decoding against the published vector, token scans, every
  product rule with a positive and a negative case, lure paths and content, port profiles, scoring,
  and a check that no signal repeats text from the target.
- `decoy/artifact_test.go`: every git key with a hostile and an ordinary value, an ordinary
  configuration with LFS, aliases and a credential store, hooks by name and content, pickles of
  protocols 0, 2 and 4 with and without a callable that runs something, the same call written to
  get past a scanner (through the memo, under discarded values, as another module's attribute, by
  `INST`, by `getattr` and `attrgetter`, with escaped names, with memo indexes spelled two ways,
  behind hundreds of references, as a pickle inside a pickle), data that only looks like a
  reference, encoded pickles in a
  field, a cookie and JSON, checked and unchecked bytecode, the choice by path and content, a trap
  kept out of the score, malformed input, and the same check that nothing from the target reaches
  a signal.
- `traffic/decoy_test.go`: one report per host and signal, canary keys in plain and compressed
  bodies, lure counts and breadth across exchanges, a catch-all site, deletion, the scan limit;
  a trap in a served git configuration and in a download, a compressed one under a binary type,
  and the tester's own pickle echoed, stored and fetched back without a report.
- `verify/decoy_control_test.go`: a real application passes the control, an emulator fires it for
  both oracles, the proof stays proven, and the control is skipped where it cannot be sent safely.
- `db/decoy_test.go`: host normalisation, upsert at the larger weight, what a task sees, verdicts,
  and a trap that marks a host without a score and outlasts a verdict of genuine.
- `agent/decoy_test.go`: the product nmap reports reaches the detector, `decoy_check`, and what
  `graph_overview` lists before and after the operator decides.
- `agent/decoy_artifact_test.go`: `decoy_check` with a path over a rebuilt repository, one file,
  an ordinary file, paths outside the working directory and through links, and a run with no
  working directory.

The two HTTP handlers have no test of their own.
