# MCP catalogue

Eight entries for the MCP servers of programs an operator uses next to this
one: three disassemblers and a decompiler suite, an instrumentation toolkit,
an intercepting proxy, an exploitation framework and a command-and-control
server. An entry holds what is needed to connect such a server (address,
transport, headers) and what the operator should know before agents are given
its tools.

The idea is taken from the review of a third-party toolkit
(`audit/artex-arsenal-kit-audit.md`), which shipped twelve presets. Nothing of
the kit was copied: each entry here was written against the source of the MCP
project it names, at the commit the entry records.

## 1. What an entry is, and what it is not

An entry is data in `mcpcatalog/catalog.go`. It is not a server and it is not
a row in the database.

- Nothing of the eight projects is in the image or in the repository, and
  nothing is fetched at build time or at run time. The operator installs and
  starts each server where its program runs.
- Listing the catalogue creates nothing. A server exists only after the
  operator saves the form.
- A server saved from an entry is **switched off**, and like every MCP server
  it is **visible to no agent** until the operator ticks agents for it.

Every entry is a remote server (`http` or `sse`). The image has no Ghidra, IDA
Pro, Binary Ninja, Burp Suite, Metasploit or Sliver, and
`image/tool-inventory.txt` keeps it that way, so a stdio entry would name a
command that does not exist here.

## 2. The entries

| Entry | Name here | Project, commit, licence | Address from here | Authentication |
| --- | --- | --- | --- | --- |
| Ghidra | `ghidra` | `LaurieWired/GhidraMCP` `1e980252087b`, Apache-2.0 | `http`, port 8081, `/mcp` | none |
| IDA Pro | `ida` | `mrexodia/ida-pro-mcp` `127f4da7aaad`, MIT | `http`, port 8745, `/mcp` | none |
| radare2 | `radare2` | `radareorg/radare2-mcp` `2b431cdd20ca`, MIT | `http`, port 8765, `/mcp` | bearer token |
| Binary Ninja | `binja` | `fosdickio/binary_ninja_mcp` `8c5134ee46e2`, GPL-3.0 | `http`, port 8096, `/mcp` (gateway) | bearer token, at the gateway |
| Frida | `frida` | `dnakov/frida-mcp` `f8003c7de69c`, MIT | `http`, port 8097, `/mcp` (gateway) | bearer token, at the gateway |
| Burp Suite | `burp` | `PortSwigger/mcp-server` `9ad4384b74cc`, GPL-3.0 | `http`, port 9876, `/mcp` | none; a `Host` header is required |
| Metasploit Framework | `metasploit` | `GH05TCREW/MetasploitMCP` `afc792d9ee17`, Apache-2.0 | `sse`, port 8085, `/sse` | none |
| Sliver | `sliver` | `schwarztim/sec-sliver-c2-mcp` `261bccc474ec`, MIT | `http`, port 8086, `/mcp` (gateway) | bearer token, at the gateway |

The licences are those of the projects. They do not reach this tree, which
holds none of their code.

What the tools of each can do:

| Entry | Its tools |
| --- | --- |
| Ghidra | Read the program; write names, prototypes, variable types and comments to the Ghidra project. No tool runs code or opens a connection. |
| IDA Pro | Read the database; write names, types, comments and patches to it. As started by the entry no tool runs code. `--unsafe` adds `py_eval` and `py_exec_file`, which run Python on that machine, and the debugger. |
| radare2 | Read a file; write names, prototypes and comments to the session. As started by the entry no tool runs code. `-r` adds raw radare2 commands and scripts; `-g` lets a process be opened. |
| Binary Ninja | Read the file; write names, types, comments and byte patches to the database. A patch can be saved to the file. No tool runs code or opens a connection. |
| Frida | Start, stop and attach to processes and run JavaScript inside them: code execution on the device and, for the local device, on the machine that runs Frida. |
| Burp Suite | Send requests to any host from the machine that runs Burp, hand out the proxy history with the credentials in it, change Burp's settings and pause its tasks. |
| Metasploit Framework | Exploit hosts, run commands in the sessions that opens, build payloads and start listeners, all from the machine that runs Metasploit. |
| Sliver | List sessions and beacons; start and stop mTLS, HTTPS, HTTP, DNS and WireGuard listeners; and task an implant to run commands, open a shell, read, make, delete and move files, list processes, interfaces and connections, take a screenshot and open a TCP pivot listener on the host it is on, all from the machine that runs the Sliver client. One reading tool, `sliver_creds`, hands out the credentials the C2 server has collected. |

Three entries need a gateway. The Binary Ninja bridge, `frida-mcp` and the
Sliver server (`sec-sliver-c2-mcp`) speak stdio only, so their start command
puts `mcp-proxy` (`sparfenyuk/mcp-proxy`, MIT) in front of them, which serves a
stdio server over HTTP and asks for a bearer token. Any gateway that does the
same will do; the port is the operator's choice. The Sliver server reaches the
Sliver C2 itself with an operator `.cfg` (an mTLS credential) named by
`--operator-config`; keep that file on the machine that runs the client. The
project ships TypeScript source only, so `npm install` and `npm run build` come
before the start command, which is run from the project's directory.

## 3. Connecting one

1. Start the server where the program runs. The entry shows the command.
   `ADDRESS` in it is an address of that machine this host can reach, such as
   the address of the Docker bridge or of the lab network. A server bound to
   the loopback address is reached from a container only under Docker
   Desktop, and a server may then refuse the request for the name in its
   `Host` header, as Burp does (3.2). Do not use every interface for a server
   without authentication.
2. In the console open the MCP page, choose **Add MCP server** and pick the
   entry under **From the catalogue**. The form is filled in; every field can
   still be changed. A dot on the button means something accepts a connection
   at the entry's address now.
3. For an entry with a bearer token, write the token after `Bearer` in the
   header. The form is not saved with the token missing.
4. Save. The server is added switched off.
5. Switch it on. The console asks the server for its tools at once, so a wrong
   address or token shows as an error then and not in the middle of a task.
6. Tick the agents that may use it.

`GET /api/mcp/catalog` is what the console reads: the entries with three
fields the server adds, `url`, `listening` and `added`.

### 3.1 The address

The entry's address is built by the server from the hosts it also uses for
local model runtimes: `127.0.0.1`, and `host.docker.internal` when that name
resolves to a private address (the server runs in a container). The first
host where the entry's port accepts a TCP connection is used. When none does,
the address is on the last host, which in a container is the machine around
it, where these programs run.

The look is a TCP connection that is closed at once. It sends nothing, so it
cannot tell an MCP server from any other program on that port; `listening`
means no more than that.

### 3.2 Burp Suite

Burp's extension listens on `127.0.0.1:9876` and answers only a request whose
`Host` header names `localhost` or `127.0.0.1`. From a container the request
goes to `host.docker.internal`, so the entry sends `Host: 127.0.0.1:9876` and
the client here puts it on the request. Change the header together with the
port. On Linux, where the container does not reach the loopback interface of
the machine around it, set the extension's host under Advanced options.

The header is not a credential. Whoever reaches the port and sends it can call
every tool.

## 4. What holds an acting tool

A tool of an MCP server is called `mcp__<server>__<tool>`. The built-in
approval rules read that name, whatever the server is called.

Rule set 10 already held any MCP tool whose name has one of the words `exec`,
`execute`, `run`, `eval`, `shell`, `command`, `cmd`, `spawn`, `inject`,
`upload`, `kill`, `payload`, `implant`, `beacon`, `stager`, `exploit` or
`listener` as a whole part. Two more rule sets add rules for acting tools of
these servers that carry none of those words: three in set 11 for the
disassembler, proxy and framework servers, and two in set 12 for Sliver's
tools whose names give nothing away (the listeners name a protocol, not the
word "listener"; `sliver_download` is not an upload; and the plural in
`sliver_pivot_listeners` is not the word the rule reads):

| Rule | Tools |
| --- | --- |
| MCP tool that sends a request from another machine | `send_http1_request`, `send_http2_request`, `send_to_intruder` |
| MCP tool that drives a process or ends a session | `attach_to_process`, `create_interactive_session`, `resume_process`, `dbg_start`, `dbg_exit`, `dbg_continue`, `dbg_step_into`, `dbg_step_over`, `dbg_write`, `alloc_memory`, `change_memory_protection`, `terminate_session`, `stop_job` |
| MCP tool that changes another program's settings | `set_project_options`, `set_user_options`, `set_proxy_intercept_state`, `set_task_execution_engine_state` |
| MCP tool that starts a C2 listener | `sliver_start_mtls`, `sliver_start_https`, `sliver_start_http`, `sliver_start_dns`, `sliver_start_wg`, `sliver_pivot_start_tcp` |
| MCP tool that tasks an implant on a host | `sliver_ls`, `sliver_pwd`, `sliver_cd`, `sliver_mkdir`, `sliver_rm`, `sliver_download`, `sliver_ps`, `sliver_ifconfig`, `sliver_netstat`, `sliver_screenshot`, `sliver_pivot_listeners` |

All of them ask the operator, at priority 70 like the rule of set 10. They are
seeded once, on the first start after the upgrade, and an operator who
disables or edits one keeps that choice. The two Sliver rules were first
written for five listener tools and six file tools; a database that seeded
that form is given the patterns above once, and a rule the operator edited is
left as it is.

Each entry lists the tools of its server that act (`act_tools`), and a test
holds the two together: every tool an entry lists is held by a built-in rule,
under the entry's name and under any other.

| Entry | Held for the operator |
| --- | --- |
| Ghidra | nothing |
| IDA Pro | with `--unsafe`: `py_eval`, `py_exec_file`, `dbg_start`, `dbg_exit`, `dbg_continue`, `dbg_run_to`, `dbg_step_into`, `dbg_step_over`, `dbg_write` |
| radare2 | with `-r`: `run_command`, `run_javascript`, `run_script`, `run_frida_script`; with `-g`: `alloc_memory`, `change_memory_protection` |
| Binary Ninja | nothing |
| Frida | `attach_to_process`, `spawn_process`, `resume_process`, `kill_process`, `create_interactive_session`, `execute_in_session` |
| Burp Suite | `send_http1_request`, `send_http2_request`, `send_to_intruder`, `set_project_options`, `set_user_options`, `set_proxy_intercept_state`, `set_task_execution_engine_state` |
| Metasploit Framework | `run_exploit`, `run_post_module`, `run_auxiliary_module`, `generate_payload`, `send_session_command`, `start_listener`, `stop_job`, `terminate_session` |
| Sliver | `sliver_start_mtls`, `sliver_start_https`, `sliver_start_http`, `sliver_start_dns`, `sliver_start_wg`, `sliver_kill_listener`, `sliver_kill_session`, `sliver_ls`, `sliver_pwd`, `sliver_cd`, `sliver_mkdir`, `sliver_rm`, `sliver_download`, `sliver_upload`, `sliver_execute`, `sliver_shell`, `sliver_ps`, `sliver_ifconfig`, `sliver_netstat`, `sliver_screenshot`, `sliver_pivot_listeners`, `sliver_pivot_start_tcp` |

Not held, on purpose: the tools that read, and the tools that write to an
analysis (rename, retype, comment, patch). Holding those would make the
servers useless and teach the operator to approve without reading.

Three tools are held that only read: Burp's `generate_collaborator_payload`,
because the rule of set 10 reads the word `payload` in its name (it asks Burp
for a Collaborator address and changes nothing), and Sliver's
`sliver_implant_builds` and `sliver_implant_profiles`, because the same rule
reads the word `implant` (both only list what the C2 server holds). The tests
pin these so that a change to them is seen.

The Sliver project defines 31 tools at the recorded commit, and the tests
account for each: the 22 above, which reach a host or change the C2 server,
the two held readers, and seven that read the C2 server and pass
(`sliver_version`, `sliver_operators`, `sliver_sessions`, `sliver_beacons`,
`sliver_listeners`, `sliver_hosts`, `sliver_creds`). One of the seven is not
harmless: `sliver_creds` returns the credentials the C2 server has collected,
as Burp's proxy history returns the credentials in it, and what it returns
reaches the model an agent runs on. It changes nothing and is not held; the
entry's notes say so, and an operator who does not want an agent to see them
leaves the server off for that agent.

## 5. Limits

- **Scope.** The scope rules of a task bind the requests the server itself
  sends. A tool of Burp or Metasploit, or an implant tasked through Sliver,
  sends from another machine to whatever the call names. What stands between
  an agent and a host outside the scope is the approval prompt and the
  operator who reads it.
- **Traffic.** A request sent through Burp, a module run by Metasploit or an
  implant tasked through Sliver is not in the task's traffic record, is not
  paced with the task and cannot back a claim
  (`docs/proof-carrying-findings.md`). A finding reached that way has to be
  shown again with a recorded request before the server can prove it.
- **Authentication.** Ghidra, IDA Pro, Burp and Metasploit serve without a
  credential. The address they listen on is their only protection. Sliver's
  gateway asks for a bearer token, and the server reaches the C2 with an
  operator `.cfg`, an mTLS credential that stays on the machine that runs the
  client, not here.
- **Other projects.** The rules of section 4 are written against the tool
  names of these eight projects. Another MCP server for the same program has
  other names; the rule of set 10 still reads its words, the five rules of
  sets 11 and 12 may not match. Read its tool list before agents are given it.
- **Changes upstream.** An entry describes its project at the commit it
  records. A later version may rename a flag or add a tool. The tools tab of
  a server shows what it offers now.
- **Files.** `idb_open` (IDA Pro) and, without `-s`, `open_file` (radare2)
  open any path the machine can read. An agent that is given these tools can
  read files of that machine through the analysis.

## 6. Presets of the kit that were not taken

The kit's seven presets for these programs could not be used as they were.
Six named a stdio command (`ghidra-mcp`, `ida-pro-mcp`, `r2mcp`,
`binaryninja-mcp`, `frida-mcp`, `msf-mcp`) to be started inside the image,
which has neither the commands nor the programs behind them; the projects
reviewed here for Binary Ninja and Metasploit have no command of the name the
preset gives. The Burp preset pointed at `/sse` on `host.docker.internal`,
which Burp refuses twice: the legacy SSE endpoint is at `/`, and the extension
rejects that `Host`.

The other five presets are not here:

| Preset | Why |
| --- | --- |
| `neurosploit`, `rea` | Each names a command to be installed in the image (`neurosploit-mcp`, `/usr/local/bin/rea-task mcp`). The kit holds neither program and names no source for them, so there was nothing to review. |
| `c2-adapters` | The Sliver MCP server is now a catalogue entry (`sliver`), operator-run and off-proxy, with an approval on every listener, session-kill and implant tasking. A native adapter that records and paces the C2 channel itself is still planned (the audit's plan). |
| `redirector`, `redirector-relay` | The redirector was not taken (findings A-1 to A-4 and A-6 of the audit). Egress through a hop was built instead, as a forwarder without remote command execution (`docs/hop-egress.md`). |

## 7. Adding an entry

An entry is added to `entries` in `mcpcatalog/catalog.go`, from the project's
source and not from its README alone. `mcpcatalog.Check` is run by the tests
and refuses, among other things:

- an entry without project, licence and reviewed commit;
- a transport other than `http` and `sse`, or a port the start command does
  not name;
- an entry without authentication that does not say so in a note;
- a header value other than an empty bearer prefix or a host and port (an
  entry never carries a secret);
- an entry whose tools act on systems and that lists none of them.

If the server has acting tools, list them in `ActTools`. The test
`TestEveryActingToolOfTheCatalogueWaitsForTheOperator` in `db/` then fails
until a rule holds each of them; add the name to a rule of
`db/intercept_mcp_rules.go` in a new rule set, since a seeded set is not
seeded again.

## 8. Verification

Tests: `mcpcatalog/catalog_test.go` (the rules above, on the eight entries and
on entries broken one field at a time), `db/intercept_mcp_rules_test.go` (what
each rule matches and lets pass, and the catalogue against the rules, the
Sliver rules included), `server/mcp_catalog_test.go` (the choice of address,
the connection check against a real listener, the API through the server's own
routes).

The picker was also used in a browser: the binary was built with the console,
started on a database of its own, and driven in headless Chromium, with the
seven entries of that release. The entries are offered as buttons; an entry
fills in the name, address and headers and shows its notes, risk and held
tools; a bearer entry is not saved without its token; a server saved from an
entry is off, is visible to no agent and is marked as added afterwards; and
switching it on with nothing at its address reports the failed connection at
once.

Not verified: a connection to any of the eight servers. The entries were
written from the source of each project; none of the servers was installed or
run. The Sliver entry was added after the browser run above and is covered by
the tests only. One thing read in its source and not run: the server writes a
tool's arguments into Python source as JSON, so a boolean argument (`true`)
would not be Python; a call that fails for that reason is the project's to
fix. The first connection an operator makes is the test of an entry, which is
one reason a server is added switched off and asked for its tools as it is
switched on.
