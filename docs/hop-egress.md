# Egress through a hop

A hop is a small forwarder the operator runs on another host, so that what
this installation sends to the targets of an engagement leaves from that
host's address and not from the address the installation runs at. The
installation uses it as the upstream of the recording proxy, so everything
sent that way is still recorded, can still back a claim, and is still replayed
by the finding verifier from the same address.

The idea is taken from the review of a third-party toolkit
(`audit/artex-arsenal-kit-audit.md`), which shipped a redirector and a relay.
Nothing of the kit was copied. Its redirector ran commands on the hop for
whoever held a token, decided scope on the name a caller wrote, and spoke in
clear text (findings A-1 to A-4 and A-6 of that review). Section 8 says what
became of each.

## 1. What a hop is, and what it is not

A hop does one thing: for a caller that shows its token, over a TLS connection
whose key the caller has pinned, it opens a TCP tunnel to a destination its
scope holds.

- It runs no command and takes no file. There is no request that makes it do
  anything but open a tunnel or say what its scope is.
- It knows of no other hop. Each has a key and a token of its own, made on
  that host, and there is no relay, no queue and no shared secret between two.
- Its scope is given when it starts and cannot be changed by a caller.
- It answers nothing without the token. A request without it, on any path,
  gets the answer a server gives for a page it does not have, and neither the
  answer nor the certificate names the program.
- It is not an anonymity tool. It moves the source address of an authorised
  test to a host the operator controls and can name to the target's owner.

The program is `cmd/artex-hop`, the logic is in the package `hop`, and the
installation's end is the package `hoplink`. The three import nothing outside
the Go standard library.

## 2. Setting one up

The image holds the program for two architectures, built from the same source
as the server. Copy the one for the host out of the container:

```sh
docker compose -f docker-compose.safe.yml cp artex:/app/hop/artex-hop-linux-amd64 ./artex-hop
```

or build it from a checkout with `CGO_ENABLED=0 go build ./cmd/artex-hop`.

It is run twice on the host. Once by hand, to make the identity of the hop and
print the address the installation is given:

```sh
artex-hop -init -state /var/lib/artex-hop -advertise hop.example.net:8443
```

`-advertise` is where the installation will reach the hop. The command prints
one line, of the form

```text
https://hop:TOKEN@hop.example.net:8443/?pin=sha256:HEX
```

and that line is the only place the token is ever shown. The state directory
keeps the key (`key.pem`), the certificate (`cert.pem`) and the SHA-256 of the
token (`token.sha256`), each readable by its owner only; the token itself is
kept nowhere. Run `-init` again and it prints the pin and no token; run it
with `-new-token` and the token is replaced, the old address stops working and
the pin stays.

Then as a service, with the scope of the engagement:

```sh
artex-hop -state /var/lib/artex-hop -listen :8443 \
    -allow 203.0.113.0/24 -allow '*.example.com' -allow app.example.org
```

| Flag | Meaning |
|---|---|
| `-state DIR` | Directory with the identity. Required. |
| `-listen ADDR` | Address to listen on. Default `:8443`. |
| `-allow ENTRY` | A destination the hop may send to. May be given more than once. |
| `-allow-file FILE` | One entry on a line; empty lines and lines that start with `#` are skipped. |
| `-audit FILE` | Where the record is appended. Default `audit.jsonl` in the state directory. |
| `-max-tunnels N` | Tunnels open at one time. Default 256. |
| `-idle DURATION` | How long a tunnel may carry nothing. Default 10 minutes. |
| `-dial-timeout DURATION` | How long a connection to a target may take. Default 10 seconds. |
| `-verbose` | Also log what every open port sees, such as handshakes that fail. |

The hop refuses to start with no scope, and with a scope of every address
(`0.0.0.0/0`, `::/0`). The first of the two commands is not what a service
manager should run: its output would end up in a log.

Open the listening port to the installation's address only. The token and the
pin protect the hop from everyone else; a firewall keeps everyone else from
trying.

## 3. The scope

An entry is one of four things.

| Entry | Holds |
|---|---|
| `203.0.113.7` | That address. |
| `203.0.113.0/24`, `2001:db8:1::/48` | Every address in the range, private ranges too. |
| `app.example.com` | That name, when it resolves to a public address. |
| `*.example.com` | Every name below `example.com` (not `example.com` itself), when it resolves to a public address. |

The scope is decided on the address the hop is about to connect to, not on
the name the caller wrote. The hop resolves the name itself, checks every
address it got, and connects to the address it checked, so a name cannot
resolve one way for the check and another way for the connection.

- A destination written as an address is in scope when a range or an address
  in the scope holds it. A name in the scope does not put its addresses in
  scope for a caller who writes the address.
- A name the scope lists reaches **public addresses only**. If it resolves to
  a private address, the hop refuses, unless a range in the scope holds that
  address as well. This is what stops a name in scope from being pointed at
  the network the hop itself sits in.
- A name the scope does not list is in scope when it resolves into a range
  the scope does list. With no range in the scope such a name is refused
  without being looked up.
- A name that does not resolve is a failure to reach the target, not a
  refusal.

Some addresses a hop reaches for no caller and no scope: loopback, link-local
(which is where instance metadata services live), the unspecified address,
multicast and broadcast, the metadata addresses of the large clouds that are
not link-local, and the addresses of the hop's own interfaces. Listing one of
them in the scope does not change that.

A scope cannot be changed while the hop runs. Stop it, change the flags or the
file, start it.

## 4. Giving it to the installation

Paste the address `-init` printed where a proxy is entered: the global proxy
field of the settings page, or a line of the proxy pool. It is stored and
masked like any proxy address with a password in it.

A pool entry is shown with its token masked, and an edit sends the masked form
back. The stored token is put back only when the pin is the one the entry was
saved with, so the host or the port of a hop can be changed in place. With
another pin, or with the pin taken off, the edit is refused and the whole
address has to be entered again: the token would otherwise go to another key,
or to a proxy that is no hop.

**Test proxy** asks the hop itself, not an outside service: an address-echo
service is in no engagement's scope, so the hop would refuse the request the
other proxies are tested with. The test proves the three things that can be
wrong: the hop is reachable, it shows the pinned key, and it takes the token.
The row then shows the address the hop was reached at, `HOP`, and the scope
the hop reports ("sends only to ..."). The pool's health check does the same.

What the pin means for the rest of the program: no other proxy client in it
is ever given the address. A client that does not know the pin would refuse
the hop's certificate, and the recorder's own client checks no certificate at
all, so the address goes to one place, the local forwarder
(`server/forward_proxy.go`), which makes the pinned connection. The recorder,
the agents' tools and the verifier are pointed at that forwarder. A connection
whose key is not the pinned one ends in the handshake, before the token is
sent.

## 5. What leaves through it, and what does not

Through the hop:

- every request the recording proxy forwards, which is what the agents' tools
  and the browser send while capture is on;
- with capture off, what the agents' tools send through the proxy they are
  given;
- the finding verifier's own connections, HTTP and not (an `auth_check` over
  SSH or SMB is a TCP tunnel like any other), and the Repeater;
- custom HTTP tools that use the recording proxy or name the hop as their
  proxy.

Not through the hop, because each has a proxy setting of its own or none: the
calls to the language model, web search and `cve_lookup`, update checks, and
MCP servers.

Two consequences to know before a task starts.

- **An agent's request for anything outside the scope is refused.** A page of
  documentation, a public exploit, a package index: if the request goes
  through the proxy and the destination is not in the hop's scope, the
  forwarder answers 403 and the recording proxy passes on a failure. The log
  has one line a minute for each such destination
  (`[proxy] the hop refused ...`). A refusal is the hop working, so nothing
  rotates and no task is paused for it.
- **Only what speaks through a proxy leaves through the hop.** A tool that
  opens its own sockets (a SYN scan, `masscan`, anything over UDP, a DNS query
  the tool makes itself) leaves from the installation's address, as it does
  with any other proxy. Name both addresses to the target's owner, or keep
  such tools out of the task.

A hop that cannot be used (it is gone, shows another key, or does not take the
token) is treated like any proxy that failed: the pool rotates away from it,
or the task pauses until the proxy is back, as configured. Nothing falls back
to a direct connection. That holds for the installation's own side as well: if
the local forwarder could not be started, the recording proxy is given an
upstream that fails, and the log says so.

## 6. The record

The hop appends one line of JSON for each thing it did or declined to do for a
caller with the token.

| Field | Meaning |
|---|---|
| `time` | UTC. |
| `event` | `open`: a connection is about to be made. `refused`: the destination is outside the scope. `failed`: the target did not answer or the name did not resolve. `close`: a tunnel ended. |
| `id` | Joins the lines of one tunnel. |
| `client` | The address the request came from. |
| `host`, `port` | The destination as the caller wrote it. |
| `addr` | The address the hop connected to. |
| `reason` | Why it was refused or failed. |
| `up`, `down`, `ms` | On `close`: bytes to the target, bytes from it, and how long the tunnel lasted. |

This is what tells a target's owner afterwards which connections from the
hop's address were the engagement's. The line that says a connection is about
to be made is written before the connection: a hop that cannot write its
record opens nothing. The record holds no content of any tunnel and no token.

## 7. What the hop sees

Between the installation and the hop everything is inside TLS 1.3 to the
pinned key. Between the hop and a target the hop sees what a router would: a
TLS session to the target is end to end between the recording proxy and the
target, and a plain HTTP exchange is plain. The hop stores none of it.

## 8. What became of the kit's findings

| Finding in the review | Here |
|---|---|
| A-1, commands run on the hop | There is no such request. A hop opens tunnels. |
| A-2, one hop can act as another | Nothing is shared. Each hop has a key and a token made on its host, and hops do not talk to each other or to a relay. |
| A-3, scope decided on the name; an empty scope allows everything | Decided on the address the hop connects to, after it resolved the name itself. No scope, no start. |
| A-4, no transport security | TLS 1.3 only, and the caller pins the key. A wrong key ends the handshake before the token is sent. |
| A-6, the hop names itself | Nothing answers without the token, and neither the answer nor the certificate names the program. |
| A job that timed out stays queued | There are no jobs. |
| The audit log is best effort | No line, no tunnel. |

## 9. Limits

- TCP only.
- A scan of the port finds a TLS 1.3 server that answers like the HTTP server
  of the Go standard library. Nothing names the program, and nothing disguises
  the port as something else.
- The address the test shows is the one the hop was reached at. A hop that
  listens on one address and leaves from another shows the first.
- The scope is one list for the whole hop: two engagements with different
  scopes need two hops, or two instances on two ports with two state
  directories.
- The installation does not tell the hop which task a tunnel belongs to. The
  record names destinations and times, and the recording proxy's own record
  joins them to a task.
- The address with its token is stored in the installation's database the way
  every proxy password is.
- Tested with the hop and a target in two containers on the bridge network
  of one machine, not across the internet and not behind address translation.
  The arm64 program was built and asked for its version under emulation,
  nothing more.
