#!/bin/sh
# Assert that the image holds what the tool inventory declares.
#
# Installed as /usr/local/bin/artex-verify-tools. It runs at the end of the
# image build, so a layer that failed quietly fails the build, and again from
# `make verify` with no network, so nothing here may need one.
set -eu

inventory=${1:-/app/tool-inventory.txt}
wordlists=/usr/share/wordlists
fail=0

while read -r kind name _; do
  case "$kind" in
    '' | '#'*) continue ;;
    command)
      command -v "$name" > /dev/null 2>&1 || { echo "MISSING command: $name"; fail=1; }
      ;;
    pymodule)
      python3 -c "import $name" > /dev/null 2>&1 || { echo "MISSING python module: $name"; fail=1; }
      ;;
    wordlist)
      [ -s "$wordlists/$name" ] || { echo "MISSING wordlist: $name"; fail=1; }
      ;;
    absent)
      if command -v "$name" > /dev/null 2>&1; then
        echo "PRESENT but listed as absent: $name"
        fail=1
      fi
      ;;
    *)
      echo "bad inventory line: $kind $name"
      fail=1
      ;;
  esac
done < "$inventory"
[ "$fail" -eq 0 ] || exit 1
echo "tool inventory: every entry holds"

# Every baked wordlist matches its recorded hash.
(cd "$wordlists" && sha256sum -c --quiet SHA256SUMS)
echo "wordlists: hashes match"

# Start each added tool once and look for its own banner. A binary on PATH can
# still be unable to run: a missing shared library, a broken virtual
# environment, a wrong interpreter. The exit status is not used, since several
# of these print their version and exit non-zero.
banner() {
  pattern=$1
  shift
  out=$("$@" 2>&1 || true)
  if ! printf '%s\n' "$out" | grep -m 1 -E "$pattern"; then
    echo "FAILED: '$*' did not print /$pattern/"
    printf '%s\n' "$out" | head -n 5
    exit 1
  fi
}
banner '^OpenSSH_' ssh -V
banner '^sshpass ' sshpass -V
banner 'Distrib|Ver ' mysql --version
banner '^psql \(PostgreSQL\)' psql --version
banner '^Hydra v' hydra -h
banner '^[0-9]+\.[0-9]+' sqlmap --version
banner 'ffuf version' ffuf -V
# `httpx` must be the ProjectDiscovery probe. The Python package of the same
# name installs a command called httpx too, which has no -version flag and
# prints no such line.
banner 'Current Version' httpx -version -duc
python3 -c 'import requests; print("requests", requests.__version__)'

# Default limits. Every tool in tool-defaults.txt must be reached through the
# wrapper, and its real binary must exist.
defaults=/app/tool-defaults.txt
wrapper=/usr/local/bin/artex-tool-wrapper
[ -s "$defaults" ] || { echo "MISSING $defaults"; exit 1; }
while read -r name path _; do
  case "$name" in
    '' | '#'* | when) continue ;;
  esac
  [ -x "$path" ] || { echo "tool defaults: $name has no binary at $path"; exit 1; }
  found=$(command -v "$name")
  if [ "$(readlink -f "$found")" != "$wrapper" ]; then
    echo "tool defaults: $name resolves to $found, which is not the wrapper"
    exit 1
  fi
done < "$defaults"
# The limits must take effect, not just be listed. hydra and ffuf print the
# value they run with before they connect; the port is closed and nothing is
# sent anywhere but loopback. A flag the caller passes replaces the default.
probe=$(mktemp)
seq 1 40 > "$probe"
hydra_default=$(awk '$1 == "hydra" { for (i = 3; i < NF; i++) if ($i == "-t") print $(i + 1) }' "$defaults")
ffuf_default=$(awk '$1 == "ffuf" { for (i = 3; i < NF; i++) if ($i == "-t") print $(i + 1) }' "$defaults")
[ -n "$hydra_default" ] && [ -n "$ffuf_default" ] || { echo "tool defaults: no -t for hydra or ffuf"; exit 1; }
banner "max $hydra_default tasks per 1 server" hydra -l probe -P "$probe" 127.0.0.1 ftp
banner 'max 7 tasks per 1 server' hydra -l probe -P "$probe" -t 7 127.0.0.1 ftp
banner "Threads +: $ffuf_default([^0-9]|\$)" ffuf -u http://127.0.0.1:9/FUZZ -w "$probe"
banner 'Threads +: 7([^0-9]|$)' ffuf -u http://127.0.0.1:9/FUZZ -w "$probe" -t 7
rm -f "$probe" hydra.restore
# A default that names @resolvers must reach the tool as this container's name
# servers. The wrapper prints its command line instead of running it; standard
# input is not a terminal here and there are no arguments, which is the piped
# run that must not go out at the tool's own defaults.
resolvers=$(awk '$1 == "nameserver" && $2 != "" { printf "%s%s", sep, $2; sep = "," }' /etc/resolv.conf 2> /dev/null)
resolvers=${resolvers:-127.0.0.1}
pinned=0
while read -r name _ rest; do
  case "$name" in
    '' | '#'* | when) continue ;;
  esac
  case " $rest " in
    *' @resolvers '*) ;;
    *) continue ;;
  esac
  shown=$(ARTEX_TOOL_SHOW=1 "$name" < /dev/null)
  case " $shown " in
    *'@resolvers'*)
      echo "tool defaults: $name is still given the word @resolvers: $shown"
      exit 1
      ;;
    *" $resolvers "*) pinned=$((pinned + 1)) ;;
    *)
      echo "tool defaults: $name is not given the resolvers of /etc/resolv.conf ($resolvers): $shown"
      exit 1
      ;;
  esac
done < "$defaults"
echo "tool defaults: applied; $pinned tools resolve through $resolvers"

# nuclei: the pinned engine, the baked templates, and a scan with no network.
# The digest is taken after nuclei has run, so it also shows that running it
# leaves the template tree as the build put it.
templates=/opt/nuclei-templates
banner 'Nuclei Engine Version: v[0-9]' nuclei -version
listed=$(nuclei -tl -silent 2> /dev/null | wc -l)
if [ "$listed" -lt 5000 ]; then
  echo "nuclei lists $listed templates from $templates; the baked set is not what it loads"
  exit 1
fi
echo "nuclei: $listed templates listed"
# The template set's ignore list must be in force. nuclei logs an error and
# carries on when it cannot read it, so look at what the list does: it holds
# back the templates tagged dos, and -itags dos brings them back. If the two
# counts are equal the list was not read.
with_dos=$(nuclei -tl -itags dos -silent 2> /dev/null | wc -l)
if [ "$with_dos" -le "$listed" ]; then
  echo "nuclei lists $listed templates with or without the dos tag; its ignore list is not loaded"
  exit 1
fi
echo "nuclei: ignore list in force ($((with_dos - listed)) dos templates held back)"
# A page on loopback and two templates that match it. With no network these
# complete only if nuclei starts without fetching templates, an update or a
# browser. The page's script sets the attribute the headless template looks
# for, so that one matches only if the image's Chromium ran.
web=$(mktemp -d)
cat > "$web/index.html" << 'EOF'
<html><title>artex-nuclei-selftest</title><body><script>
document.body.setAttribute('data-selftest', 'artex-nuclei-' + 'browser-ran')
</script></body></html>
EOF
python3 -m http.server 18089 --bind 127.0.0.1 --directory "$web" > /dev/null 2>&1 &
server=$!
tries=0
until curl -fsS -o /dev/null http://127.0.0.1:18089/ 2> /dev/null; do
  tries=$((tries + 1))
  if [ "$tries" -ge 50 ]; then
    echo "nuclei self-test: the loopback page did not come up"
    kill "$server" 2> /dev/null || true
    exit 1
  fi
  sleep 0.2
done
selftest=$(nuclei -u http://127.0.0.1:18089 -t /opt/tools/nuclei/selftest.yaml -nc 2>&1 || true)
# -headless alone: the wrapper adds -sc, which is what keeps nuclei from
# downloading a browser.
headless=$(nuclei -headless -u http://127.0.0.1:18089 -t /opt/tools/nuclei/selftest-headless.yaml -nc 2>&1 || true)
kill "$server" 2> /dev/null || true
rm -rf "$web"
if ! printf '%s\n' "$selftest" | grep -m 1 -F '[artex-selftest]'; then
  echo "FAILED: nuclei did not match its self-test page"
  printf '%s\n' "$selftest" | tail -n 10
  exit 1
fi
if ! printf '%s\n' "$headless" | grep -m 1 -F '[artex-selftest-headless]'; then
  echo "FAILED: nuclei -headless did not match its self-test page with the image's browser"
  printf '%s\n' "$headless" | tail -n 10
  exit 1
fi
if printf '%s\n%s\n' "$selftest" "$headless" | grep -m 1 -F 'nuclei-ignore'; then
  echo "FAILED: nuclei could not read its ignore list"
  exit 1
fi
want=$(cat /opt/tools/nuclei/templates.sha256)
got=$(artex-tree-digest "$templates")
if [ "$got" != "$want" ]; then
  echo "nuclei templates: tree digest is $got, recorded $want"
  exit 1
fi
echo "nuclei templates: digest matches"

# Service clients from Debian.
banner '^Version [0-9]' smbclient --version
banner '^Version [0-9]' rpcclient --version
banner 'OpenLDAP' ldapsearch -VV
banner 'NET-SNMP version' snmpwalk -V

# The internal-network tools, by every name linked onto PATH. impacket is in
# the default interpreter; certipy-ad and NetExec each have an environment of
# their own. A broken environment or a missing link fails here.
banner '^Impacket v[0-9]' secretsdump.py -h
banner '^Impacket v[0-9]' impacket-secretsdump -h
banner '^Impacket v[0-9]' impacket-ntlmrelayx -h
linked=0
for script in /usr/local/bin/impacket-*; do
  target=$(readlink "$script")
  [ -x "/usr/local/bin/$target" ] || { echo "impacket: $script points at $target, which is not there"; exit 1; }
  linked=$((linked + 1))
done
if [ "$linked" -lt 50 ]; then
  echo "impacket: $linked scripts have an impacket- name, expected the whole example set"
  exit 1
fi
echo "impacket: $linked scripts under both names"
banner '^Certipy v[0-9]' certipy -v
banner '^Certipy v[0-9]' certipy-ad -v
# NetExec builds its database on first use, under NXC_PATH when that is set.
# The server sets it per run; here it must go to the directory given and
# leave the home directory alone.
nxc_home=$(mktemp -d)
export NXC_PATH="$nxc_home"
banner '^[0-9]+\.[0-9]+\.[0-9]+ - ' nxc --version
banner '^[0-9]+\.[0-9]+\.[0-9]+ - ' netexec --version
unset NXC_PATH
if [ ! -s "$nxc_home/nxc.conf" ] || [ -e "$HOME/.nxc" ]; then
  echo "nxc: state did not go to NXC_PATH ($nxc_home), or ~/.nxc was created"
  exit 1
fi
rm -rf "$nxc_home"
# The environments are separate: the default interpreter has impacket and
# neither tool, and httpx on PATH is still the probe, not the Python
# library's command from certipy's environment.
if python3 -c 'import certipy' > /dev/null 2>&1 || python3 -c 'import nxc' > /dev/null 2>&1; then
  echo "certipy or nxc is importable from the default interpreter"
  exit 1
fi
[ -x /opt/tools/certipy/bin/httpx ] && [ "$(readlink -f "$(command -v httpx)")" = "$wrapper" ] || {
  echo "httpx on PATH is not the wrapped probe"
  exit 1
}
echo "internal-network tools: ok"

# The external-surface tools. The two TLS scanners run against a server on
# loopback: testssl.sh is a shell script that needs hexdump, ps and openssl at
# run time, and only a scan shows they are all there.
banner 'testssl +[0-9]+\.[0-9]' testssl --version
banner 'testssl\.sh +[0-9]+\.[0-9]' testssl.sh --version
banner '[0-9]+\.[0-9]+\.[0-9]+' sslscan --version
tls=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tls/key.pem" -out "$tls/cert.pem" \
  -days 2 -subj /CN=artex-selftest > /dev/null 2>&1
openssl s_server -accept 127.0.0.1:18443 -cert "$tls/cert.pem" -key "$tls/key.pem" -www > /dev/null 2>&1 &
server=$!
tries=0
until openssl s_client -connect 127.0.0.1:18443 < /dev/null > /dev/null 2>&1; do
  tries=$((tries + 1))
  if [ "$tries" -ge 50 ]; then
    echo "TLS self-test: the loopback server did not come up"
    kill "$server" 2> /dev/null || true
    exit 1
  fi
  sleep 0.2
done
sslscan_out=$(sslscan --no-colour 127.0.0.1:18443 2>&1 || true)
testssl_out=$(testssl.sh --quiet --color 0 --nodns none -p 127.0.0.1:18443 2>&1 || true)
kill "$server" 2> /dev/null || true
rm -rf "$tls"
if ! printf '%s\n' "$sslscan_out" | grep -m 1 -E 'TLSv1\.3 +enabled'; then
  echo "FAILED: sslscan did not report TLS 1.3 on the loopback server"
  printf '%s\n' "$sslscan_out" | tail -n 10
  exit 1
fi
if ! printf '%s\n' "$testssl_out" | grep -m 1 -E 'TLS 1\.3 +offered'; then
  echo "FAILED: testssl.sh did not report TLS 1.3 on the loopback server"
  printf '%s\n' "$testssl_out" | tail -n 10
  exit 1
fi
# dnsx, against a resolver on loopback that answers every A query with one
# documentation address. With no network this completes only if dnsx starts
# without an update check and asks the resolver it was given.
banner 'Current Version: [0-9]' dnsx -version
stub=$(mktemp)
cat > "$stub" << 'EOF'
import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 53))
while True:
    query, peer = sock.recvfrom(2048)
    end = 12
    while query[end]:
        end += query[end] + 1
    question = query[12:end + 5]
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([192, 0, 2, 53])
    sock.sendto(query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question + answer, peer)
EOF
python3 "$stub" > /dev/null 2>&1 &
server=$!
tries=0
until [ -n "$(dig +short +tries=1 +time=1 @127.0.0.1 ready.example.com A 2> /dev/null)" ]; do
  tries=$((tries + 1))
  if [ "$tries" -ge 20 ]; then
    echo "dnsx self-test: the loopback resolver did not come up"
    kill "$server" 2> /dev/null || true
    exit 1
  fi
  sleep 0.2
done
dnsx_out=$(printf 'artex-selftest.example.com\n' | dnsx -silent -nc -a -resp -r 127.0.0.1 2>&1 || true)
kill "$server" 2> /dev/null || true
rm -f "$stub"
if ! printf '%s\n' "$dnsx_out" | grep -m 1 -F '192.0.2.53'; then
  echo "FAILED: dnsx did not resolve through the loopback resolver"
  printf '%s\n' "$dnsx_out" | tail -n 10
  exit 1
fi
# subfinder cannot do its work without the services it asks. Starting it and
# listing its sources shows the binary runs with no update check.
banner 'Current Version: v[0-9]' subfinder -version
banner 'crtsh' subfinder -ls
echo "external-surface tools: ok"

# sqlmap runs from its own environment; the default interpreter must not see it.
if python3 -c 'import sqlmap' > /dev/null 2>&1; then
  echo "sqlmap is importable from the default interpreter"
  exit 1
fi
echo "tools: ok"
