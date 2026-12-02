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
    '' | '#'*) continue ;;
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
echo "tool defaults: applied"

# sqlmap runs from its own environment; the default interpreter must not see it.
if python3 -c 'import sqlmap' > /dev/null 2>&1; then
  echo "sqlmap is importable from the default interpreter"
  exit 1
fi
echo "tools: ok"
