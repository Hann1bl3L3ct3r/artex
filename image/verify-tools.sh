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

# sqlmap runs from its own environment; the default interpreter must not see it.
if python3 -c 'import sqlmap' > /dev/null 2>&1; then
  echo "sqlmap is importable from the default interpreter"
  exit 1
fi
echo "tools: ok"
