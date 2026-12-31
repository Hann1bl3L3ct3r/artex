#!/bin/sh
# Build the wheels NetExec needs that PyPI does not serve.
#
# Runs in the netexec-builder stage of Dockerfile.safe, never in the runtime
# image: building a wheel runs the package's own build code. Input:
#
#   /src/NAME.tar.gz   the source archive of each line in netexec-sources.txt
#   /lock              image/python
#
# Output: /wheels, one wheel for NetExec, one for each of its git dependencies
# and one for each package in netexec-sdist.txt.
#
# Nothing here resolves a dependency. The build tools come from
# netexec-build.txt by hash, the builds run without isolation so pip cannot
# fetch a build tool of its own, and every wheel is built with --no-deps.
set -eu

lock=/lock
src=/src
build=/build
out=/wheels
# The version NetExec's build would read from git. The source archive has no
# repository, so it is given here; it must be the release the commit is.
netexec_version=${NETEXEC_VERSION:?set NETEXEC_VERSION}

export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore
mkdir -p "$build" "$out"

# Unpack each source and compare its tree with the recorded digest.
names=
while read -r name commit want; do
  case "$name" in
    '' | '#'*) continue ;;
  esac
  # The commit the Dockerfile fetched is passed in as NETEXEC_<NAME>_COMMIT.
  var=NETEXEC_$(printf '%s' "$name" | tr 'a-z-' 'A-Z_')_COMMIT
  [ "$name" = netexec ] && var=NETEXEC_COMMIT
  fetched=$(eval "printf '%s' \"\${$var:-}\"")
  if [ "$fetched" != "$commit" ]; then
    echo "netexec sources: $name is $commit in netexec-sources.txt, Dockerfile.safe fetched '$fetched' ($var)"
    exit 1
  fi
  mkdir "$build/$name"
  tar -xzf "$src/$name.tar.gz" -C "$build/$name" --strip-components=1 --no-same-owner --no-same-permissions
  if [ -n "$(find "$build/$name" ! -type f ! -type d | head -n 1)" ]; then
    echo "netexec sources: the $name archive holds an entry that is neither a file nor a directory"
    exit 1
  fi
  chmod -R u=rwX,go=rX "$build/$name"
  got=$(artex-tree-digest "$build/$name")
  if [ "$got" != "$want" ]; then
    echo "netexec sources: $name tree digest is $got, netexec-sources.txt says $want"
    exit 1
  fi
  names="$names $name"
done < "$lock/netexec-sources.txt"
echo "netexec sources: digests match for$names"

# The requirement files must be what this commit's lock generates, and the git
# commits the ones it resolved.
python3 "$lock/netexec-lock.py" --check --lock "$build/netexec/poetry.lock" --dir "$lock"

pip install --require-hashes --only-binary :all: -r "$lock/netexec-build.txt"

# Packages with no wheel for this Python, from their source archives by hash.
pip wheel --no-deps --no-build-isolation --no-binary :all: --require-hashes \
  -r "$lock/netexec-sdist.txt" -w "$out"

# The git dependencies, then NetExec itself.
for name in $names; do
  [ "$name" = netexec ] && continue
  pip wheel --no-deps --no-build-isolation -w "$out" "$build/$name"
done
POETRY_DYNAMIC_VERSIONING_BYPASS=$netexec_version \
  pip wheel --no-deps --no-build-isolation -w "$out" "$build/netexec"

ls -l "$out"
