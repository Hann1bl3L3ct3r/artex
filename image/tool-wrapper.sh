#!/bin/sh
# Run an assessment tool with the image's default limits in front of the
# caller's arguments.
#
# Installed as /usr/local/bin/artex-tool-wrapper and linked under the name of
# each tool listed in /app/tool-defaults.txt. The name it was called by selects
# the line.
#
# With no arguments the tool runs bare, so it prints its usage as it would
# without the wrapper. If the defaults file or the tool's line is missing the
# tool does not run: starting it at its own defaults would be the failure this
# file exists to prevent.
conf=/app/tool-defaults.txt
self=${0##*/}
bin=
flags=

if [ ! -r "$conf" ]; then
  echo "$self: $conf is missing; not running the tool without its limits" >&2
  exit 127
fi
# The loop reads the file on its own stdin; the tool below gets the caller's.
while read -r name path rest; do
  case "$name" in
    '' | '#'*) continue ;;
  esac
  if [ "$name" = "$self" ]; then
    bin=$path
    flags=$rest
    break
  fi
done < "$conf"

if [ -z "$bin" ]; then
  echo "$self: no line for $self in $conf; not running the tool without its limits" >&2
  exit 127
fi
if [ "$#" -eq 0 ]; then
  exec "$bin"
fi
# The flags are split on whitespace on purpose, and must not be globbed.
set -f
# shellcheck disable=SC2086
exec "$bin" $flags "$@"
