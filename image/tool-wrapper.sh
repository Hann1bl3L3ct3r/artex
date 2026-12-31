#!/bin/sh
# Run an assessment tool with the image's default limits in front of the
# caller's arguments.
#
# Installed as /usr/local/bin/artex-tool-wrapper and linked under the name of
# each tool listed in /app/tool-defaults.txt. The name it was called by selects
# the lines:
#
#   NAME BINARY [NAME=value...] FLAGS...   environment and flags for every run
#   when NAME TRIGGER FLAGS...             flags added when the caller passes
#                                          TRIGGER
#
# The word @resolvers among the flags stands for the name servers in
# /etc/resolv.conf, comma separated. It is how a tool that would otherwise
# send its queries to public resolvers is given this container's own.
#
# With no arguments on a terminal the tool runs with the line's environment
# and no flags, so it prints its usage as it would without the wrapper. With
# no arguments and anything else on standard input it gets the flags: several
# of these tools read their targets from a pipe, and that is a run. If the
# defaults file or the tool's line is missing the tool does not run: starting
# it at its own defaults would be the failure this file exists to prevent.
#
# ARTEX_TOOL_SHOW=1 prints the command line instead of running it.
# artex-verify-tools uses it; it is also how to see what a default expands to.
conf=/app/tool-defaults.txt
self=${0##*/}
bin=
flags=
extra=

if [ ! -r "$conf" ]; then
  echo "$self: $conf is missing; not running the tool without its limits" >&2
  exit 127
fi
# The loop reads the file on its own stdin; the tool below gets the caller's.
while read -r name path rest; do
  case "$name" in
    '' | '#'*) continue ;;
    when)
      [ "$path" = "$self" ] || continue
      trigger=${rest%% *}
      for arg in "$@"; do
        case "$arg" in
          "$trigger" | "-$trigger" | "$trigger="* | "-$trigger="*)
            extra="$extra ${rest#* }"
            break
            ;;
        esac
      done
      continue
      ;;
  esac
  if [ "$name" = "$self" ]; then
    bin=$path
    flags=$rest
  fi
done < "$conf"

if [ -z "$bin" ]; then
  echo "$self: no line for $self in $conf; not running the tool without its limits" >&2
  exit 127
fi

# The name servers this container resolves with. resolv.conf with none means
# the local machine, as it does for the C library; nothing listens there, so a
# tool given that address fails instead of falling back to a resolver of its
# own choosing.
system_resolvers() {
  list=$(awk '$1 == "nameserver" && $2 != "" { printf "%s%s", sep, $2; sep = "," }' /etc/resolv.conf 2> /dev/null)
  printf '%s' "${list:-127.0.0.1}"
}

# The lines are split on whitespace on purpose, and must not be globbed.
# Leading NAME=value words are environment variables for the tool; the rest
# are flags.
set -f
defaults=
in_env=1
for word in $flags $extra; do
  if [ "$in_env" -eq 1 ]; then
    case "$word" in
      [A-Z_]*=*)
        export "$word"
        continue
        ;;
    esac
    in_env=0
  fi
  [ "$word" = "@resolvers" ] && word=$(system_resolvers)
  defaults="$defaults $word"
done
if [ "$#" -eq 0 ] && [ -t 0 ]; then
  defaults=
fi
if [ "${ARTEX_TOOL_SHOW:-}" = 1 ]; then
  # shellcheck disable=SC2086
  echo "$bin" $defaults "$@"
  exit 0
fi
# shellcheck disable=SC2086
exec "$bin" $defaults "$@"
