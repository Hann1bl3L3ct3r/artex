#!/bin/sh
# Print one SHA-256 for a directory tree: the hash of the sorted list of
# `sha256sum` lines of every regular file under it. It covers file names and
# contents, not modes or empty directories.
#
# Used where a pinned git tree is too large for one checksum per file in the
# repository (the nuclei templates). The image build compares the result with
# the recorded value, and artex-verify-tools compares it again in the image.
set -eu

dir=${1:?usage: artex-tree-digest DIR}
cd "$dir"
find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
