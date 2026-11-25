#!/bin/sh
# Clone the sibling repositories named in PINS next to this one, at their pinned commits.
# An existing directory is left as it is. YUGEN_GIT overrides the base URL.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
base=${YUGEN_GIT:-https://github.com/boyfromcave}
grep -v '^#' "$here/PINS" | while read -r repo rev; do
  [ -n "$repo" ] || continue
  dst="$here/../$repo"
  if [ -e "$dst" ]; then echo "$repo: exists, left as is"; continue; fi
  git clone --quiet "$base/$repo.git" "$dst"
  git -C "$dst" checkout --quiet --detach "$rev"
  echo "$repo: $rev"
done
