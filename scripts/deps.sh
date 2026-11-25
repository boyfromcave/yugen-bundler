#!/bin/sh
# Clone the sibling repositories named in PINS next to this one, at their pinned commits.
# PINS lines are <repository> <git URL> <commit>. An existing directory is left as it is.
# YUGEN_GIT overrides the base URL (<base>/<repository>.git).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
grep -v '^#' "$here/PINS" | while read -r repo url rev; do
  [ -n "$repo" ] || continue
  dst="$here/../$repo"
  if [ -e "$dst" ]; then echo "$repo: exists, left as is"; continue; fi
  src=$url; [ -z "${YUGEN_GIT:-}" ] || src=$YUGEN_GIT/$repo.git
  git clone --quiet "$src" "$dst"
  git -C "$dst" checkout --quiet --detach "$rev"
  echo "$repo: $rev"
done
