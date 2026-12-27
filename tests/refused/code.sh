#!/bin/bash
# Applies each patch of `code/PACKAGE/` to a copy of that package, and passes only if the proved build refuses it with
# every text that the patch names behind `Refused:`. The copy as it is has to build, or a refusal would say nothing.
# RATTLE_BUILD is the command that builds a label, and MODULE goes before the label if another workspace builds it.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/../.."

build=${RATTLE_BUILD:-bazel build --noshow_progress}
mkdir -p tests/refused/work
run=$(mktemp -d tests/refused/work/run.XXXXXXXX)
trap 'rm -rf "${run:?}"' EXIT
work=$run/package
log=$run/build.log

copy() {
  rm -rf "${work:?}"
  mkdir "$work"
  if [ "$1" = passhash ]; then
    cp -r src specs proofs lemmas BUILD.bazel "$work"
  elif [ "$1" = chacha20 ]; then
    cp -r sealing/chacha20/. "$work"
  else
    cp -r "hashing/$1/." "$work"
  fi
}

builds() { $build "${MODULE:-}//$work:$1" > "$log" 2>&1; }

failed=0
count=0
for folder in tests/refused/code/*/; do
  package=$(basename "$folder")
  copy "$package"
  builds "$package" || { cat "$log" >&2; echo "$package doesn't build without a patch" >&2; exit 1; }

  for patch in "$folder"*.patch; do
    count=$((count + 1))
    copy "$package"
    patch --quiet -d "$work" -p1 < "$patch"
    if builds "$package"; then
      echo "accepted: $patch" >&2
      failed=1
      continue
    fi
    expected=$(grep '^Refused:' "$patch") || { echo "$patch: missing Refused: message" >&2; exit 1; }
    while read -r tag text; do
      if [[ $tag != Refused: || -z $text ]]; then
        echo "$patch: expected a message after Refused:" >&2
        exit 1
      fi
      grep -qF -- "$text" "$log" || { cat "$log" >&2; echo "$patch: refused, but not with: $text" >&2; failed=1; }
    done <<< "$expected"
  done
done
[ "$failed" = 0 ] && echo "all $count patches are refused where they say"
exit "$failed"
