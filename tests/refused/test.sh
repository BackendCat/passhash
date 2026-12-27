#!/bin/bash
# Run code.sh on a one-line package. No compiler is needed.
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "${root:?}"' EXIT
mkdir -p "$root/tests/refused/code/widget" "$root/hashing/widget"
cp "$(dirname "$0")/code.sh" "$root/tests/refused"
cd "$root"
echo before > hashing/widget/item
export RATTLE_BUILD="$PWD/build"
unset MODULE
cat > build <<'BUILD'
#!/bin/bash
set -eu
path=${1#//}
item=${path%:*}/item
if grep -qx before "$item"; then
  # A second run must leave this run's sources in place.
  if [[ ${nested:-0} == 0 ]]; then
    nested=1 "$PWD/tests/refused/code.sh"
  fi
  test -f "$item"
  exit 0
fi
echo "wrong item"
exit 1
BUILD
chmod +x build
patch=tests/refused/code/widget/item.patch
fixture() {
  printf '%s\n' "$1" '--- a/item' '+++ b/item' '@@ -1 +1 @@' '-before' '+after' > "$patch"
}
fixture 'Refused: wrong item'
nested=0 "$PWD/tests/refused/code.sh"
export nested=1
for header in '' 'Refused: ' 'Refused: another message'; do
  fixture "$header"
  if "$PWD/tests/refused/code.sh" > log 2>&1; then
    echo "accepted an invalid expectation '$header'" >&2
    exit 1
  fi
  grep -qF "$patch:" log || { cat log >&2; exit 1; }
done
