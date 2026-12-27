#!/bin/bash
# A matching directory on CDPATH must not redirect the tests to a different checkout.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "${root:?}"' EXIT
mkdir -p "$root"/{here,other}/{tools,tests}
cp tools/unproved.sh "$root/here/tools/"
cp tests/run.sh "$root/here/tests/"
cd "$root/here"
export CDPATH="$root/other"
export RATTLE_COMPILER="$root/where"
printf '#!/bin/bash\npwd\nexit 42\n' > "$RATTLE_COMPILER"
chmod +x "$RATTLE_COMPILER"
for script in tools/unproved.sh tests/run.sh; do
  status=0
  output=$(bash "$script" demo) || status=$?
  if [[ $status != 42 || $output != "$PWD" ]]; then
    echo "$script ran in the wrong directory" >&2
    exit 1
  fi
done
