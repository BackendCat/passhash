#!/bin/bash
# Builds the calls and the example without proofs, compares them with other implementations, and reads the machine code of the
# comparison. Usage: tests/run.sh [SEED]. It needs Python 3, `objdump` and `.cache/upstream`, a checkout of Rattle whose
# library is built.
set -euo pipefail
unset CDPATH

cd "$(dirname "$0")/.."
tools/unproved.sh tests/driver
tools/unproved.sh examples/accounts
python3 tests/constant_time.py .scratch/unproved/{driver,accounts,driver:kdf::mac::is_same}
python3 tests/accounts.py .scratch/unproved/accounts
python3 tests/storing.py .scratch/unproved/driver
python3 tests/stable.py .scratch/unproved/driver
python3 tests/compare.py .scratch/unproved/driver "$@"
