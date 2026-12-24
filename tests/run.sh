#!/bin/bash
# Builds the calls without proofs and compares them with other implementations.
# Usage: tests/run.sh [SEED]. It needs Python 3 and `.cache/upstream`, a checkout of Rattle whose library is built.
set -euo pipefail

cd "$(dirname "$0")/.."
tools/unproved.sh tests/driver
python3 tests/compare.py .scratch/unproved/driver "$@"
