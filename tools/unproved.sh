#!/bin/bash
# Compiles a program and the packages that it uses without proofs, optimized, into `.scratch/unproved/`.
# That is for tests only: in a build without proofs, even safe code can corrupt memory. Nobody's files should meet it.
# Usage: tools/unproved.sh FOLDER
# The compiler's checkout is `.cache/upstream`, where `bazel build --output_groups=code` has built the library.
set -euo pipefail
unset CDPATH

cd "$(dirname "$0")/.."
upstream=.cache/upstream/rattle
library=(core os access heap global alloc std)
# In the order in which they use each other.
crates=(hashing/sha256 hashing/sha2_512 hashing/kdf hashing/blake2b hashing/argon2 sealing/chacha20 .)
out=.scratch/unproved
mkdir -p $out

interfaces=()
for crate in "${library[@]}"; do
  interfaces+=("$crate=$upstream/bazel-bin/library/$crate/$crate.rti")
done

folder=$1
program=$(basename "$folder")
below=core,std
roots=()
for crate in "${crates[@]}"; do
  [ "$crate" = . ] && name=passhash || name=$(basename "$crate")
  roots+=("$name=$crate/src/lib.rt,$below")
  below+=,$name
done

"${RATTLE_COMPILER:-$upstream/build/rattle}" build --unproved -O3 --whole-program --crate-name "$program" \
  --output "$out/$program" --library-crates "$(IFS=,; echo "${library[*]}")" "${interfaces[@]}" \
  "${roots[@]}" "$program=$folder/src/main.rt,$below"
