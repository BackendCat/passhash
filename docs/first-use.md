# Count failed logins

This caller needs the passhash tag `v1.0.0` to be available. It counts only checked mismatches. A truncated record or missing extra secret can also cause a mismatch. Never grant access from the counter alone. Only `Ok(true)` means the password matched. Refuse access separately on a damaged row, an over-budget hash or an oversized request. The 512-byte input cap is local policy and meets the length precondition. The two u64 byte limits cover the memory and work of the chosen cost. Set that cost explicitly so a later change to the default cannot put new records over budget.

Start in an empty directory on x86-64 Linux with AVX2. Use Bash, Git, GCC, Python 3, curl,
GNU tar, zstd, sha256sum and Bazelisk installed as `bazel`. The compiler
archive is the unofficial Rattle build used in CI. The root module supplies
all overrides, including those needed by dependencies.

```bash
set -euo pipefail
mkdir -p .cache/upstream src proofs
curl -fsSL https://github.com/BackendCat/rattle-prebuilt/releases/download/rattle-3237c1496/rattle-3237c1496-linux-x86_64.tar.zst -o .cache/compiler.tar.zst
echo 'b731d6d0c3fdf9127c165cf757b36b632e22212b0be28afb4628922cb0bb698f  .cache/compiler.tar.zst' | sha256sum -c -
tar --zstd -xf .cache/compiler.tar.zst -C .cache/upstream
echo .cache > .bazelignore
cat > .bazelversion <<'END'
9.3.1
END
cat > .bazelrc <<'END'
build --incompatible_strict_action_env
build --sandbox_default_allow_network=false
build --keep_going
# This takes your options for Rattle's folder.
try-import %workspace%/.cache/upstream/rattle/user.bazelrc
END
cat > MODULE.bazel <<'END'
module(name = "usepasshash")

bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v1.0.0",
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = ".cache/upstream/rattle",
)
END
cat > BUILD.bazel <<'END'
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "check",
    deps = ["@passhash//:passhash", "@rattle//library/std"],
)
END
cat > src/main.rt <<'END'
#![targets("x86_64-linux")]

use passhash::verify_within;

// Count a failed login only when the stored row could be checked.
fn count_failure(row: &str, attempt: &str) -> bool {
    if attempt.len() > 512 { return false; }
    match verify_within(attempt.as_bytes(), row, 19922944, 39845888) {
        Ok(false) => true,
        _ => false,
    }
}

#[unconfined]
fn main() -> u8 {
    if count_failure("damaged", "sample") { return 1; }
    let Some(cost) = passhash::Cost::argon2id(19456, 2, 1) else { return 2; };
    let Ok(row) = passhash::hash_with(b"sample", cost) else { return 2; };
    if count_failure(&row, "sample") || !count_failure(&row, "other") { return 3; }
    println!("one failed login");
    0
}
END
cat > proofs/Lib.antt <<'END'
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
END
bazel build //:check
"$PWD/bazel-bin/check"
```

The damaged row and the correct password leave the count unchanged. The second attempt against the new row gives a checked mismatch. Expect `one failed login` and exit status 0. A nonzero exit means a check or
setup step failed.
