# passhash

Store and check passwords in Rattle. A proof connects each successful registration to a successful login.

[![proved build](https://github.com/BackendCat/passhash/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/passhash/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Rattle](https://github.com/anthropics/rattle) checks proofs about a program when it builds it.
[Install](#install) on x86-64 Linux with AVX2. Allow **14 GiB** and several minutes.
One cold build of the accounts example took seven minutes.

> [!WARNING]
> Rattle is a research preview. Nobody has audited this library.

## Example

Try [accounts](examples/accounts/src/main.rt) in this checkout after installation.
It keeps the table only until the program ends.

```sh
printf 'register ann rosebud\nlogin ann wrong\nlogin ann rosebud\n' | bazel run //examples/accounts
```

```text
registered
wrong name or password
welcome
```

## Install

Use [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`.
From this checkout, install Rattle revision `3237c1496bb7566637d2bacf51c67d8c984d4e56`.
These commands use the unofficial [prebuilt compiler](https://github.com/BackendCat/rattle-prebuilt).

```sh
mkdir -p .cache/upstream
curl -fL https://github.com/BackendCat/rattle-prebuilt/releases/download/rattle-3237c1496/rattle-3237c1496-linux-x86_64.tar.zst |
  tar --zstd -xC .cache/upstream
bazel build //examples/accounts
```

For a separate program, start in this checkout, named `passhash`.
The following creates a sibling module with every file of the example.

```sh
mkdir ../login
cp -R .bazelversion .bazelrc examples/accounts/{BUILD.bazel,src,proofs} ../login/
cd ../login
mkdir .cache
ln -s ../../passhash/.cache/upstream .cache/upstream
sed -i 's|"//:passhash"|"@passhash//:passhash"|' BUILD.bazel
cat > MODULE.bazel <<'EOF'
module(name = "login")
bazel_dep(name = "passhash")
local_path_override(module_name = "passhash", path = "../passhash")
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = ".cache/upstream/rattle")
EOF
printf 'register ann rosebud\nlogin ann wrong\nlogin ann rosebud\n' | bazel run //:accounts
```

## Storing the texts

Check that the password is shorter than 4 GiB before `hash` or `verify`.
The [example](docs/passwords.md#example) checks 1024 bytes and shows the proof file.
`hash` makes an Argon2id text or returns `Err(NoRandomness)`.
Store it in a case-sensitive column that holds 256 ASCII bytes and rejects truncation.
`verify` accepts Argon2id and scrypt. Log `Malformed` and `TooCostly` separately from a wrong password.

After `Ok(true)`, ask `needs_rehash`. **Replace only the text you read.**
Otherwise a slow login can undo a password change.

```sql
UPDATE accounts SET stored = :renewed WHERE name = :name AND stored = :read
```

## Reading a stream

Add `"@passhash//hashing/sha256"` to `deps`. These calls need no proof from the caller.

<!-- example: tests/parts/src/main.rt 3-8 -->
```rust
fn in_parts(first: &[u8], last: &[u8]) -> Option<[u8; 32]> {
    let state = sha256::start();
    let state = sha256::add(state, first)?;
    let state = sha256::add(state, last)?;
    Some(sha256::finish(&state))
}
```

Use `@passhash//hashing/sha2_512` for SHA-512 or one-shot `sha2_512::sha384`.
For HMAC-SHA-256 use `@passhash//hashing/kdf` and `kdf::mac::start(key)`.
Keep that state secret. `add` gives `None` on a 64-bit byte count overflow.
For standard SHA-256 stay below 2^61 bytes, counting the 64-byte inner prefix for HMAC.

`@passhash//sealing/chacha20` provides the raw cipher. It does not authenticate.
Never repeat a key and nonce pair or let the block counter wrap.
Use [vintage](https://github.com/BackendCat/vintage) for files.

## Guarantees

In a build with proofs, calls meeting their contracts cannot panic.
`verify` accepts a new text for its password. Renewal never lowers memory or work.
Finishing after successful additions gives the digest of the concatenation.

Read the [definitions](specs) and the ones beside each primitive.
A wrong padding rule there could pass every proof and disagree with other programs.

## Limits

A login costs **19 MiB** by default. Imported texts can take 1 GiB.
Limit concurrency and use `verify_within`. Running out of memory can abort the process.
Nothing wipes secrets. Timing and randomness depend on your machine and operating system.
Trust in the proof depends on the compiler and AnTT.
Without proofs the compiler can miss a password over the length limit and the hash can be wrong.
For Python use [argon2-cffi](https://argon2-cffi.readthedocs.io/).

## Documentation

- [Passwords](docs/passwords.md) covers every password call, migration and costs.
- [Promises](docs/guarantees.md) lists the checks and exceptions.
- [Streaming tests](tests/parts/src/main.rt) show every incremental interface.
- [Contributing](CONTRIBUTING.md) explains how to repeat the checks.

## License

[MIT](LICENSE). The [hash](hashing/licenses) and [cipher](sealing/licenses) ports include RustCrypto notices.
