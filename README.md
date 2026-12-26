# passhash

Stores server passwords as [Argon2id](https://www.rfc-editor.org/rfc/rfc9106) hashes, checks them at login, and says when to replace a stored password hash. For [Rattle](https://github.com/anthropics/rattle) programs.<br>
Proved: `verify` requires a matching hash. It accepts the original password with the record that `hash` made for it.

To use it in your own Rattle project, copy the [complete example](docs/first-use.md) and build it. Before you move to a newer version, read [the 1.x contract](docs/stable.md).

[![proved build](https://github.com/BackendCat/passhash/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/passhash/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Rattle checks proofs about a program when it builds it. The first build takes about seven minutes and up to **14 GiB** of memory: see [Install](#install).

> [!WARNING]
> Nobody has audited this library, and Rattle is a research preview. Read the [limits](#limits) before you store real passwords.
> A database restore can bring back old passwords. Reset the passwords changed since the backup.
> Different passwords can match the same imported scrypt record. Use Argon2id for new accounts.

## Example

If somebody copies your table of accounts, each guess at a password costs them 19 MiB of memory and two passes over it, instead of one quick SHA-256. A login, from [examples/accounts](examples/accounts/src/passwords.rt):

<!-- example: examples/accounts/src/passwords.rt 27-39 -->
```rust
#[unconfined]
pub fn log_in(stored: &str, password: &str) -> LogIn {
    if password.len() > LONGEST {
        return LogIn::Wrong;
    }
    match verify(password.as_bytes(), stored) {
        Ok(true) => {}
        Ok(false) => return LogIn::Wrong,
        Err(reason) => return LogIn::Unusable(reason),
    }
    // Only now is the password at hand to be hashed again. If that fails, the old text stays.
    LogIn::Welcome { renewed: if needs_rehash(stored) { new_text(password) } else { None } }
}
```

The example keeps accounts only in memory. After [Install](#install), try a wrong password and then the right one.

```text
$ printf 'register ann rosebud\nlogin ann wrong\nlogin ann rosebud\n' | bazel run //examples/accounts
registered
wrong name or password
welcome
```

## Install

You need Linux on x86-64 with AVX2, curl, GNU tar, zstd, GCC, Python 3 and [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`. These lines fetch the library, an unofficial [prebuilt Rattle](https://github.com/BackendCat/rattle-prebuilt) at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, and try the example:

```sh
curl -fL https://github.com/BackendCat/passhash/archive/refs/tags/v1.0.0.tar.gz | tar -xz &&
  cd passhash-1.0.0 && mkdir -p .cache/upstream &&
  curl -fL https://github.com/BackendCat/rattle-prebuilt/releases/download/rattle-3237c1496/rattle-3237c1496-linux-x86_64.tar.zst |
  tar --zstd -xC .cache/upstream &&
  printf 'register ann rosebud\nlogin ann wrong\nlogin ann rosebud\n' | bazel run //examples/accounts
```

**Already copied the example?** Update [the missing name case](examples/accounts/src/main.rt) in your copy.
Hash the submitted password at the usual cost, discard the result and return the same refusal as for a wrong password.
Updating the library alone leaves that code unchanged.

For a program of your own, start in an empty directory with Git installed. Copy `.bazelversion`, `.bazelrc`, `.bazelignore` and the contents of [examples/accounts](examples/accounts) into it.
Replace `//:passhash` by `@passhash//:passhash` in `BUILD.bazel`. Use the absolute path to the Rattle directory from Install in `MODULE.bazel` below. Give the same path to `try-import` in `.bazelrc`, keeping `/user.bazelrc` at the end. Run `bazel run //:accounts`.

```starlark
module(name = "login")

bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v1.0.0",
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "/path/to/passhash-1.0.0/.cache/upstream/rattle",
)
```

If Bazel reports a missing `sha2_512` package or two crates with that name, check the versions in your root module. With ratchet 0.4.1 use passhash 1.0.0.

## Storing the texts

`hash` makes the text to store. Its column takes 256 bytes of ASCII, keeps upper and lower case apart, and refuses a longer text instead of cutting it.
If `needs_rehash` asks for a new text after a login, **replace only the text that you read**. Otherwise a slow login can undo a password change:

```sql
UPDATE accounts SET stored = :renewed WHERE name = :name AND stored = :read
```

Only `Ok(false)` is a checked mismatch. A damaged record can also give this result. Refuse access on `Malformed` and `TooCostly` too, but log the error instead of counting a wrong password.
Before importing records, check that the original password encoding and any extra secret are available. A cut record can still look complete. [Passwords in a server](docs/passwords.md) has every call, other costs, and texts of other programs.

## Hashes and a cipher alone

Other Rattle libraries use these functions directly. Each row lists the Bazel targets to add to your dependencies. **None of them is for storing a password**: they are too fast, or leave salt and cost to you.

| Target | Calls |
|---|---|
| `@passhash//hashing/sha256` | `sha256::sha256`. In parts: `start`, `add`, `finish` |
| `@passhash//hashing/sha2_512` | `sha2_512::sha512` and `sha384`. SHA-512 in parts: `start`, `add`, `finish` |
| `@passhash//hashing/kdf` | `kdf::hmac_sha256`, `pbkdf2_hmac_sha256`, `scrypt`. HMAC in parts: `kdf::mac::start(key)`, `add`, `finish`, `verify` |
| `@passhash//hashing/argon2`, `@passhash//hashing/blake2b` | `argon2::argon2`, `blake2b::blake2b` |
| `@passhash//sealing/chacha20` | `chacha20::chacha20(key, first, nonce, text)` and `mask`, without authentication |

<!-- example: tests/parts/src/main.rt 3-8 -->
```rust
fn in_parts(first: &[u8], last: &[u8]) -> Option<[u8; 32]> {
    let state = sha256::start();
    let state = sha256::add(state, first)?;
    let state = sha256::add(state, last)?;
    Some(sha256::finish(&state))
}
```

- **A message code** that somebody sent you goes to `kdf::mac::verify`. With `==`, the time of the answer can tell how much of a forged code is right.
- **ChaCha20** gives texts away if a block number is used twice under one key and nonce. A text in pieces: whole 64-byte blocks in each piece but the last, and `first` goes up by their number. Nothing stops a wrong `first`, or numbers that start over after 2^32 - 1. For files take [vintage](https://github.com/BackendCat/vintage), which also notices changes.

## Guarantees

In a build with proofs, no call that meets its contract panics, and nothing is printed or sent.
`verify` accepts a new text for its password, and renewing lowers neither memory nor work.
A hash or code in parts is that of the whole message.

The proofs use the definitions in `specs/` at the root and beside each part. A wrong padding rule there would pass every proof, and other programs would disagree.
The proved build checks them with published examples, and the tests with other programs.

## Limits

- A default login takes **19 MiB** and took 14 ms on a 2025 laptop. An imported record can take up to 1 GiB with `verify`. Limit simultaneous logins. Running out of memory aborts the program.
- For records from `hash`, give `verify_within` at least 19,922,944 bytes of memory and 39,845,888 bytes of work, in that order. Lower either limit and even the right password gets `TooCostly`. Check both limits before raising the cost.
- Passwords have to be shorter than 4 GiB. The compiler asks for a proof, which a length check like the example's gives. A build without proofs doesn't ask.
- Nothing wipes secrets from memory. Which memory Argon2id and scrypt read depends on the password. [Machine code tests](docs/guarantees.md#what-we-do-not-promise) cover specific runs only.
- Budget for missing names too. Imported records with different costs can still take different times. Registration reports a taken name.
- bcrypt, PBKDF2 texts and Argon2i are not read. For Python take [argon2-cffi](https://argon2-cffi.readthedocs.io/). [Other Rattle libraries](docs/passwords.md#others) have bcrypt and more.

## Documentation

- [Passwords in a server](docs/passwords.md): every password call, costs, speed, and what to know before moving a database.
- [What passhash promises](docs/guarantees.md): each promise, what holds it, and what is not promised.
- [Contributing](CONTRIBUTING.md): how to repeat the checks.

## License

[MIT](LICENSE). The algorithms are ported from [RustCrypto](https://github.com/RustCrypto). Its notices are in [hashing/licenses](hashing/licenses) and [sealing/licenses](sealing/licenses).

AI agents (Claude and Codex) wrote the code, the proofs and the texts. [docs/guarantees.md](docs/guarantees.md) says what is proved, what is tested and what is trusted.
