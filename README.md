# passhash

Stores the passwords of a web app or server as [Argon2id](https://www.rfc-editor.org/rfc/rfc9106) hashes, checks them at login, and says when a stored one is due for renewal. For [Rattle](https://github.com/anthropics/rattle) programs. What it computes is proved equal to a definition of Argon2id and scrypt, written out in [specs](specs) beside the RFCs.

[![proved build](https://github.com/BackendCat/passhash/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/passhash/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this library, and Rattle is a research preview. Read [what is not proved](#what-is-not-proved) before you store real passwords with it.

## Example

This is all that a server needs, from [examples/accounts](examples/accounts/src/passwords.rt):

<!-- example: examples/accounts/src/passwords.rt 3-37 -->
```rust
use passhash::{hash, needs_rehash, verify};

/// The most bytes of a password. Without a limit, a visitor can send gigabytes to be hashed.
const LONGEST: usize = 1024;

/// The text to store. `None` if the password is too long, or if the system has no random bytes.
#[unconfined]
pub fn new_text(password: &str) -> Option<String> {
    if password.len() > LONGEST {
        return None;
    }
    hash(password.as_bytes()).ok()
}

/// Whether the password is right. If it is, a stored text that is below today's cost is replaced.
#[unconfined]
pub fn log_in(stored: &mut String, password: &str) -> bool {
    if password.len() > LONGEST {
        return false;
    }
    match verify(password.as_bytes(), stored) {
        Ok(true) => {}
        Ok(false) => return false,
        Err(reason) => {
            eprintln!("a stored text gives no answer: {reason:?}");
            return false;
        }
    }

    // Only now is the password at hand to be hashed again. If that fails, the old text stays.
    if needs_rehash(stored) && let Some(renewed) = new_text(password) {
        *stored = renewed;
    }
    true
}
```

A password is bytes, here the UTF-8 of a string. A login has to encode it as the registration did.

The compiler asks for a proof that a password is shorter than 4 GiB. The check against `LONGEST` gives it, if your program also has this `proofs/Lib.antt`:

<!-- example: examples/accounts/proofs/Lib.antt 1-3 -->
```antt
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
```

[The program around it](examples/accounts/src/main.rt) can import a scrypt hash from another program, and the first login renews it. Lines with `>` are typed:

```text
> import bob $scrypt$ln=14,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$4teghB2TJSWR1jrsM0I1Fib2AsUKXTlrkx3Bhl0+aZs
imported
> login bob letters from home
welcome
> show bob
$argon2id$v=19$m=19456,t=2,p=1$dBJWsAdH9SxBh0aByilhOw$AdoSAILQNbXGatsxb0cdS2xCA2UAC2/Akb8hYEhyZ+A
```

## Install

You need x86-64 Linux, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. [rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has that already built, unofficially. Copy `.bazelversion` and `.bazelrc` from this repository, and add to `MODULE.bazel`:

```starlark
bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v0.1.0",
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "/path/to/rattle/rattle",  # the rattle/ folder in the checkout
)
```

Then put `"@passhash//:passhash"` in the `deps` of your `rattle_binary`, as [examples/accounts](examples/accounts/BUILD.bazel) does. `bazel run` proves, compiles and runs it. The first run also checks Rattle's library: minutes, up to 14 GiB.

## Calls

| Call | |
|---|---|
| `hash(password)` | The text to store, with 16 new random bytes of salt and the recommended cost. `Err(NoRandomness)` if the system gives none. |
| `verify(password, stored)` | `Ok(true)` or `Ok(false)`. `Err(Malformed)` if the text is damaged or of a kind that is not read, and `Err(TooCostly)` if it is over a limit. |
| `needs_rehash(stored)` | Whether the text is below what `hash` makes in any number or length, of scrypt, or one that `verify` gives an error for. |
| `Cost::argon2id(memory, passes, lanes)`, `Cost::scrypt(log_n, r, p)` | A cost of your own, with `memory` in KiB. `None` if a number is out of range or over a limit. |
| `hash_with(password, cost)` | `hash` at that cost. |
| `is_below(stored, cost)` | `needs_rehash` for that cost. |
| `hash_with_salt(password, salt, cost)` | With your own salt: 16 new random bytes for each text, also for equal passwords. |

If you want more than the recommended cost, use `hash_with` and `is_below` together: `needs_rehash` does not know your cost.

The recommended cost is the least that the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) named in December 2026: 19 MiB, two passes, one lane.


## Texts that it reads

| | Argon2id | scrypt |
|---|---|---|
| Form | `$argon2id$v=19$m=..,t=..,p=..$salt$hash` | `$scrypt$ln=..,r=..,p=..$salt$hash` |
| Numbers | p up to 255, m at least 8 p | N is 2^ln, 4 r p below 2^32 |
| Memory, up to 1 GiB | m KiB | 128 r (N + 2 p + 2) bytes |
| Work, up to 4 GiB | memory times t | 128 r p (2 N + 32) bytes |

Salts have 8 to 48 bytes and hashes 12 to 64, both in Base64 without padding. These are [PHC strings](https://c2sp.org/phc-strings), as argon2-cffi writes them. Refused are version 16 or none, `keyid` and `data`, padding, zeros in front of a number, and other algorithms, bcrypt among them.

If you move a database, try your own texts with `verify` before you switch.

- **Memory** counts all blocks that a hash holds at once. A few KiB more go to short buffers, and Argon2id copies the password. If the system has less, the program aborts, so limit how many logins run at once.
- **Work** keeps a hash to a few seconds. What scrypt hashes with SHA-256 is in it.
- **scrypt's N** may be any power of two, as in RustCrypto. RFC 7914 and OpenSSL want ln < 16 r, so OpenSSL refuses some texts that are read here, such as ln=17 with r=1.

## What is proved

In a build with proofs, AnTT checks these theorems, without axioms or gaps. A caller has to meet one condition, the length of the password.

- `verify` says whether the hash of the password, with the stored salt and numbers, is the stored hash. It says `Malformed` for exactly the texts that stand for no value, and `TooCostly` for exactly those over a limit.
- `hash` and `hash_with` give a text with the hash of the password and the salt that the system's `getrandom` left, or an error exactly if it did not answer with 16 bytes.
- `verify` accepts such a text for its password. It accepts another password only if both have the same hash.
- `needs_rehash` is false for exactly the texts that `verify` can compute and that are nowhere below the recommended cost, a salt of 16 bytes and a hash of 32.
- The parts in [hashing](hashing) compute what their definitions say: Argon2 (d, i and id), scrypt, PBKDF2, HMAC, BLAKE2b and SHA-256, for every input that they allow.
- No call panics, but one without enough memory aborts the program.

## What is not proved

- **That the definitions are the standards.** They are written out in `specs/` here and in each part of `hashing/`, for you to read beside the RFCs. The code gives the results of the RFCs' own examples, except for the one of scrypt that takes over 1 GiB, and agrees with other implementations on thousands of random inputs.
- **That the salt is random.** That is up to the system.
- **Time.** `verify` compares every byte wherever the first difference is, but no theorem says so, nor how long anything takes. The Base64 code looks up a table by the bytes of salt and hash.
- **Which memory is read.** It depends on the password in Argon2id after the first half of the first pass, and in scrypt in the second half of each lane. Both are designed so.
- **What stays in memory.** Nothing is wiped, so parts of the password and the hash may remain after a call.
- **How much memory a call takes.** The tests measure it.

A login for a name without an account is quicker than one with a wrong password. If names are secret, hash something there too. Sessions, peppers and limits on attempts are yours.

## Speed

Rough milliseconds for one hash with one lane, on a core of an Intel Core Ultra 9 285H. Those of passhash include the start of a test program, and the others ran inside Python.

| | passhash | Other |
|---|---|---|
| Argon2id, 19 MiB, 2 passes | 18 | 16, argon2-cffi 25.1.0 with Arch's argon2 20190702-7 |
| Argon2id, 64 MiB, 3 passes | 117 | 113, the same |
| scrypt, N = 2^17, r = 8, p = 1 | 216 | 253, OpenSSL 3.5.9 |

Lanes run one after another, so more of them bring no speed. [CONTRIBUTING](CONTRIBUTING.md) says how to repeat this and the comparison with other implementations.

## Others

What they say of themselves, in December 2026:

- [argon2-rattle](https://github.com/jiayaoqijia/argon2-rattle), [scrypt-rattle](https://github.com/jiayaoqijia/scrypt-rattle) and [bcrypt-rattle](https://github.com/jiayaoqijia/bcrypt-rattle): ports with proofs, GPL-3.0.
- [rattle-argon2](https://github.com/PraxisGrove/rattle-argon2): all three kinds, PHC strings. [rattle-scrypt](https://github.com/PraxisGrove/rattle-scrypt): derives keys. Apache-2.0.
- [rattle-crypto](https://github.com/jtrefry/rattle-crypto): hashes, MACs and signatures, checked against published examples, MIT.

## License

MIT, see [LICENSE](LICENSE). The algorithms are ported from [RustCrypto](https://github.com/RustCrypto), whose notices are in [hashing/licenses](hashing/licenses). Each ported file or package names its source and what differs.
