# passhash

Stores the passwords of a web app or server as [Argon2id](https://www.rfc-editor.org/rfc/rfc9106) hashes, checks them at login, and says when a new hash would be stronger than a stored one. For [Rattle](https://github.com/anthropics/rattle) programs. What it computes is proved equal to [a definition](specs) of Argon2id and scrypt.

[![proved build](https://github.com/BackendCat/passhash/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/passhash/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this library, and Rattle is a research preview. Read [what is not proved](#what-is-not-proved) before you store real passwords with it.

## Example

If somebody copies your table of accounts, each guess at a password then costs them 19 MiB of memory and two passes over it, instead of one quick SHA-256. This is what a server does with a password, from [examples/accounts](examples/accounts/src/passwords.rt):

<!-- example: examples/accounts/src/passwords.rt 3-39 -->
```rust
use passhash::{Unreadable, hash, needs_rehash, verify};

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

/// What a login gives.
#[derive(Drop)]
pub enum LogIn {
    Wrong,
    /// Nobody can log in with this stored text. That is for the operator to see, and no wrong try of the user.
    Unusable(Unreadable),
    /// `renewed` is a stronger text for the same password. It may only replace the text that was read, see `renew`.
    Welcome { renewed: Option<String> },
}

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

A password is bytes, here the UTF-8 of a string. A login has to encode it as the registration did, and an accented letter has two encodings in Unicode.

## Storing the texts

**Replace a text only if the row still has the one that you read.** Between reading and writing, the user may have changed the password, and a renewal that comes late would bring the old one back:

```sql
UPDATE accounts SET stored = :renewed WHERE name = :name AND stored = :read
```

Each text has a salt of its own, so no two are the same, and this needs no other column. If no row changes, leave it: the text that is there is newer. If you end a user's sessions when the password changes, read the row and check the password again.

- **The column** takes 256 bytes of ASCII, distinguishes upper and lower case, and refuses a text that is too long instead of cutting it. Texts of `hash` have 97 bytes, those of other programs up to 200. A cut text can look like a whole one, and then every password is wrong.
- **A separate secret** ("pepper") that another program mixed in is not in its texts. `verify` can't know of it and says `Ok(false)` to the right password. Such texts need the program that made them. Try some accounts whose password you know before you move.
- **A text from outside** can cost far more than yours: up to 1 GiB and some seconds in `verify`. Memory for all logins at once is what your server needs, so 128 MiB are enough for six logins with texts of `hash`. Let the others wait, and give `verify_within` the most that you can spare for one.
- **`TooCostly` and `Malformed` are no wrong passwords.** Log them, and don't count them against the user.

The compiler asks for a proof that a password is shorter than 4 GiB. The check against `LONGEST` gives it, with this `proofs/Lib.antt`:

<!-- example: examples/accounts/proofs/Lib.antt 1-3 -->
```antt
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
```

[The program around it](examples/accounts/src/main.rt) lets you try this in a terminal, also with texts of other programs.

## Install

You need x86-64 Linux, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. [rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has that already built, unofficially. These lines fetch it and [the example](examples/accounts), and try the example:

```sh
curl -fL https://github.com/BackendCat/passhash/archive/refs/tags/v0.2.1.tar.gz | tar -xz &&
  cd passhash-0.2.1 && mkdir -p .cache/upstream &&
  curl -fL https://github.com/BackendCat/rattle-prebuilt/releases/download/rattle-3237c1496/rattle-3237c1496-linux-x86_64.tar.zst |
  tar --zstd -xC .cache/upstream &&
  printf 'register ann rosebud\nlogin ann rosebud\n' | bazel run //examples/accounts
```

It says `registered` and `welcome`. The first run also checks Rattle's library: 7 minutes in a test with empty caches, and up to 14 GiB of memory.

For a program of your own, copy `.bazelversion` and `.bazelrc` from this repository, and add to `MODULE.bazel`:

```starlark
bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v0.2.1",
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "/path/to/rattle/rattle",  # the rattle/ folder in the checkout
)
```

Then put `"@passhash//:passhash"` in the `deps` of your `rattle_binary`, as [examples/accounts](examples/accounts/BUILD.bazel) does.

## Calls

| Call | |
|---|---|
| `hash(password)` | The text to store, with 16 new random bytes of salt and the recommended cost. `Err(NoRandomness)` if the system gives none. |
| `verify(password, stored)` | `Ok(true)` or `Ok(false)`. `Err(Malformed)` if the text is damaged or of another kind, `Err(TooCostly)` if it is over a limit. |
| `verify_within(password, stored, memory_limit, work_limit)` | `verify` with your own limits, in bytes: lower for a small server, or higher. Below 19,922,944 of memory or 39,845,888 of work, it refuses every text of `hash`. |
| `needs_rehash(stored)` | Whether to replace the text by a new one of `hash`. |
| `Cost::argon2id(memory, passes, lanes)`, `Cost::scrypt(log_n, r, p)` | A cost of your own, with `memory` in KiB. `None` if a number is out of range or over a limit, but not if it is weak. |
| `hash_with(password, cost)`, `needs_rehash_with(stored, cost)` | `hash` and `needs_rehash` at that cost. Use both together. |
| `is_below(stored, cost)` | Whether the text misses that cost in any number, or can't be computed: for a policy, not for renewing. |
| `hash_with_salt(password, salt, cost)` | With your own salt: 16 new random bytes for each text. |

**Renewing never lowers the memory or the work of a text.** `needs_rehash` is true only if a new text takes at least as much of both, and more of one or a longer salt or hash. So 64 MiB with one pass, usual in Go, stay as they are, and so does scrypt from ln=15, r=8 on. 20 MiB with one pass stay too, with half the work: to renew these, use `hash_with` and `needs_rehash_with` at a cost with as much memory.

**A scrypt text takes a second password**, here and in every other program: zero bytes behind a password change nothing, up to 64 bytes in all, and a longer one has the hash of its own SHA-256. Texts of `hash` have none of this.

The recommended cost is the least of [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) in December 2026: 19 MiB, two passes, one lane.

## Texts that it reads

| | Argon2id | scrypt |
|---|---|---|
| Form | `$argon2id$v=19$m=..,t=..,p=..$salt$hash` | `$scrypt$ln=..,r=..,p=..$salt$hash` |
| Numbers | p up to 255, m at least 8 p | N is 2^ln, 4 r p below 2^32 |
| Memory, for `verify` up to 1 GiB | m KiB | 128 r (N + 2 p + 2) bytes |
| Work, for `verify` up to 4 GiB | memory times t | 128 r p (2 N + 32) bytes |

Salts have 8 to 48 bytes and hashes 12 to 64, both in Base64 without padding. These are [PHC strings](https://c2sp.org/phc-strings), as argon2-cffi writes them. Refused are Argon2i, Argon2d, version 16 or none, `keyid`, `data`, padding, zeros in front of a number, anything behind the hash, such as a line end or zero bytes, and other algorithms, such as bcrypt. Django writes `argon2` in front: cut that word off.

Before you move a database, try your texts with `verify`. RFC 9106's first choice (2 GiB) and scrypt with ln=20, r=8 are above its limits: they need `verify_within`.

- **Memory** counts all blocks that a hash holds at once. Without enough, the program aborts, so limit how many logins run at once. Who can write to your database can make a login take all that the limits allow.
- **Work** bounds the time: [up to about 6 seconds](#speed) for `verify`. What scrypt hashes with SHA-256 is in it.

## What is proved

In a build with proofs, AnTT checks these theorems, without axioms or gaps. [docs/guarantees.md](docs/guarantees.md) lists every promise with what holds it, and what we do not promise.

- `verify` says whether the password has the stored hash. It says `Malformed` for exactly the texts that stand for no value, and `TooCostly` for exactly those over a limit, whatever limits `verify_within` gets.
- `hash` gives a text with the password's hash and the salt from `getrandom`, or an error exactly if that did not give 16 bytes. `verify` accepts this text for its password.
- If `needs_rehash` is true, a renewal lowers neither memory nor work. It is false for what `hash` has just made.
- The parts in [hashing](hashing) compute what their definitions say: Argon2 (d, i and id), scrypt, PBKDF2, HMAC, BLAKE2b and SHA-256.
- No call panics, but one without enough memory aborts the program.

## What is not proved

- **That the definitions are the standards.** They are in `specs/`, here and in each part of `hashing/`. The code gives the results of the RFCs' examples, and agrees with other programs on thousands of random inputs.
- **Time.** `verify` compares every byte wherever the first difference is. [A script](tests/constant_time.py) finds no jump and no address in the compiled comparison that depends on a hash. But both algorithms choose by the password which memory they read.
- **What stays in memory.** Nothing is wiped, so parts of the password and the hash may remain, and get into a core file or the swap.

A login for a name without an account is quicker than one with a wrong password. If names are secret, hash something there too.

## Speed

Rough milliseconds for one hash on a core of an Intel Core Ultra 9 285H.

| | passhash | Other |
|---|---|---|
| Argon2id, 19 MiB, 2 passes | 14 | 14, argon2-cffi 25.1.0 with Arch's argon2 20190702-7 |
| scrypt, N = 2^17, r = 8, p = 1 | 176 | 210, OpenSSL 3.5.9 |
| Argon2id, 1 GiB, 4 passes | 2,320 | 2,280, argon2-cffi |
| Slowest that we found within `verify`'s limits: scrypt, 2^20, 1, 15 | 5,820 | |
| Argon2id, 2 GiB, 1 pass, 4 lanes | 1,740 | 1,590, argon2-cffi |

Lanes run one after another, so more of them bring no speed. [CONTRIBUTING](CONTRIBUTING.md) says how to repeat this.

## Others

What they say of themselves, in December 2026:

- [argon2-rattle](https://github.com/jiayaoqijia/argon2-rattle), [scrypt-rattle](https://github.com/jiayaoqijia/scrypt-rattle), [bcrypt-rattle](https://github.com/jiayaoqijia/bcrypt-rattle): ports with proofs, GPL-3.0.
- [rattle-argon2](https://github.com/PraxisGrove/rattle-argon2): all three kinds, PHC strings. [rattle-scrypt](https://github.com/PraxisGrove/rattle-scrypt): derives keys. Apache-2.0.
- [rattle-crypto](https://github.com/jtrefry/rattle-crypto): hashes, MACs and signatures, checked against published examples, MIT.

## License

MIT, see [LICENSE](LICENSE). The algorithms are ported from [RustCrypto](https://github.com/RustCrypto), whose notices are in [hashing/licenses](hashing/licenses). Each ported file or package names its source and what differs.
