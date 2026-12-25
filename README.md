# passhash

Stores passwords as one text and checks them later, for [Rattle](https://github.com/anthropics/rattle) programs on x86-64 Linux. New hashes use Argon2id, and scrypt texts are read too. Both algorithms are proved to compute what RFC 9106 and RFC 7914 define.

Nobody has audited this library. See [what is not proved](#what-is-not-proved) before you use it.

## Use

From [examples/accounts](examples/accounts/src/main.rt), a program that registers, logs in, and replaces a weaker text at the next login:

```rust
use passhash::{hash, needs_rehash, verify};

#[unconfined]
fn log_in(stored: &mut String, password: &str) -> &'static str {
    if password.len() > LONGEST {
        return "wrong name or password";
    }
    match verify(password.as_bytes(), stored) {
        Ok(true) => {}
        Ok(false) => return "wrong name or password",
        Err(_) => return "the stored text is damaged",
    }

    // Only now is the password at hand to be hashed again.
    if needs_rehash(stored) && let Some(new) = new_text(password) {
        *stored = new;
        return "welcome, and the stored text is new";
    }
    "welcome"
}

/// `None` if the password is too long, or if the system has no random bytes.
#[unconfined]
fn new_text(password: &str) -> Option<String> {
    if password.len() > LONGEST {
        return None;
    }
    hash(password.as_bytes()).ok()
}
```

It stores texts like `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`.

`password` is a `&[u8]`, and the compiler asks for a proof that it is shorter than 4 GiB. A check of its length, as above, is enough.

| Call | |
|---|---|
| `hash(password)` | The text to store, with 16 new random bytes of salt and the recommended cost. `Err(NoRandomness)` if the system gives none. |
| `verify(password, stored)` | Whether it is the password. `Err(Malformed)` for a damaged text, and `Err(TooCostly)` for one that asks for over 1 GiB of memory or 4 GiB of mixing. |
| `needs_rehash(stored)` | Whether the text is weaker than what `hash` makes, or unreadable. |
| `hash_with(password, salt, cost)` | With your own salt and cost. No two passwords may share a salt. |
| `is_weaker(stored, cost)` | `needs_rehash` for your own cost. |
| `Cost::argon2id(memory, passes, lanes)`, `Cost::scrypt(log_n, r, p)` | `None` if the RFC or the limits above rule the numbers out. |

The recommended cost is the least that the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) named in December 2026: 19 MiB, two passes, one lane. The texts are [PHC strings](https://c2sp.org/phc-strings), as argon2-cffi writes them. Each value has one spelling, and `verify` calls any other one malformed.

`hashing/` has the algorithms as separate packages: `argon2` (Argon2d, Argon2i and Argon2id, with secret and associated data), `blake2b` (without a key), `sha256`, and `kdf` (HMAC, PBKDF2 and scrypt).

## What is proved

AnTT checks these theorems in each build, without axioms or gaps. The definitions are in [specs](specs) and in the `specs` folder of each algorithm, to be read beside the standards.

- `verify` answers with whether the standard's hash of the password, with the stored salt and numbers, is the stored hash. It says `Malformed` for exactly the texts that stand for no value.
- What `hash` and `hash_with` return stands for the standard's hash of the password. `verify` accepts it for the same password, and it accepts another password only if both have the same hash.
- `needs_rehash` is false for exactly the texts that are of Argon2id and at least as strong in every number and length.
- Argon2, scrypt, PBKDF2, HMAC, BLAKE2b and SHA-256 compute what their definitions say, for all inputs.
- No call panics, except that running out of memory ends the program.

## What is not proved

- **That the salt is random.** The theorem says that there is one of 16 bytes. That it comes from the system's `getrandom` is a few lines to read in [src/lib.rt](src/lib.rt).
- **Time.** `verify` compares every byte wherever the first difference is, but no theorem says so, nor how long anything takes. The Base64 code looks up a table and branches by the bytes of the salt and the hash.
- **Memory accesses are not secret.** Argon2id reads memory at places that depend on the password after the first half of its first pass, and scrypt does in its second half. Both are designed so.
- **Memory is not wiped.** The hash and the working memory stay in freed memory. Your copy of the password is yours to wipe.
- **That the definitions match the RFCs.** The code gives the results of the RFCs' own vectors, and agrees with other implementations on thousands of random inputs.

Lanes are computed one after another. More lanes give the right hash, but no speed. Encryption, sessions, tokens, peppers and bcrypt are not here.

## Speed

One core of an Intel Core Ultra 9 285H, in milliseconds. The machine was busy with other work, so the ratio says more than the numbers.

| | passhash | Other |
|---|---|---|
| Argon2id, 19 MiB, 2 passes | 23 | 21, reference program |
| Argon2id, 64 MiB, 3 passes | 154 | 145, reference program |
| scrypt, N = 2^17, r = 8, p = 1 | 269 | 306, OpenSSL |

The reference is libargon2 as Arch Linux builds it, with SSE2. A build with AVX2 or AVX-512 is faster. To repeat it:

```sh
tests/run.sh    # builds the driver, and compares all calls with other implementations
taskset -c 3 python3 tests/speed.py .scratch/unproved/driver
```

## Others

- [argon2-rattle, scrypt-rattle and bcrypt-rattle](https://github.com/jiayaoqijia) are proved too, under the GPL-3.0. Argon2id has one lane there. For bcrypt, go there.
- PraxisGrove's rattle-argon2 and rattle-scrypt also have all kinds of Argon2 and stored texts. The index of Rattle libraries lists them as unproved.
- [rattle-crypto](https://github.com/jtrefry/rattle-crypto) has many more algorithms, under the MIT license and without contracts.

## Sources

The code of the algorithms is ported from [RustCrypto](https://github.com/RustCrypto), whose notices are in [hashing/licenses](hashing/licenses). The head of each ported file or package names its source and what differs.
