# Passwords in a server

## Example

If somebody copies your table of accounts, each guess at a password then costs them 19 MiB of memory and two passes over it, instead of one quick SHA-256. This is what a server does with a password, from [examples/accounts](../examples/accounts/src/passwords.rt):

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

`hash` requests fresh random salt. Reusing the salt in `hash_with_salt` can repeat a record. Use a revision counter too if a row can return to an earlier value. If no row changes, leave it: the text that is there is newer. If you end a user's sessions when the password changes, read the row and check the password again.

- **The column** takes 256 bytes of ASCII, distinguishes upper and lower case, and refuses a text that is too long instead of cutting it. Texts of `hash` have 97 bytes, those of other programs up to 200. A cut text can look like a whole one, and the right password can fail.
- **A separate secret** ("pepper") that another program mixed in is not in its texts. `verify` can't know of it and says `Ok(false)` to the right password. Such texts need the program that made them. Try some accounts whose password you know before you move.
- **A text from outside** can cost far more than yours: up to 1 GiB and some seconds in `verify`. Memory for all logins at once is what your server needs, so six logins with texts of `hash` charge 114 MiB before overhead. Let the others wait, and give `verify_within` the most that you can spare for one.
- **A missing name** has no stored text. Returning immediately can reveal which accounts exist.
  Hash the password all the same, as [the example](../examples/accounts/src/main.rt) does. Texts that cost more or less than `hash` still differ.
- **`TooCostly` and `Malformed` are no wrong passwords.** Log them, and don't count them against the user.

The compiler asks for a proof that a password is shorter than 4 GiB. The check against `LONGEST` gives it, with this `proofs/Lib.antt`:

<!-- example: examples/accounts/proofs/Lib.antt 1-3 -->
```antt
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
```

[The program around it](../examples/accounts/src/main.rt) lets you try this in a terminal, also with texts of other programs.

## Calls

| Call | |
|---|---|
| `hash(password)` | The text to store, with 16 new random bytes of salt and the recommended cost. `Err(NoRandomness)` if the system gives none. |
| `verify(password, stored)` | `Ok(true)` or `Ok(false)`. `Err(Malformed)` if the syntax or parameters are invalid or unsupported, `Err(TooCostly)` if it is over a limit. |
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
- **Work** counts mixing. The slowest measured `verify` took [about 6 seconds](#speed) on one machine. What scrypt hashes with SHA-256 is in it.

## Speed

Rough milliseconds for one hash on a core of an Intel Core Ultra 9 285H.

| | passhash | Other |
|---|---|---|
| Argon2id, 19 MiB, 2 passes | 14 | 14, argon2-cffi 25.1.0 with Arch's argon2 20190702-7 |
| scrypt, N = 2^17, r = 8, p = 1 | 176 | 210, OpenSSL 3.5.9 |
| Argon2id, 1 GiB, 4 passes | 2,320 | 2,280, argon2-cffi |
| Slowest that we found within `verify`'s limits: scrypt, 2^20, 1, 15 | 5,820 | |
| Argon2id, 2 GiB, 1 pass, 4 lanes | 1,740 | 1,590, argon2-cffi |

Lanes run one after another, so more of them bring no speed. [CONTRIBUTING](../CONTRIBUTING.md) says how to repeat this.

## Others

What they say of themselves, in December 2026:

- [argon2-rattle](https://github.com/jiayaoqijia/argon2-rattle), [scrypt-rattle](https://github.com/jiayaoqijia/scrypt-rattle), [bcrypt-rattle](https://github.com/jiayaoqijia/bcrypt-rattle): ports with proofs, GPL-3.0.
- [rattle-argon2](https://github.com/PraxisGrove/rattle-argon2): all three kinds, PHC strings. [rattle-scrypt](https://github.com/PraxisGrove/rattle-scrypt): derives keys. Apache-2.0.
- [rattle-crypto](https://github.com/jtrefry/rattle-crypto): hashes, MACs and signatures, checked against published examples, MIT.

## Operational limits

- **That each weaker text is renewed.** If a text has more memory and less work than a new one, or the other way round, nobody can say which is dearer without the
  prices of the attacker's machines, and it stays. So 20 MiB with one pass stay, with half the work of a new text. A cost of your own with at least that memory finds
  them: `needs_rehash_with(text, cost)`, then `hash_with(password, cost)`.
- **That memory and work are all of a cost.** A byte of scrypt counts like one of Argon2id. It takes about as long or up to twice, and OWASP rates it lower.
- **Texts over the limits.** RFC 9106's first choice (`m=2097152,t=1,p=4`) and scrypt with ln=20, r=8 are `TooCostly` for `verify`. Use `verify_within(password,
  text, 1 << 31, 1 << 32)`. `hash_with` makes no such texts.
- **That a renewal comes in time.** Between reading a row and writing it, the password may have changed. The library never sees your database: write over the text
  that was read, and over no other.
- **That a password that was changed stays changed.** A backup of the database has the old texts, and with them the old passwords are good again. After a restore,
  let everybody whose password changed since then choose a new one.
- **Peace with servers of 0.1.0.** Their `needs_rehash` was true for each text below any number of their cost. If you hash with a cost of your own, such as 40 MiB
  with one pass, one of them replaces that text at each login, and yours replaces it again. Bring all servers to 0.2 before you change the cost.
- **That a renewal keeps the length of a hash.** Texts of `hash` have 16 bytes of salt and 32 of hash. A text of another program with more of them and with less
  memory or work is replaced by such a one.
- **That a costly text does no harm.** Who can write to your database can make a login take what the limits allow. On a small server, give `verify_within` lower ones,
  but not below the cost that you hash with: 19,922,944 bytes of memory and 39,845,888 of work for `hash`. Else nobody can log in.
- **One password for each scrypt text.** scrypt and PBKDF2 begin with HMAC, which takes "abc" and "abc" with a zero byte behind it for the same key, and a
  password over 64 bytes for its SHA-256. So does every other program. Texts of `hash` have none of this.
- **Reading other kinds:** Argon2i and Argon2d (older versions of PHP and argon2-cffi made Argon2i), Argon2 of version 16, PBKDF2 and bcrypt. They are
  `Malformed`. So is Django's `argon2$argon2id$..`, until you cut off its first word.
- **To notice a separate secret** ("pepper") or associated data. If the text names them, by `keyid` or `data`, it is `Malformed`. If it does not, nothing in it says so, and
  the right password is `Ok(false)`, like a wrong one.
- **To notice each cut text.** One that was cut at certain places is a whole text with a shorter hash, and the original password can give `Ok(false)`.
- **That OpenSSL reads each scrypt text.** RFC 7914 and OpenSSL want ln below 16 r. We take ln=17 with r=1 too, and `Cost::scrypt` makes it.
- **A wise cost.** `Cost::argon2id(8, 1, 1)` is taken. The three numbers are all `u32`, so mind their order: memory in KiB, passes, lanes.
- **Enough memory.** Each login takes 19 MiB for its time, or as much as its text asks for, and a program without memory aborts, with all its logins. Limit how many run at once:
  the memory that you have for them, divided by the limit that you give `verify_within`.
- **A short answer to a long password.** Set a limit, as the example does.
- **Equal login times.** Include missing names in rate and concurrency limits. Registration still reports a taken name.
- **That equal letters are equal bytes.** Two systems may send an accented letter in two ways. Normalise before `hash`, and always in the same way.
- **That a text belongs to its user.** Who copies the text of one user to another has given them the password too.
- **That nothing stays in memory.** Nothing is wiped, and it can get into the swap or a core file. A server can switch core files off with
  `prctl_set_dumpable(4, 0)`.
- **That one call of `getrandom` was the only one.** The contract says where the salt comes from. That nothing was drawn and thrown away before is only read in the source.
- **Which memory is read**: it depends on the password, by design of both algorithms.
- **Faster hashes with more lanes.** They run one after another.
