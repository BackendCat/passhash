# What passhash promises

The rows are about version 0.2.1, which is not released yet. *Proof*: AnTT checked the contract or the lemma that is named, for every input, in a build with proofs. *Tests* compare the
same code, built without proofs, with Python's hashlib and the reference Argon2. They are functions of `tests/compare.py`, if no other file is named.
*Nothing*: we mean it, and no check of ours holds it.

A contract for `verify` alone would be kept by a library that calls every text damaged. Here it says for which texts that is the answer, and that good
texts of other programs are taken is tested.

## Promises

**Store a password**

| Promise | Held by | Where |
|---|---|---|
| `verify` accepts the text of `hash` for its password | proof, tests | `hash` (`IsNewHash`), `lemmas/Agreement.antt` (`own_password`); `new_hashes` |
| The text has a salt of 16 bytes that the system gave in answer to `getrandom`. Without them there is an error and no text | proof, tests with a kernel that refuses | `IsNewHash`; `failing_randomness` |
| Two texts for one password differ | tests on ten texts for each kind of call; the rest is the system's randomness | `new_hashes` |
| The whole password counts, at any length below 4 GiB, with zero bytes and without a cut after byte 72. In scrypt texts it counts as [HMAC takes it](#what-we-do-not-promise) | proof, tests | `hash_with_salt` (`IsHash`); `hash_with_salt_cases` |
| The text has no part of the password in it, only the algorithm, its numbers, the salt and the hash | proof | `IsHash` (`written`) |
| It is ASCII without blanks or quotes, 97 bytes long from `hash` and at most 101 from `hash_with` | proof of its form; the lengths are counted by hand | `specs/Text.antt` (`written`) |
| Other programs verify our texts | tests: byte for byte what the reference Argon2 writes; for scrypt the hash is that of OpenSSL | `hash_with_salt_cases`, `new_hashes` |
| The recommended cost is one that OWASP names, in December 2026 its least | nothing but reading | `Cost::recommended` |

**Check a password**

| Promise | Held by | Where |
|---|---|---|
| `Ok(true)` comes exactly if the password's hash, with the text's salt and numbers, is the stored hash, all of it | proof, tests | `verify_within` (`verdict_within`, `is_same`); `verify_cases` |
| A damaged text is `Err(Malformed)` and never `Ok(false)`, unless the damage gives another complete text | proof, tests with thousands of small changes | `verify` (`malformed`), `read`; `verify_cases` |
| No text with a hash below 12 bytes or a salt below 8 is taken | proof, tests | `is_well_formed`; `verify_cases` |
| A text has one spelling: no zero in front of a number, padding, blank, line end or other order | proof, tests | `Reads`; `verify_cases` (`ODD_TEXTS`, `damaged`) |
| Argon2id texts of argon2-cffi are taken, and so are those of others that write the same form, within the limits | tests with argon2-cffi; **nothing** for PHP, Go and libsodium | `verify_cases` |
| scrypt texts in the form `$scrypt$ln=..,r=..,p=..$` are taken | tests against OpenSSL's hashes; for passlib the form was compared by hand | `verify_cases` |
| `verify` computes no text that costs more than 1 GiB of memory for its blocks or 4 GiB of work, and `verify_within` none above the caller's limits. Such a text is refused before anything is computed | proof of the numbers and the refusal; tests for the memory | `is_within`, `verdict_within`; `limit_cases`, `verify_within_cases`, `memory` |
| `verify_within` takes any limits, none of its numbers overflows, and a text within them is computed, also RFC 9106's first choice and scrypt with ln=20 | proof, tests | `Algorithm::memory`, `Algorithm::work`, `kdf::scrypt`; `verify_within_cases` |
| At the limits of `verify` that takes some seconds: 2.3 for Argon2id, and up to 5.8 for scrypt with small blocks | nothing, measured on one laptop | `tests/speed.py` |
| Neither a jump nor an address in the comparison of two hashes depends on their bytes, so its time does not tell where they differ | tests: a script follows the bytes through the machine code, of the proved program too | `tests/constant_time.py` |

**Renew old texts**

| Promise | Held by | Where |
|---|---|---|
| Renewing never lowers the memory or the work of a text: `needs_rehash` is true only if the text is above what `hash` makes in neither, and below it in one, or in the length of salt or hash | proof, tests with what Go, RFC 9106, OWASP and others propose | `needs_rehash` (`due`, `is_due`); `needs_rehash_cases` |
| Each such text is found, scrypt texts among them | proof, tests | `needs_rehash` (`value`); `needs_rehash_cases` |
| The same for a cost of your own, with `needs_rehash_with` | proof, tests | `needs_rehash_with`; `needs_rehash_with_cases` |
| `needs_rehash` is false for what `hash` has just made, and `needs_rehash_with` for what `hash_with` made at that cost | proof, tests | `lemmas/Agreement.antt` (`new_text_is_kept`); `new_hashes` |
| `is_below` is false only for a text that `verify` can compute and that reaches the cost in each number, with a salt of 16 bytes and a hash of 32. What `hash_with` made at that cost does | proof, tests | `is_below` (`Reaches`), `new_text_reaches`; `is_below_cases`, `new_hashes` |

**Choose a cost**

| Promise | Held by | Where |
|---|---|---|
| `Cost::argon2id` and `Cost::scrypt` give `None` exactly for numbers out of range or over a limit | proof, tests | `IsCost`; `hash_with_salt_cases` |
| Each `Cost` that exists can be hashed with, and `verify` takes the text in this version | proof | `valid`, `affordable` in `Cost`; `IsHash` |

**Use the parts in `hashing/`**

| Promise | Held by | Where |
|---|---|---|
| Argon2 d, i and id, scrypt, PBKDF2 and HMAC with SHA-256, SHA-256 and BLAKE2b give what the definitions say, for each input that their `requires` allows | proof | `ensures value` of each |
| The definitions are those of the standards | tests with the standards' examples and with thousands of random inputs | `vectors`, `argon2_cases`, `argon2_with_secret_cases`, `scrypt_cases`, `pbkdf2_cases` |

**In any program**

| Promise | Held by | Where |
|---|---|---|
| No password and no text makes a call panic or read outside its memory, unless memory runs out | proof | `#![total]`, `#[never_panics]` |
| Nothing is printed, opened or sent. The only call to the system is `getrandom` | proof | `specs/Allows.antt` |
| `Unreadable` and `NoRandomness` have nothing of the password or the text in them | by their types | `src/lib.rt` |

## Together

| Promise | Held by | Where |
|---|---|---|
| Texts by 0.1.0 are verified by each later version, also those at its limits | tests with texts that the released version made. The file only grows | `released_cases`, `tests/stored-by-0.1.0.txt` |
| If a renewal fails, for lack of random bytes or because the database is down, the old text is still good | proof that `verify` changes nothing; the order is your program's | `examples/accounts` (`log_in`) |
| Two logins that both renew: whichever text is stored last is good for the password that both had read | proof, as each is good by itself | `IsNewHash` |
| A renewal undoes no new password and no dearer renewal, if your program writes it [only over the text that was read](../README.md#storing-the-texts) | tests with two connections to SQLite; the condition is your program's | `tests/storing.py`; `examples/accounts` (`renew`) |
| No endless renewal: after one with `hash`, `needs_rehash` is false, also for a scrypt text | proof; tests of the example | `new_text_is_kept`; `tests/accounts.py` |
| Two servers whose `hash` spends different costs don't replace each other's texts in turn, if both ask `needs_rehash` of 0.2.0 or later, or `needs_rehash_with` for the cost that they hash with. [Not with 0.1.0](#what-we-do-not-promise) | proof for these two rules | `lemmas/Agreement.antt` (`no_return`) |
| A text over a limit is `Err(TooCostly)` in `verify`, and `needs_rehash` leaves it alone, as it does with one that can't be read | proof, tests | `verdict`, `is_due`; `needs_rehash_cases` |
| Several threads can call at once | nothing: there is no shared state in the source | |

## What we rely on

- **AnTT and Rattle's compiler.** If wrong, the proofs may be, or the program is another one. In a build without proofs, nobody checks that a password is below
  4 GiB, and a longer one gets a wrong hash.
- **The definitions in `specs`** are those of the standards. If not, other programs refuse our texts. The tests look for that.
- **Argon2 and scrypt.** If somebody finds a shortcut, stored hashes are guessed faster.
- **The system's random bytes.** If they repeat, equal passwords can be seen.
- **The processor** takes as long for one byte as for another where no jump and no address depends on it.
- **OWASP's advice** grows with the years. `hash` follows in a new version, and `needs_rehash` with it.

## What we do not promise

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
- **To notice each cut text.** One that was cut at certain places is a whole text with a shorter hash, and then every password is `Ok(false)`.
- **That OpenSSL reads each scrypt text.** RFC 7914 and OpenSSL want ln below 16 r. We take ln=17 with r=1 too, and `Cost::scrypt` makes it.
- **A wise cost.** `Cost::argon2id(8, 1, 1)` is taken. The three numbers are all `u32`, so mind their order: memory in KiB, passes, lanes.
- **Enough memory.** Each login takes 19 MiB for its time, or as much as its text asks for, and a program without memory aborts, with all its logins. Limit how many run at once:
  the memory that you have for them, divided by the limit that you give `verify_within`.
- **A short answer to a long password.** Set a limit, as the example does.
- **The same time for a name without an account.** Hash something there too.
- **That equal letters are equal bytes.** Two systems may send an accented letter in two ways. Normalise before `hash`, and always in the same way.
- **That a text belongs to its user.** Who copies the text of one user to another has given them the password too.
- **That nothing stays in memory.** Nothing is wiped, and it can get into the swap or a core file. A server can switch core files off with
  `prctl_set_dumpable(4, 0)`.
- **That one call of `getrandom` was the only one.** The contract says where the salt comes from. That nothing was drawn and thrown away before is only read in the source.
- **Which memory is read**: it depends on the password, by design of both algorithms. The Base64 code looks up a table by the bytes of salt and hash.
- **Faster hashes with more lanes.** They run one after another.
