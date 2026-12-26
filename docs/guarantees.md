# What passhash promises

The rows are about the 0.3.1 checkout. *Proof*: AnTT checked the contract or the lemma that is named, for every input, in a build with proofs. *Tests* compare the
same code, built without proofs, with Python's hashlib and the reference Argon2. `tests/parts` is a proved program. Other tests are functions of `tests/compare.py`, if no other file is named.
*Nothing*: we mean it, and no check of ours holds it.

A contract for `verify` alone would be kept by a library that calls every text damaged. Here it says for which texts that is the answer, and that good
texts of other programs are taken is tested.

## From PHC text to a verdict

| Step | Check |
|---|---|
| Text to fields | Proved in `stored::read`. Only the exact spelling of a well-formed record passes. The private decoder alone accepts other spellings. |
| Fields to bytes and back | Proved for unpadded base64. For n bytes the field takes (4n + 2) divided by 3, rounded down. See `Envelope.field-size`. |
| Sizes on disk | Proved by `Envelope.stored-size`. Salt takes 11 to 64 characters and hash 16 to 86. The entire record takes at most 198 bytes. The early input cutoff is 256. |
| Record to answer | Proved by `checked` and `verdict`. For passwords shorter than 2^32 bytes, either Boolean result requires a readable record within both limits. The answer agrees with the specified comparison. These bounds count the specified memory and work. |
| Use in a service | Interoperation is tested. Trust the caller to choose limits and budget overhead and simultaneous calls. |

The size bound applies even to records that cost too much to verify.
It leaves room below the 256-byte input cutoff. The result clauses do
not count calls or order the work. The cost precondition on `computed`
checks the call used here. A second, redundant computation within the
limits would still meet it.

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
| `verify` computes no text that costs more than 1 GiB of memory for its blocks or 4 GiB of work, and `verify_within` none above the caller's limits. The implementation checks the cost before running the password hash | proof of the formulas, refusal and that the call to `computed` in `verify_within` requires both limits to hold. A test looks at the memory of a refusal. That nothing else computes a hash is read in the code | `is_within`, `verdict_within`, `computed` (within), `proofs/Invariants.antt`; `refusal_memory`, `limit_cases`, `verify_within_cases`, `memory` |
| `verify_within` takes any limits, none of its numbers overflows, and a text within them is computed, also RFC 9106's first choice and scrypt with ln=20 | proof, tests | `Algorithm::memory`, `Algorithm::work`, `kdf::scrypt`; `verify_within_cases` |
| At the limits of `verify` that takes some seconds: 2.3 for Argon2id, and up to 5.8 for scrypt with small blocks | nothing, measured on one laptop | `tests/speed.py` |
| The tested hash comparison showed no branch or address chosen by the compared bytes | machine code tests on the listed builds | `tests/constant_time.py` |
| The listed runs found no unlisted dependence on marked data. Exceptions include results and memory access in Argon2 and scrypt | tests on x86-64 with AVX2 and Rattle 3237c14. These runs say nothing about other inputs or processors and do not prove constant time | `tests/secret_time.py`, `tests/secret_time.txt` |

**Renew old texts**

| Promise | Held by | Where |
|---|---|---|
| Renewing never lowers the memory or the work of a text: `needs_rehash` is true only if the text is above what `hash` makes in neither, and below it in one, or in the length of salt or hash | proof, tests with what Go, RFC 9106, OWASP and others propose | `needs_rehash` (`due`, `is_due`); `needs_rehash_cases` |
| Each such text is found, scrypt texts among them | proof, tests | `needs_rehash` (`value`); `needs_rehash_cases` |
| The same for a cost of your own, with `needs_rehash_with` | proof, tests | `needs_rehash_with`; `needs_rehash_with_cases` |
| `needs_rehash` is false for what `hash` has just made, and `needs_rehash_with` for what `hash_with` made at that cost | proof, tests | `lemmas/Agreement.antt` (`new_text_is_kept`); `new_hashes` |
| `is_below` is false only for a text that `verify` can compute and that reaches the cost in each number, with at least 16 bytes of salt and at least 32 bytes of hash. What `hash_with` made at that cost does | proof, tests | `is_below` (`Reaches`), `new_text_reaches`; `is_below_cases`, `new_hashes` |

**Choose a cost**

| Promise | Held by | Where |
|---|---|---|
| `Cost::argon2id` and `Cost::scrypt` give `None` exactly for numbers out of range or over a limit | proof, tests | `IsCost`; `hash_with_salt_cases` |
| Each `Cost` that exists can be hashed with, and `verify` takes the text in this version | proof | `valid`, `affordable` in `Cost`; `IsHash` |

**Use the parts in `hashing/`**

| Promise | Held by | Where |
|---|---|---|
| Argon2 d, i and id, scrypt, PBKDF2 and HMAC with SHA-256, SHA-256 and BLAKE2b give what the definitions say, for each input that their `requires` allows | proof | `ensures value` of each |
| The definitions are those of the standards | proof for published examples of SHA-256, BLAKE2b, HMAC, PBKDF2 and scrypt. Tests with more of them, and with thousands of random inputs | `lemmas/Examples.antt` of each; `vectors`, `argon2_cases`, `argon2_with_secret_cases`, `scrypt_cases`, `pbkdf2_cases` |

**Hash a file or authenticate a message**

| Promise | Held by | Where |
|---|---|---|
| SHA-384 and SHA-512 give the digest of the whole slice under the FIPS 180-4 definitions here | proof | `sha2_512`, `sha384` and `sha512` contracts |
| These definitions are the standard's | proof for its examples, tests with random messages against hashlib | `sha2_512/lemmas/Examples.antt`; `sha512_cases` |
| `start` represents empty input and `sha256::start_after` includes exactly the supplied block | proof | `stream-start-returns`, `stream-start_after-returns` |
| SHA-256, SHA-512 and HMAC-SHA-256 accept the next slice exactly when the total byte count fits in 64 bits, including the 64-byte HMAC prefix | proof | `add` (`overflow`) in both `stream.rt` files and `mac.rt`, `mac-start-returns` |
| Finishing after successful additions gives the one-shot answer on their concatenation with the original key for HMAC | proof | `Holds`, `stream-add-returns`, `stream-finish-returns`, `mac-add-returns`, `mac-finish-returns` |
| `kdf::mac::verify` says yes exactly to the code of the message under the key, all 32 bytes of it | proof, tests | `mac-verify-returns`; `cases_in_parts` |
| The tested message code comparison showed no branch or address chosen by the compared bytes | machine code tests | `tests/constant_time.py` |
| Empty input, empty parts, split padding blocks and a long HMAC key work | tests | `tests/parts/src/main.rt` (`main` and `in_parts`); `cases_in_parts` |

**Combine text with a ChaCha20 stream**

| Promise | Held by | Where |
|---|---|---|
| `mask` gives 64 bytes for the supplied block number and `chacha20` starts there, including across eight-block batches | proof, tests | contracts in `sealing/chacha20/src/lib.rt`; `chacha20_cases`, `tests/parts` (`main`) |
| The definition is that of RFC 8439 | proof for its examples, tests with random texts against OpenSSL | `sealing/chacha20/lemmas/Examples.antt`; `chacha20_cases` |
| A second call on the result with the same arguments restores every byte | proof | `sealing/chacha20/lemmas/Back.antt` (`back`) |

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
| Finishing leaves the state available for another addition | proof, tests for SHA-512 | `finish` takes a shared reference, `tests/parts` (`main`) |
| HMAC keys up to a block and longer than a block follow the same padding rule as the one-shot call | proof, tests | `whole_block`, `mac-start-returns`, `tests/parts` (`main`) |

## What we rely on

- **AnTT and Rattle's compiler.** If wrong, the proofs may be, or the program is another one. In a build without proofs, nobody checks that a password is below
  4 GiB, and a longer one gets a wrong hash.
- **The definitions in `specs`** are those of the standards. If not, other programs refuse our texts. The tests look for that.
- **Argon2 and scrypt.** If somebody finds a shortcut, stored hashes are guessed faster.
- **The system's random bytes.** If they repeat, equal passwords can be seen.
- **The processor** takes as long for one byte as for another where no jump and no address depends on it.
- **OWASP's advice** grows with the years. `hash` follows in a new version, and `needs_rehash` with it.
- **SHA-2, HMAC and ChaCha20.** Their security is assumed. A proof of output bytes alone cannot establish it.

## What we do not promise

- **Authentication from ChaCha20, or a check of its numbers.** Use an authenticated format such as age for files. No call notices a
  block number that is used twice under one key and nonce. That happens with a second text, with a piece whose `first` was not
  raised, and behind number 2^32 - 1, where 0 follows (`numbers_start_over`). Keep the 64-byte blocks at most 2^32 minus `first`.
- **Unlimited input.** For SHA-256 use fewer than 2^61 bytes. For HMAC apply that bound to the key and to the message plus
  64 bytes. The encoded bit length wraps before the byte counter overflows.
- **Fixed memory during addition.** A partial block can require a temporary copy of the next slice. Feed bounded chunks.
  Only the remainder and hash state persist between calls. Keep HMAC state private. No secret is wiped.
- **Every weaker text renewed.** A higher memory cost with less work can stay. Choose a cost that covers both.
  Version 0.1.0 can undo a renewal by another server. Upgrade all servers before changing costs.
- **One password per scrypt text.** HMAC pads short keys with zero bytes and hashes keys longer than 64 bytes first.
  Use Argon2id for new accounts.
- **Unlimited login resources.** Memory exhaustion aborts the program. Bound concurrency. Costs above the defaults
  need `verify_within`. Validate costs before storing a new text.
- **Equal login times.** The account example makes a hash for an unknown name within the length limit if randomness is available. Stored costs can differ. The proofs cover values, not the time or number of calls made by an application.
- **Database consistency.** Update only the row you read. A restore can bring old passwords back.
- **Universal interoperability or constant time.** Check imports before migration and use the same password encoding.
  Neither a pepper nor a truncated hash is always detectable. Argon2d reads memory at places that depend on the password in all passes, Argon2id
  from the middle of the first pass on, and scrypt in its second half. RFC 9106 and RFC 7914 prescribe that. Whoever runs a program on the same
  processor and watches that can try guesses of the password at less than the full cost. Everything else is [only tested](#promises), on the machine code of one
  compiler, and says nothing about a processor that multiplies some numbers faster.

[Operational limits](passwords.md#operational-limits) lists the exact exceptions, including OpenSSL, Django,
older servers, backup restores, numeric bounds and mitigations.

## Using another release

The [login example](first-use.md) pins v0.3.1. Within 0.x, public types, error cases
and proof imports may change between minor releases. Rebuild the caller
and its proofs before upgrading. Check any file compatibility promises
separately.
