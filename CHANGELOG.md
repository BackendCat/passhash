# Changelog

## 1.0.1 - Unreleased

The example and setup guide clarify how to handle stored records and choose compatible library versions.

## 1.0.0

From 0.3.1, change the root pin and rebuild. Password records, calls
and default costs are unchanged. The [1.x contract](docs/stable.md)
covers the reader, cost limits, renewal and proof imports. The tests
replay Argon2id and scrypt records written by all five 0.x releases.

## 0.3.1 - 2026-12-26

If you copied `examples/accounts`, hash the submitted password even when the name is missing, discard the result and return the usual refusal. Updating passhash alone leaves your copy unchanged. The old example answered missing names immediately. Use the same cost as for new accounts and count these attempts toward your login limits. Imported hashes with different costs can still take different times. Existing password records need no conversion.

Base64 conversion of the stored salt and hash now uses arithmetic in place of table lookups.
The public calls and text format are unchanged.

## 0.3.0 - 2026-12-26

**If you store passwords, nothing changes.** Calls, texts and speed are those of 0.2.1, and there is nothing to do. The long part of the README is now in
[Passwords in a server](docs/passwords.md).

New are parts that other libraries here had in copies of their own. None of them is for storing a password.

- `hashing/sha2_512`: SHA-512 and SHA-384.
- SHA-256, SHA-512 and HMAC-SHA-256 take a message in parts: `start`, `add`, `finish`. `add` gives `None` only if the count of bytes passes 64 bits.
- `kdf::mac::verify` compares a message code that somebody sent. Use it and not `==`, whose time can tell how much of a forged code is right.
- `sealing/chacha20`: the cipher alone, without authentication. It does not notice a block number that is used twice, or that the numbers start over.
- The proved build checks the definitions of SHA-384, HMAC, PBKDF2, scrypt and ChaCha20 with published examples too.
- **One program can't link two copies.** ratchet up to 0.4.0 has a `sha2_512` of its own, and vintage up to 0.3.0 and kdbx up to 0.3.0 have a `chacha20`. Beside them, leave
  the new target of that name out, or take their next version.
- Proved now: `verify_within` computes a hash only if both of your limits hold. Before, the proof let a refusal come after the work, though the code never did that.

## 0.2.1 - 2026-12-26

The code of the library is that of 0.2.0. What changes is what we say about your database, since a server that followed our example could undo a new password.

- **Look at your `UPDATE`.** A renewal has to replace only the text that was read: `... WHERE name = :name AND stored = :read`. Without that, a login that is still
  at work while the password changes brings the old password back. README says this now, and `examples/accounts` does it.
- `examples/accounts` tells a text that nobody can log in with from a wrong password, and `import` says so at once.
- README: what the column has to take, that a separate secret of another program looks like a wrong password, and how much memory logins need together.
- [docs/guarantees.md](docs/guarantees.md) says for which versions two servers with different costs leave each other's texts alone: not for 0.1.0.
- Tests with two connections to one database, with a cut text, and with a separate secret.

## 0.2.0 - 2026-12-25

Renewing never lowers the memory or the work of a text, and `verify_within` lets in those whom a limit of `verify` locks out. [docs/guarantees.md](docs/guarantees.md) lists all promises now, and what holds each.

- **`needs_rehash` is true only if a new text takes at least as much memory and work as the stored one,** and is above it in one of them or has a longer salt or
  hash. Before, it was also true for texts that cost more, so a login replaced 64 MiB with one pass, as Go programs write them, by 19 MiB with two, and
  scrypt with ln=17 too. It is false now for a text that can't be read or is over a limit. Its contract says this by `IsDue` and `is_due`, not by `Reaches`.
- `needs_rehash_with(stored, cost)` asks the same for a cost of your own. Use it beside `hash_with`, where the README named `is_below` before.
  `is_below` is as it was: it checks that a text reaches a cost in each number.
- `verify_within(password, stored, memory_limit, work_limit)` is `verify` with your own limits, for small servers, and for RFC 9106's first choice or scrypt with ln=20.
- `kdf::scrypt` takes more than 1 GiB: its `requires valid` has `4 * r * p < 2 ^ 32` in place of the memory, and the new `requires memory` stands at 2^64 bytes.
  All that it took before is still taken, but a proof that calls it may have to name the new parts.
- Lemmas: a text that was just made is not due and not below its cost, and two servers with different costs don't replace each other's texts in turn.
- Texts by 0.1.0 are in the tests, and every later version has to accept them. A script checks the machine code that compares two hashes.
- The documentation says that a scrypt text takes a second password, as in every other program, how long a text is, and how long the limits take.

## 0.1.0 - 2026-12-25

The first version.

- `hash` and `verify` for passwords, with Argon2id at the least cost that OWASP recommends, and scrypt texts read too.
- `needs_rehash` for the next login, and `hash_with`, `is_below` and `Cost` for a cost of your own. `hash_with_salt` takes your salt.
- Limits of 1 GiB of memory and 4 GiB of work for one hash.
- Separate packages in `hashing/`: Argon2 (d, i and id), BLAKE2b, SHA-256, and HMAC, PBKDF2 and scrypt.
- `examples/accounts`: register, log in, and renew an old hash.
