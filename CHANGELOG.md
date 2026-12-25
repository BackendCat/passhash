# Changelog

## 0.1.0 - 2026-12-25

The first version.

- `hash` and `verify` for passwords, with Argon2id at the least cost that OWASP recommends, and scrypt texts read too.
- `needs_rehash` for the next login, and `hash_with`, `is_below` and `Cost` for a cost of your own. `hash_with_salt` takes your salt.
- Limits of 1 GiB of memory and 4 GiB of work for one hash.
- Separate packages in `hashing/`: Argon2 (d, i and id), BLAKE2b, SHA-256, and HMAC, PBKDF2 and scrypt.
- `examples/accounts`: register, log in, and renew an old hash.
