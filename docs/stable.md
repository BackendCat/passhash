# Password records in 1.x

Use `@passhash//:passhash` on x86-64 Linux with AVX2. Keep the Rattle pin with the
root build. The [password calls](passwords.md#calls) keep their signatures, error
cases and preconditions, including
`Cost::{recommended,argon2id,scrypt}`, `hash_with_salt`, `needs_rehash_with`
and `is_below`. Constructors with numbers return None for invalid or
over-budget costs. Each parameter is a u32. For Argon2id, lanes run
from 1 to 255, passes start at 1 and m is at least 8 times the lanes.
For scrypt, ln runs from 1 to 63, r and p start at 1 and 4 r p must be
below 2^32. Both constructors apply the two limits below. Random salt failure is Err(NoRandomness). Passwords
are bytes, shorter than 2^32. Set a much smaller application limit.

`verify_within(password, stored, memory_limit, work_limit)` takes two
inclusive u64 byte counts in that order. `verify` uses MEMORY_LIMIT
(2^30) and WORK_LIMIT (2^32). These charge blocks and mixing per call.
They exclude process overhead, password buffers and concurrent requests.

| Text | Memory bytes | Work bytes |
|---|---:|---:|
| Argon2id | 1024 m | 1024 m t |
| scrypt, N = 2^ln | 128 r (N + 2p + 2) | 128 r p (2N + 32) |

An unsupported or malformed text gives Err(Unreadable::Malformed) even
at zero budget. Exceed either limit on a readable text for
Err(Unreadable::TooCostly) before hashing. Ok(true) matches. Only Ok(false)
is a checked mismatch. A truncated but valid row can also mismatch.

Records written by 0.x and 1.x remain readable. The accepted
[Argon2id v=19 and scrypt forms](passwords.md#texts-that-it-reads)
keep their syntax and size ranges. Preserve
case, parameter order, unpadded base64 and password encoding. The password bytes, explicit
cost and 16 salt bytes fix the output (32 hash bytes). Store 256 ASCII
bytes without truncation. The default cost for new hashes may rise within the
two limits. Check smaller application budgets before upgrading.
To keep costs fixed, use an explicit Cost with both `hash_with` and
`needs_rehash_with`. Both renewal calls return false for a malformed
row. If either charge would fall, they return false. Otherwise they
request renewal exactly when at least one charge would rise, the
salt is shorter than 16 bytes or the hash shorter than 32 bytes. `is_below` returns true for
a malformed row, a charge over either default limit, a different
algorithm, any parameter below the requested one, a salt shorter
than 16 bytes or a hash shorter than 32 bytes. Otherwise it returns false. Replace only after success and only if the old
row is still current. See [renewal and imports](passwords.md).

The proved target keeps `Rattle.passhash.specs.Lemmas.Agreement` imports
`own_password_within` and `accepted_password_within`. The first gives acceptance of the original password
for a hash within both limits. The second gives hash equality on success. No promise of unique passwords, elapsed time, allocation
success, compiler ABI, tactics or generated goals. Primitive targets
under hashing and sealing remain separate dependencies. Check their
contracts and build all consumers together when changing the root pin.
