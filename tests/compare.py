"""Compares every call with its standard's own vectors, and on random input with other implementations.

Usage: tests/compare.py DRIVER [SEED]. It prints one line for each call and exits with 1 at the first difference.
The others are Python's hashlib, base64 and re, the reference Argon2 by way of argon2-cffi, and OpenSSL's Argon2, which
takes a secret and associated data too.
"""

import base64
import hashlib
import hmac
import pathlib
import random
import re
import subprocess
import sys

from argon2 import Type, low_level

DRIVER = sys.argv[1]
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(2**32)
draw = random.Random(SEED)

NUMBER = r"(0|[1-9][0-9]{0,9})"
BASE64 = r"([A-Za-z0-9+/]*)"
ARGON2ID = re.compile(rf"\$argon2id\$v=19\$m={NUMBER},t={NUMBER},p={NUMBER}\${BASE64}\${BASE64}")
SCRYPT = re.compile(rf"\$scrypt\$ln={NUMBER},r={NUMBER},p={NUMBER}\${BASE64}\${BASE64}")
MEMORY_LIMIT = 2**30
WORK_LIMIT = 2**32


def shown(data):
    return data.hex() or "-"


def spaced(numbers):
    return " ".join(str(number) for number in numbers)


def answers(lines):
    text = "".join(line + "\n" for line in lines)
    run = subprocess.run([DRIVER], input=text, capture_output=True, text=True)
    if run.returncode != 0:
        sys.exit(f"the driver ended with {run.returncode}")
    return run.stdout.splitlines()


def check(name, cases):
    cases = list(cases)
    lines = [line for line, _ in cases]
    got = answers(lines)
    if len(got) != len(lines):
        sys.exit(f"{name}: {len(got)} answers to {len(lines)} lines")
    for (line, wanted), found in zip(cases, got):
        if found != wanted:
            sys.exit(f"{name}: seed {SEED}\n  {line[:400]}\n  wanted {wanted}\n  found  {found}")
    print(f"{name}: {len(cases)} cases agree")


def vectors():
    for line in (pathlib.Path(__file__).parent / "vectors.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            yield tuple(line.split(" = "))


def sha256_cases():
    for size in list(range(131)) + [draw.randrange(5000) for _ in range(300)]:
        message = draw.randbytes(size)
        yield f"sha256 {shown(message)}", hashlib.sha256(message).hexdigest()


def blake2b_cases():
    for size in list(range(260)) + [draw.randrange(5000) for _ in range(300)]:
        message, count = draw.randbytes(size), draw.randrange(1, 65)
        yield f"blake2b {shown(message)} {count}", hashlib.blake2b(message, digest_size=count).hexdigest()


def hmac_cases():
    for size in list(range(131)) + [draw.randrange(1000) for _ in range(200)]:
        key, message = draw.randbytes(size), draw.randbytes(draw.randrange(300))
        yield f"hmac {shown(key)} {shown(message)}", hmac.digest(key, message, "sha256").hex()


def pbkdf2_cases():
    for _ in range(300):
        password, salt = draw.randbytes(draw.randrange(100)), draw.randbytes(draw.randrange(100))
        iterations, count = draw.randrange(1, 20), draw.randrange(1, 200)
        key = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, count)
        yield f"pbkdf2 {shown(password)} {shown(salt)} {iterations} {count}", key.hex()


def scrypt_hash(password, salt, log_n, r, p, count):
    return hashlib.scrypt(password, salt=salt, n=2**log_n, r=r, p=p, dklen=count, maxmem=2**31 - 1)


def scrypt_cases():
    for _ in range(300):
        password, salt = draw.randbytes(draw.randrange(100)), draw.randbytes(draw.randrange(100))
        log_n, r, p, count = draw.randrange(1, 10), draw.randrange(1, 10), draw.randrange(1, 5), draw.randrange(1, 200)
        key = scrypt_hash(password, salt, log_n, r, p, count)
        yield f"scrypt {shown(password)} {shown(salt)} {2**log_n} {r} {p} {count}", key.hex()


KINDS = {"d": Type.D, "i": Type.I, "id": Type.ID}


def argon2_hash(kind, password, salt, memory, passes, lanes, count):
    return low_level.hash_secret_raw(password, salt, passes, memory, lanes, count, KINDS[kind])


def argon2_cases():
    for _ in range(900):
        kind = draw.choice(list(KINDS))
        password, salt = draw.randbytes(draw.randrange(200)), draw.randbytes(draw.randrange(8, 60))
        lanes, passes, count = draw.randrange(1, 6), draw.randrange(1, 5), draw.choice([4, 31, 32, 64, 65, 96, 97, 200])
        # Up to 2 MiB: more than 128 blocks in a segment, so that addresses are computed again within one.
        memory = 8 * lanes + draw.choice([0, 1, 7, 100, 2000]) * draw.randrange(1, lanes + 1) // lanes
        tag = argon2_hash(kind, password, salt, memory, passes, lanes, count)
        yield f"argon2 {kind} {shown(password)} {salt.hex()} - - {memory} {passes} {lanes} {count}", tag.hex()


def argon2_with_secret_cases():
    for _ in range(60):
        kind = draw.choice(list(KINDS))
        password, salt = draw.randbytes(draw.randrange(1, 100)), draw.randbytes(draw.randrange(8, 60))
        secret, associated = draw.randbytes(draw.randrange(1, 60)), draw.randbytes(draw.randrange(1, 200))
        lanes, passes, count = draw.randrange(1, 5), draw.randrange(1, 4), draw.randrange(4, 100)
        memory = draw.randrange(8 * lanes, 200)
        options = {"hexpass": password.hex(), "hexsalt": salt.hex(), "hexsecret": secret.hex(), "hexad": associated.hex(),
                   "lanes": lanes, "threads": 1, "iter": passes, "memcost": memory}
        words = [word for name, value in options.items() for word in ("-kdfopt", f"{name}:{value}")]
        run = subprocess.run(["openssl", "kdf", "-keylen", str(count), "-binary", *words, f"ARGON2{kind.upper()}"],
                             capture_output=True, check=True)
        given = " ".join(field.hex() for field in (password, salt, secret, associated))
        yield f"argon2 {kind} {given} {memory} {passes} {lanes} {count}", run.stdout.hex()


# ---- Stored texts


def to_base64(data):
    return base64.b64encode(data).decode().rstrip("=")


def from_base64(text):
    """None if it is not the one spelling of its bytes."""
    if len(text) % 4 == 1:
        return None
    data = base64.b64decode(text + "=" * (-len(text) % 4))
    return data if to_base64(data) == text else None


def scrypt_text(password, salt, log_n, r, p, count=32):
    key = scrypt_hash(password, salt, log_n, r, p, count)
    return f"$scrypt$ln={log_n},r={r},p={p}${to_base64(salt)}${to_base64(key)}"


def argon2id_text(password, salt, memory, passes, lanes, count=32):
    return low_level.hash_secret(password, salt, passes, memory, lanes, count, Type.ID).decode()


TEXTS = {"scrypt": scrypt_text, "argon2id": argon2id_text}


def read(text):
    """The algorithm, its numbers, the salt and the hash. None if the text is malformed."""
    if not text.isascii():
        return None
    if found := SCRYPT.fullmatch(text):
        algorithm = "scrypt"
        log_n, r, p = numbers = tuple(int(number) for number in found.groups()[:3])
        valid = 1 <= log_n < 64 and 1 <= r < 2**32 and 1 <= p < 2**32
    elif found := ARGON2ID.fullmatch(text):
        algorithm = "argon2id"
        memory, passes, lanes = numbers = tuple(int(number) for number in found.groups()[:3])
        valid = 1 <= passes < 2**32 and 1 <= lanes < 2**24 and 8 * lanes <= memory < 2**32
    else:
        return None
    salt, key = (from_base64(part) for part in found.groups()[3:])
    if not valid or salt is None or key is None or not (8 <= len(salt) <= 48 and 12 <= len(key) <= 64):
        return None
    return algorithm, numbers, salt, key


def spent(algorithm, numbers):
    """The bytes of memory that a hash takes, and those that it mixes."""
    if algorithm == "argon2id":
        memory, passes, _ = numbers
        return 1024 * memory, 1024 * memory * passes
    log_n, r, p = numbers
    return 128 * r * (2**log_n + p), 256 * r * 2**log_n * p


def is_affordable(algorithm, numbers):
    memory, work = spent(algorithm, numbers)
    return memory <= MEMORY_LIMIT and work <= WORK_LIMIT


def computed(algorithm, password, salt, numbers, count):
    if algorithm == "argon2id":
        return argon2_hash("id", password, salt, *numbers, count)
    return scrypt_hash(password, salt, *numbers, count)


def verdict(password, text):
    it = read(text)
    if it is None:
        return "malformed"
    algorithm, numbers, salt, key = it
    if not is_affordable(algorithm, numbers):
        return "too costly"
    return "yes" if computed(algorithm, password, salt, numbers, len(key)) == key else "no"


def drawn_numbers(algorithm):
    if algorithm == "argon2id":
        lanes = draw.randrange(1, 4)
        return 8 * lanes + draw.randrange(60), draw.randrange(1, 5), lanes
    return draw.randrange(1, 8), draw.randrange(1, 6), draw.randrange(1, 4)


def drawn_text(password):
    algorithm = draw.choice(list(TEXTS))
    # The reference Argon2 makes no hash with a salt below 8 bytes.
    salt = draw.randbytes(draw.choice([7, 8, 9, 10, 15, 16, 17, 31, 48, 49][algorithm == "argon2id":]))
    count = draw.choice([11, 12, 13, 14, 31, 32, 33, 64, 65])
    return TEXTS[algorithm](password, salt, *drawn_numbers(algorithm), count)


def damaged(text):
    """One small change, of the kinds that a lenient reader lets pass."""
    at = draw.randrange(len(text) + 1)
    kind = draw.randrange(7)
    if kind == 0:
        return text[:at]
    if kind == 1:
        return text[:at] + draw.choice("$,=0+/ \0\n9A\u00e9") + text[at:]
    if kind == 2:
        return text[:at] + text[at + 1 :]
    if kind == 3:
        return text[:at] + chr(draw.randrange(1, 128)) + text[at + 1 :]
    if kind == 4:
        return text + draw.choice(["=", "==", "$", "\n", "A"])
    if kind == 5:
        return re.sub(r"=(\d+)", lambda found: "=0" + found[1], text, count=1)
    # The same number modulo 2^32.
    return re.sub(r"=(\d+)", lambda found: f"={int(found[1]) + 2**32}", text, count=draw.randrange(1, 4))


ODD_TEXTS = [
    "", "$", "$$", "$$$$$$", "$scrypt", "$scrypt$", "$scrypt$$$", "scrypt", "=", ",",
    "$scrypt$ln=0,r=8,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=64,r=8,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=63,r=8,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=63,r=4294967295,p=4294967295$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,r=4294967295,p=4294967295$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,r=4294967296,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,r=0,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,r=1,p=0$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=24,r=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=23,r=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=17,r=8,p=17$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,r=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,r=1,p=1$c2FsdHNhbHR$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,p=1,r=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=16$m=8,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$m=8,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$t=1,m=8,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=8,t=1,p=1,keyid=AAAA$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=7,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=8,t=0,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=8,t=1,p=0$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=1048577,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=65536,t=65,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=4294967295,t=4294967295,p=16777215$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=4294967295,t=1,p=16777216$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=4294967295,t=1,p=536870912$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=4294967304,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2i$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2d$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$v=19$ln=1,r=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
]


def verify_cases():
    for text in ODD_TEXTS:
        yield f"verify 61 {shown(text.encode())}", verdict(b"a", text)
    for _ in range(1500):
        password = draw.randbytes(draw.randrange(40))
        text = drawn_text(password)
        yield f"verify {shown(password)} {shown(text.encode())}", verdict(password, text)
        other = draw.choice([b"", password + b"\0", password[:-1], draw.randbytes(8)])
        yield f"verify {shown(other)} {shown(text.encode())}", verdict(other, text)
        changed = damaged(text)
        # Nothing that takes long: a change may ask for much more, and still be allowed.
        it = read(changed)
        if it is None or not is_affordable(*it[:2]) or spent(*it[:2])[1] < 2**26:
            yield f"verify {shown(password)} {shown(changed.encode())}", verdict(password, changed)


def hash_with_cases():
    for _ in range(600):
        password, salt = draw.randbytes(draw.randrange(100)), draw.randbytes(16)
        algorithm = draw.choice(list(TEXTS))
        numbers = drawn_numbers(algorithm)
        yield (f"hash_with {algorithm} {spaced(numbers)} {shown(password)} {salt.hex()}",
               TEXTS[algorithm](password, salt, *numbers))
    refused = {
        "scrypt": [(0, 1, 1), (1, 0, 1), (1, 1, 0), (64, 1, 1), (24, 1, 1), (17, 8, 17), (1, 2**32 - 1, 2**32 - 1)],
        "argon2id": [(7, 1, 1), (8, 0, 1), (8, 1, 0), (8, 1, 2), (2**20 + 1, 1, 1), (2**16, 65, 1),
                     (2**32 - 1, 2**32 - 1, 2**24 - 1), (2**32 - 1, 1, 2**24), (2**32 - 1, 1, 2**29)],
    }
    for algorithm, all_numbers in refused.items():
        for numbers in all_numbers:
            yield f"hash_with {algorithm} {spaced(numbers)} 61 {'00' * 16}", "refused"


def weaker_cases():
    for _ in range(600):
        text = drawn_text(b"a")
        if draw.randrange(4) == 0:
            text = damaged(text)
        algorithm = draw.choice(list(TEXTS))
        least = drawn_numbers(algorithm)
        it = read(text)
        strong = (it and it[0] == algorithm and len(it[2]) >= 16 and len(it[3]) >= 32
                  and all(a >= b for a, b in zip(it[1], least)))
        yield f"is_weaker {algorithm} {spaced(least)} {shown(text.encode())}", "false" if strong else "true"


def hashes():
    """`hash` draws a new salt each time, and `verify` takes what it gives."""
    passwords = [draw.randbytes(size) for size in (0, 1, 8, 72, 200)] * 2
    texts = answers([f"hash {shown(password)}" for password in passwords])
    if len({text.split("$")[-2] for text in texts}) != len(texts):
        sys.exit(f"hash: a salt came twice\n  {texts}")
    for password, text in zip(passwords, texts):
        if verdict(password, text) != "yes":
            sys.exit(f"hash: another implementation refuses\n  {shown(password)} {text}")
    check("hash", [(f"verify {shown(password)} {shown(text.encode())}", "yes") for password, text in zip(passwords, texts)]
          + [(f"needs_rehash {shown(text.encode())}", "false") for text in texts])


check("vectors", vectors())
check("sha256", sha256_cases())
check("blake2b", blake2b_cases())
check("hmac", hmac_cases())
check("pbkdf2", pbkdf2_cases())
check("scrypt", scrypt_cases())
check("argon2", argon2_cases())
check("argon2 with a secret", argon2_with_secret_cases())
check("verify", verify_cases())
check("hash_with", hash_with_cases())
check("is_weaker", weaker_cases())
hashes()
