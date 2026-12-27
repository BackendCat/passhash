"""Compares every call with its standard's own vectors, and on random input with other implementations.

Usage: tests/compare.py DRIVER [SEED]. It prints one line for each call and exits with 1 at the first difference.
The others are Python's hashlib, base64 and re, the program `openssl`, and the reference Argon2 by way of argon2-cffi. Linux on
x86-64 only: it reads /proc, and has the kernel refuse a system call.
"""

import base64
import ctypes
import hashlib
import hmac
import pathlib
import random
import re
import struct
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


def answers(lines, **options):
    text = "".join(line + "\n" for line in lines)
    run = subprocess.run([DRIVER], input=text, capture_output=True, text=True, **options)
    if run.returncode != 0:
        sys.exit(f"the driver ended with {run.returncode}")
    found = run.stdout.splitlines()
    if len(found) != len(lines):
        sys.exit(f"{len(found)} answers to {len(lines)} lines, the first of which is\n  {lines[0][:400]}")
    return found


def check(name, cases):
    cases = list(cases)
    lines = [line for line, _ in cases]
    for (line, wanted), found in zip(cases, answers(lines), strict=True):
        if found != wanted:
            sys.exit(f"{name}: seed {SEED}\n  {line[:400]}\n  wanted {wanted}\n  found  {found}")
    print(f"{name}: {len(cases)} cases agree")


def malformed_commands():
    # A typo in a test must fail instead of exercising a different input.
    key, nonce = "00" * 32, "00" * 12
    for line in ("sha256 616", "sha256 ", "sha256 61+2", "argon2 typo 61 0001020304050607 - - 8 1 1 12",
                 f"hash_with_salt typo 8 1 1 61 {'00' * 16}", "unknown_call",
                 f"hash_with_salt argon2id 8 1 1 61 {'00' * 17}", f"hmac_verify {key}ff 61 62",
                 f"mask {key}ff 1 {nonce}", f"mask {key} 1 {nonce}ff",
                 f"chacha20 {key}ff 1 {nonce} 61", f"chacha20 {key} 1 {nonce}ff 61"):
        run = subprocess.run([DRIVER], input=line + "\n", capture_output=True, text=True)
        if run.returncode == 0 or run.stdout:
            sys.exit(f"driver accepted a malformed command: {line}")


def vectors():
    for line in (pathlib.Path(__file__).parent / "vectors.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            yield tuple(line.split(" = "))


def sha256_cases():
    for size in list(range(131)) + [draw.randrange(5000) for _ in range(300)]:
        message = draw.randbytes(size)
        yield f"sha256 {shown(message)}", hashlib.sha256(message).hexdigest()


def sha512_cases():
    for size in list(range(260)) + [draw.randrange(5000) for _ in range(300)]:
        message = draw.randbytes(size)
        yield f"sha512 {shown(message)}", hashlib.sha512(message).hexdigest()
        yield f"sha384 {shown(message)}", hashlib.sha384(message).hexdigest()


def cut(message, block):
    """The message in parts, some of them empty, and many with an end at or beside the end of a block."""
    ends = []
    for _ in range(draw.randrange(6)):
        near = block * draw.randrange(len(message) // block + 1) + draw.randrange(-1, 2)
        ends.append(min(max(draw.choice((near, draw.randrange(len(message) + 1))), 0), len(message)))
    ends = [0, *sorted(ends), len(message)]
    return " ".join(shown(message[start:end]) for start, end in zip(ends, ends[1:]))


def drawn_message(block):
    size = max(0, draw.choice((draw.randrange(5000), draw.randrange(6) * block + draw.randrange(-20, 21))))
    return draw.randbytes(size)


def cases_in_parts():
    for _ in range(1500):
        message = drawn_message(64)
        yield f"sha256_in_parts {cut(message, 64)}", hashlib.sha256(message).hexdigest()
        message = drawn_message(128)
        yield f"sha512_in_parts {cut(message, 128)}", hashlib.sha512(message).hexdigest()
        message, key = drawn_message(64), draw.randbytes(draw.choice((0, 1, 32, 63, 64, 65, draw.randrange(300))))
        code = hmac.digest(key, message, "sha256")
        yield f"hmac_in_parts {shown(key)} {cut(message, 64)}", code.hex()
        yield f"hmac_verify {shown(code)} {shown(key)} {cut(message, 64)}", "true"
        wrong = bytearray(code)
        wrong[draw.randrange(32)] ^= 1 << draw.randrange(8)
        yield f"hmac_verify {shown(wrong)} {shown(key)} {cut(message, 64)}", "false"


def openssl_chacha20(key, number, nonce, text):
    command = ["openssl", "enc", "-chacha20", "-K", key.hex(), "-iv", (number.to_bytes(4, "little") + nonce).hex()]
    return subprocess.run(command, input=text, capture_output=True, check=True).stdout


def chacha20_cases():
    for size in (0, 1, 63, 64, 65, 511, 512, 513, 575, 576, 577, 1024, 1025, *(draw.randrange(5000) for _ in range(200))):
        key, nonce, text = draw.randbytes(32), draw.randbytes(12), draw.randbytes(size)
        first = draw.choice((0, 1, draw.randrange(2**32 - 100), 2**32 - max(1, (size + 63) // 64)))
        sealed = openssl_chacha20(key, first, nonce, text)
        yield f"chacha20 {key.hex()} {first} {nonce.hex()} {shown(text)}", sealed.hex()
        yield f"mask {key.hex()} {first} {nonce.hex()}", openssl_chacha20(key, first, nonce, bytes(64)).hex()
    # Behind the last number comes 0. OpenSSL counts on into the nonce there, so each block is asked by itself.
    for before in range(1, 10):
        key, nonce, text = draw.randbytes(32), draw.randbytes(12), draw.randbytes(64 * 10)
        blocks = [openssl_chacha20(key, (2**32 - before + i) % 2**32, nonce, text[64 * i : 64 * i + 64]) for i in range(10)]
        yield f"chacha20 {key.hex()} {2**32 - before} {nonce.hex()} {text.hex()}", b"".join(blocks).hex()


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


def argon2_with_secret(kind, password, salt, secret, associated, memory, passes, lanes, count):
    """argon2-cffi has no call of its own for a secret and associated data, but hands the reference its context."""
    ffi = low_level.ffi
    tag = ffi.new("uint8_t[]", count)
    # The context only borrows these, so they have to live until the call is over.
    fields = [ffi.new("uint8_t[]", field) for field in (password, salt, secret, associated)]
    context = ffi.new("argon2_context *", {
        "version": 0x13, "out": tag, "outlen": count,
        "pwd": fields[0], "pwdlen": len(password), "salt": fields[1], "saltlen": len(salt),
        "secret": fields[2], "secretlen": len(secret), "ad": fields[3], "adlen": len(associated),
        "t_cost": passes, "m_cost": memory, "lanes": lanes, "threads": 1,
        "allocate_cbk": ffi.NULL, "free_cbk": ffi.NULL, "flags": 0,
    })
    if (error := low_level.core(context, KINDS[kind].value)) != 0:
        sys.exit(f"the reference Argon2 answers {low_level.error_to_str(error)}")
    return bytes(ffi.buffer(tag))


def argon2_with_secret_cases():
    for _ in range(300):
        kind = draw.choice(list(KINDS))
        password, salt = draw.randbytes(draw.randrange(1, 100)), draw.randbytes(draw.randrange(8, 60))
        secret, associated = draw.randbytes(draw.randrange(1, 60)), draw.randbytes(draw.randrange(1, 200))
        lanes, passes, count = draw.randrange(1, 5), draw.randrange(1, 4), draw.randrange(4, 100)
        memory = draw.randrange(8 * lanes, 200)
        tag = argon2_with_secret(kind, password, salt, secret, associated, memory, passes, lanes, count)
        given = " ".join(field.hex() for field in (password, salt, secret, associated))
        yield f"argon2 {kind} {given} {memory} {passes} {lanes} {count}", tag.hex()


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
        valid = 1 <= log_n < 64 and 1 <= r < 2**32 and 1 <= p < 2**32 and 4 * r * p < 2**32
    elif found := ARGON2ID.fullmatch(text):
        algorithm = "argon2id"
        memory, passes, lanes = numbers = tuple(int(number) for number in found.groups()[:3])
        valid = 1 <= passes < 2**32 and 1 <= lanes <= 255 and 8 * lanes <= memory < 2**32
    else:
        return None
    salt, key = (from_base64(part) for part in found.groups()[3:])
    if not valid or salt is None or key is None or not (8 <= len(salt) <= 48 and 12 <= len(key) <= 64):
        return None
    return algorithm, numbers, salt, key


def spent(algorithm, numbers):
    """The bytes of memory that the blocks of a hash take, and those that it mixes."""
    if algorithm == "argon2id":
        memory, passes, _ = numbers
        return 1024 * memory, 1024 * memory * passes
    log_n, r, p = numbers
    return 128 * r * (2**log_n + 2 * p + 2), 128 * r * p * (2 * 2**log_n + 32)


def is_affordable(algorithm, numbers, memory_limit=MEMORY_LIMIT, work_limit=WORK_LIMIT):
    memory, work = spent(algorithm, numbers)
    return memory <= memory_limit and work <= work_limit


def computed(algorithm, password, salt, numbers, count):
    if algorithm == "argon2id":
        return argon2_hash("id", password, salt, *numbers, count)
    return scrypt_hash(password, salt, *numbers, count)


def verdict(password, text, *limits):
    it = read(text)
    if it is None:
        return "malformed"
    algorithm, numbers, salt, key = it
    if not is_affordable(algorithm, numbers, *limits):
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
    "$scrypt$ln=1,r=32768,p=32768$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$scrypt$ln=1,r=32768,p=32767$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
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
    "$argon2id$v=19$m=4294967295,t=1,p=255$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    "$argon2id$v=19$m=4294967295,t=1,p=256$c2FsdHNhbHQ$AAAAAAAAAAAAAAAA",
    f"$argon2id$v=19$m=4294967295,t=4294967295,p=255${'A' * 64}${'A' * 86}",
    f"$argon2id$v=19$m=4294967295,t=4294967295,p=255${'A' * 64}${'A' * 87}",
    f"$argon2id$v=19$m=8,t=1,p=1${'A' * 64}${'A' * 100_000}",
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


def released_cases():
    """What released versions made or took, up to their limits. Whoever has such a text has to get in with every later version."""
    for path in sorted(pathlib.Path(__file__).parent.glob("stored-by-*.txt")):
        for line in path.read_text().splitlines():
            if not line.startswith("#"):
                password, text = line.split(" ")
                yield f"verify {password} {shown(text.encode())}", "yes"


def verify_within_cases():
    """Limits at what a text takes, one below in either number, none at all, and the greatest."""
    most = 2**64 - 1
    for _ in range(300):
        password = draw.randbytes(draw.randrange(1, 40))
        text = drawn_text(password)
        # A malformed text is that under any limits.
        memory, work = spent(*it[:2]) if (it := read(text)) else (1, 1)
        for limits in ((memory, work), (memory - 1, work), (memory, work - 1), (memory, most), (most, work), (most, most), (0, 0)):
            yield f"verify_within {spaced(limits)} {shown(password)} {shown(text.encode())}", verdict(password, text, *limits)
    # What two standards propose, and `verify` refuses: RFC 9106's first choice, and RFC 7914's example of 1 GiB.
    for algorithm, numbers in (("argon2id", (2**21, 1, 4)), ("scrypt", (20, 8, 1))):
        text = TEXTS[algorithm](b"a", bytes(16), *numbers)
        yield f"verify 61 {shown(text.encode())}", "too costly"
        yield f"verify_within {spaced(spent(algorithm, numbers))} 61 {shown(text.encode())}", "yes"
        yield f"verify_within {spaced(spent(algorithm, numbers))} 62 {shown(text.encode())}", "no"
    # The numbers of these don't fit 64 bits, or just do. No limit makes the call compute them.
    for text in ODD_TEXTS:
        it = read(text)
        if it is None or spent(*it[:2])[1] > most:
            yield f"verify_within {most} {most} 61 {shown(text.encode())}", verdict(b"a", text, most, most)
        elif it and spent(*it[:2])[0] > 2**20:
            memory, work = spent(*it[:2])
            yield f"verify_within {memory - 1} {most} 61 {shown(text.encode())}", "too costly"
            yield f"verify_within {most} {work - 1} 61 {shown(text.encode())}", "too costly"


def hash_with_salt_cases():
    for _ in range(600):
        password, salt = draw.randbytes(draw.randrange(100)), draw.randbytes(16)
        algorithm = draw.choice(list(TEXTS))
        numbers = drawn_numbers(algorithm)
        yield (f"hash_with_salt {algorithm} {spaced(numbers)} {shown(password)} {salt.hex()}",
               TEXTS[algorithm](password, salt, *numbers))
    refused = {
        "scrypt": [(0, 1, 1), (1, 0, 1), (1, 1, 0), (64, 1, 1), (24, 1, 1), (17, 8, 17), (1, 2**32 - 1, 2**32 - 1)],
        "argon2id": [(7, 1, 1), (8, 0, 1), (8, 1, 0), (8, 1, 2), (2**20 + 1, 1, 1), (2**16, 65, 1),
                     (2**32 - 1, 2**32 - 1, 2**24 - 1), (2**32 - 1, 1, 2**24), (2**32 - 1, 1, 2**29), (2048, 1, 256)],
    }
    for algorithm, all_numbers in refused.items():
        for numbers in all_numbers:
            yield f"hash_with_salt {algorithm} {spaced(numbers)} 61 {'00' * 16}", "refused"


def bare_text(algorithm, numbers, salt_size=16, count=32):
    """A text whose hash belongs to no password, where only its form matters."""
    names = {"scrypt": "$scrypt$ln={},r={},p={}", "argon2id": "$argon2id$v=19$m={},t={},p={}"}
    return f"{names[algorithm].format(*numbers)}${to_base64(bytes(salt_size))}${to_base64(bytes(count))}"


def reaches(text, algorithm, least):
    it = read(text)
    return bool(it and is_affordable(*it[:2]) and it[0] == algorithm and len(it[2]) >= 16 and len(it[3]) >= 32
                and all(a >= b for a, b in zip(it[1], least)))


def is_below_cases():
    for _ in range(600):
        text = drawn_text(b"a")
        if draw.randrange(4) == 0:
            text = damaged(text)
        algorithm = draw.choice(list(TEXTS))
        least = drawn_numbers(algorithm)
        wanted = "false" if reaches(text, algorithm, least) else "true"
        yield f"is_below {algorithm} {spaced(least)} {shown(text.encode())}", wanted


def limit_cases():
    """The last number that is within the limits, and the next one. `is_below` computes no hash."""
    least = {"scrypt": (1, 1, 1), "argon2id": (8, 1, 1)}
    edges = [("argon2id", (2**20, passes, 1), 1) for passes in (1, 2, 4)]
    edges += [("argon2id", (2**20, 1, 1), 0), ("argon2id", (2**16, 1, 1), 1)]
    for _ in range(200):
        edges.append(("scrypt", (draw.randrange(1, 23), draw.choice([1, 2, 8, 100, 1000, 30000]), 1), draw.choice([1, 2])))
        edges.append(("argon2id", (draw.randrange(8, 2**20), 1, 1), 1))
    for algorithm, numbers, place in edges:
        def at(number):
            return (*numbers[:place], number, *numbers[place + 1 :])

        within, above = 0, 2**32
        while above - within > 1:
            middle = (within + above) // 2
            within, above = (middle, above) if is_affordable(algorithm, at(middle)) else (within, middle)
        for number, wanted in ((within, "false"), (above, "true")):
            if number > 0:
                text = bare_text(algorithm, at(number))
                yield f"is_below {algorithm} {spaced(least[algorithm])} {shown(text.encode())}", wanted


RECOMMENDED = ("argon2id", (19456, 2, 1))


def is_due(text, algorithm, numbers):
    """Neither the memory nor the work of the text is above that of these numbers, and something of it is below."""
    it = read(text)
    if it is None:
        return False
    old, new = spent(*it[:2]), spent(algorithm, numbers)
    return (all(mine <= its for mine, its in zip(old, new, strict=True))
            and (old != new or len(it[2]) < 16 or len(it[3]) < 32))


def needs_rehash_cases():
    """What other programs and standards propose, by hand. A renewal must not lower the memory or the work of any of them."""
    argon2id = {
        "false": [(19456, 2, 1), (19456, 2, 4), (47104, 1, 1), (65536, 1, 4), (65536, 3, 4), (102400, 2, 8), (65536, 4, 1),
                  (2**20, 1, 1), (2**21, 1, 4), (12288, 4, 1), (12288, 100, 1), (19457, 1, 1), (8, 2**32 - 1, 1),
                  (2**20 + 1, 2, 1), (19456, 2**32 - 1, 1), (2**32 - 1, 2**32 - 1, 255)],
        "true": [(19455, 2, 1), (19456, 1, 1), (9728, 4, 1), (12288, 3, 1), (9216, 4, 1), (7168, 5, 1), (4096, 3, 1), (8, 1, 1)],
    }
    scrypt = {
        "false": [(13, 8, 10), (14, 8, 5), (14, 8, 2), (15, 8, 1), (15, 8, 3), (16, 8, 1), (16, 8, 2), (17, 8, 1), (18, 8, 1),
                  (19, 8, 1), (20, 8, 1), (63, 1, 1)],
        "true": [(14, 8, 1), (13, 8, 1), (13, 8, 2), (1, 1, 1)],
    }
    texts = {wanted: [bare_text("argon2id", numbers) for numbers in argon2id[wanted]]
             + [bare_text("scrypt", numbers) for numbers in scrypt[wanted]] for wanted in ("false", "true")}
    # Lengths decide between equal costs only: what is dearer stays with a short hash, what is cheaper goes with a long one.
    texts["false"] += [bare_text("argon2id", (19456, 2, 1), 48, 64), bare_text("argon2id", (102400, 2, 8), 16, 16),
                       bare_text("argon2id", (65536, 1, 4), 8, 12)]
    texts["true"] += [bare_text("argon2id", (19456, 2, 1), 15, 32), bare_text("argon2id", (19456, 2, 1), 16, 31),
                      bare_text("argon2id", (19456, 1, 1), 48, 64)]
    # Nothing can be said of what can't be read.
    texts["false"] += [text for text in ODD_TEXTS if read(text) is None]
    texts["false"].append(bare_text("argon2id", (19456, 1, 1)) + "=")
    for wanted, group in texts.items():
        for text in group:
            yield f"needs_rehash {shown(text.encode())}", wanted
            yield f"needs_rehash_with argon2id 19456 2 1 {shown(text.encode())}", wanted


def needs_rehash_with_cases():
    for _ in range(1500):
        text = drawn_text(b"a")
        if draw.randrange(4) == 0:
            text = damaged(text)
        algorithm = draw.choice(list(TEXTS))
        # Now and then the numbers of the text itself, or its neighbours.
        it = read(text)
        numbers = drawn_numbers(algorithm)
        if it and draw.randrange(3) == 0 and is_affordable(*it[:2]):
            algorithm, numbers = it[0], it[1]
            place = draw.randrange(3)
            near = (*numbers[:place], numbers[place] + draw.choice([-1, 0, 1]), *numbers[place + 1 :])
            numbers = near if read(bare_text(algorithm, near)) and is_affordable(algorithm, near) else numbers
        wanted = "true" if is_due(text, algorithm, numbers) else "false"
        yield f"needs_rehash_with {algorithm} {spaced(numbers)} {shown(text.encode())}", wanted


def new_hashes(name, call, algorithm, numbers):
    """Each text has just these numbers and lengths and a salt of its own, and both sides accept its password."""
    passwords = [draw.randbytes(size) for size in (0, 1, 8, 72, 200)] * 2
    texts = answers([f"{call} {shown(password)}" for password in passwords])
    salts = set()
    for password, text in zip(passwords, texts, strict=True):
        it = read(text)
        if it is None or it[:2] != (algorithm, numbers) or (len(it[2]), len(it[3])) != (16, 32):
            sys.exit(f"{name}: not the text that was asked for\n  {text}")
        if verdict(password, text) != "yes":
            sys.exit(f"{name}: another implementation refuses\n  {shown(password)} {text}")
        salts.add(it[2])
    if len(salts) != len(passwords):
        sys.exit(f"{name}: a salt came twice\n  {texts}")

    check(name, [(f"verify {shown(password)} {shown(text.encode())}", "yes")
                 for password, text in zip(passwords, texts, strict=True)]
          + [(f"{asked} {algorithm} {spaced(numbers)} {shown(text.encode())}", "false")
             for text in texts for asked in ("is_below", "needs_rehash_with")])


def without_randomness(answer):
    """Has the kernel answer `getrandom` with -`answer` in this process and in what it starts."""
    def instruction(code, jump_true, jump_false, value):
        return struct.pack("HBBI", code, jump_true, jump_false, value)

    load_word, jump_if_equal, give = 0x20, 0x15, 0x06
    getrandom, allow, error = 318, 0x7FFF0000, 0x00050000
    program = ctypes.create_string_buffer(b"".join([
        instruction(load_word, 0, 0, 0),
        instruction(jump_if_equal, 0, 1, getrandom),
        instruction(give, 0, 0, error | answer),
        instruction(give, 0, 0, allow),
    ]))
    libc = ctypes.CDLL(None, use_errno=True)
    no_new_privileges, set_seccomp, by_filter = 38, 22, 2

    def install():
        # Made here, so that `program` lives as long as its address is needed.
        filter_program = ctypes.create_string_buffer(struct.pack("HxxxxxxP", 4, ctypes.addressof(program)))
        if (libc.prctl(no_new_privileges, 1, 0, 0, 0) != 0
                or libc.prctl(set_seccomp, by_filter, ctypes.byref(filter_program), 0, 0) != 0):
            raise OSError(ctypes.get_errno(), "no filter for system calls")

    return install


def failing_randomness():
    calls = ["hash 61", "hash_with scrypt 1 1 1 61", "hash_with argon2id 8 1 1 61"]
    for error in (0, 1, 11):
        for call, found in zip(calls, answers(calls, preexec_fn=without_randomness(error)), strict=True):
            if found != "no randomness":
                sys.exit(f"{call}: getrandom answered -{error}, and this came out\n  {found}")
    print("no randomness: 9 cases agree")


def peak_memory(line):
    """The most KiB that the driver has held after answering this one line. The kernel's count is up to some 100 off."""
    return min(measured_memory(line) for _ in range(3))


def measured_memory(line):
    with subprocess.Popen([DRIVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as run:
        run.stdin.write(line + "\n")
        run.stdin.flush()
        if not run.stdout.readline().endswith("\n"):
            sys.exit("memory: incomplete driver reply")
        status = pathlib.Path(f"/proc/{run.pid}/status").read_text()
    if run.returncode:
        sys.exit(f"memory: the driver ended with {run.returncode}")
    return int(re.search(r"VmHWM:\s+(\d+) kB", status)[1])


def refusal_memory():
    """An extra recommended hash before TooCostly would touch 19 MiB even with zero limits."""
    text = argon2id_text(b"a", bytes(16), 19456, 2, 1)
    line = f"verify_within 0 0 61 {shown(text.encode())}"
    if answers([line]) != ["too costly"]:
        sys.exit("expected TooCostly with zero limits")
    extra = peak_memory(line) - peak_memory("sha256 61")
    if extra > 1024:
        sys.exit(f"refusal used {extra} extra KiB with zero limits")
    print("zero limits: refusal within 1 MiB of an idle driver")


def memory():
    """The memory that `spent` gives is what a hash takes. SHA-256 of the same password shows what the driver takes."""
    slack = 1024
    cases = [("scrypt", (14, 8, 1), 1), ("scrypt", (1, 1024, 128), 1), ("scrypt", (1, 8, 8192), 1),
             ("scrypt", (10, 64, 16), 1), ("argon2id", (65536, 1, 1), 1), ("argon2id", (65536, 1, 5), 1),
             ("argon2id", (8, 1, 1), 2**22)]
    for algorithm, numbers, size in cases:
        password = "61" * size
        copies = size if algorithm == "argon2id" else 0
        allowed = (spent(algorithm, numbers)[0] + copies) // 1024 + slack
        taken = (peak_memory(f"hash_with_salt {algorithm} {spaced(numbers)} {password} {'00' * 16}")
                 - peak_memory(f"sha256 {password}"))
        if taken > allowed:
            sys.exit(f"memory: {algorithm} {numbers} took {taken} KiB, and {allowed} are allowed")
    print(f"memory: {len(cases)} cases agree")


check("vectors", vectors())
malformed_commands()
check("sha256", sha256_cases())
check("sha384 and sha512", sha512_cases())
check("hashes and codes in parts", cases_in_parts())
check("chacha20", chacha20_cases())
check("blake2b", blake2b_cases())
check("hmac", hmac_cases())
check("pbkdf2", pbkdf2_cases())
check("scrypt", scrypt_cases())
check("argon2", argon2_cases())
check("argon2 with a secret", argon2_with_secret_cases())
check("verify", verify_cases())
check("texts of released versions", released_cases())
check("verify_within", verify_within_cases())
check("hash_with_salt", hash_with_salt_cases())
check("is_below", is_below_cases())
check("limits", limit_cases())
check("needs_rehash", needs_rehash_cases())
check("needs_rehash_with", needs_rehash_with_cases())
new_hashes("hash", "hash", *RECOMMENDED)
new_hashes("hash_with, Argon2id", "hash_with argon2id 100 3 2", "argon2id", (100, 3, 2))
new_hashes("hash_with, scrypt", "hash_with scrypt 4 8 2", "scrypt", (4, 8, 2))
failing_randomness()
refusal_memory()
memory()
