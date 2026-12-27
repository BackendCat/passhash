"""Times one hash in this library and in the reference programs, on one core. Usage: tests/speed.py DRIVER

It also times what `verify` still computes at `MEMORY_LIMIT` and `WORK_LIMIT`, and two costs that need `verify_within`."""

import hashlib
import re
import statistics
import subprocess
import sys
import time

from argon2 import Type, low_level

DRIVER = sys.argv[1]
PASSWORD, SALT = b"password", bytes(16)


def milliseconds(work, hashes):
    start = time.perf_counter()
    work(hashes)
    return (time.perf_counter() - start) * 1000 / hashes


def driver(line):
    def run(hashes):
        result = subprocess.run([DRIVER], input=(line + "\n") * hashes, capture_output=True, text=True, check=True)
        if not re.fullmatch(r"[0-9a-f]{64}\n" * hashes, result.stdout):
            sys.exit(f"speed: expected {hashes} complete 32-byte results from the driver")

    return run


def argon2(memory, passes, lanes):
    # `parallelism` is the lanes. One lane needs one thread, and more would run at the same time.
    return lambda hashes: [low_level.hash_secret_raw(PASSWORD, SALT, passes, memory, lanes, 32, Type.ID)
                           for _ in range(hashes)]


def scrypt(n, r, p):
    return lambda hashes: [hashlib.scrypt(PASSWORD, salt=SALT, n=n, r=r, p=p, maxmem=2**31 - 1, dklen=32) for _ in range(hashes)]


def pair(name, *numbers):
    given = f"{PASSWORD.hex()} {SALT.hex()}"
    if name == "argon2":
        memory, passes, lanes = numbers
        return driver(f"argon2 id {given} - - {memory} {passes} {lanes} 32"), argon2(*numbers)
    n, r, p = numbers
    return driver(f"scrypt {given} {n} {r} {p} 32"), scrypt(*numbers)


# With the hashes in one measurement and the measurements.
cases = {
    "Argon2id, 19 MiB, 2 passes": (pair("argon2", 19456, 2, 1), 5, 15),
    "Argon2id, 64 MiB, 3 passes": (pair("argon2", 65536, 3, 1), 5, 15),
    "scrypt, 2^17, 8, 1": (pair("scrypt", 2**17, 8, 1), 5, 15),
    "at the limits: Argon2id, 1 GiB, 4 passes": (pair("argon2", 2**20, 4, 1), 1, 3),
    # Of all that the limits allow this took longest: small blocks from a large table. OpenSSL refuses it.
    "at the limits: scrypt, 2^20, 1, 15": ((pair("scrypt", 2**20, 1, 15)[0], None), 1, 3),
    "at the limits: scrypt, 2, 8, 116508": (pair("scrypt", 2, 8, 116508), 1, 3),
    "above them: Argon2id, 2 GiB, 1 pass, 4 lanes": (pair("argon2", 2**21, 1, 4), 1, 3),
    "above them: scrypt, 2^20, 8, 1": (pair("scrypt", 2**20, 8, 1), 1, 3),
}
for name, ((ours, theirs), hashes, rounds) in cases.items():
    # In turns, so that a busy moment meets both.
    times = [[milliseconds(work, hashes) for work in (ours, theirs) if work] for _ in range(rounds)]
    here, *there = (statistics.median(side) for side in zip(*times))
    print(f"{name}: {here:.0f} ms here" + "".join(f", {other:.0f} ms there" for other in there), flush=True)
