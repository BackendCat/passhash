"""Times one hash in this library and in the reference programs, on one core. Usage: tests/speed.py DRIVER"""

import hashlib
import statistics
import subprocess
import sys
import time

from argon2 import Type, low_level

DRIVER = sys.argv[1]
HASHES = 5
ROUNDS = 15
PASSWORD, SALT = b"password", bytes(16)


def milliseconds(work):
    start = time.perf_counter()
    work()
    return (time.perf_counter() - start) * 1000 / HASHES


def driver(line):
    text = (line + "\n") * HASHES
    return lambda: subprocess.run([DRIVER], input=text, capture_output=True, text=True, check=True)


def argon2(memory, passes, lanes):
    # `parallelism` is the lanes. One lane needs one thread, and more would run at the same time.
    return lambda: [low_level.hash_secret_raw(PASSWORD, SALT, passes, memory, lanes, 32, Type.ID) for _ in range(HASHES)]


def scrypt(n, r, p):
    return lambda: [hashlib.scrypt(PASSWORD, salt=SALT, n=n, r=r, p=p, maxmem=2**30, dklen=32) for _ in range(HASHES)]


given = f"{PASSWORD.hex()} {SALT.hex()}"
pairs = {
    "Argon2id, 19 MiB, 2 passes": (driver(f"argon2 id {given} - - 19456 2 1 32"), argon2(19456, 2, 1)),
    "Argon2id, 64 MiB, 3 passes": (driver(f"argon2 id {given} - - 65536 3 1 32"), argon2(65536, 3, 1)),
    "scrypt, 2^17, 8, 1": (driver(f"scrypt {given} 131072 8 1 32"), scrypt(2**17, 8, 1)),
}
for name, (ours, theirs) in pairs.items():
    times = [(milliseconds(ours), milliseconds(theirs)) for _ in range(ROUNDS)]
    here, there = (statistics.median(side) for side in zip(*times))
    print(f"{name}: {here:.1f} ms here, {there:.1f} ms there")
