"""Run with the tests/driver executable. Never regenerate rows on upgrade."""
import hashlib
from pathlib import Path
import subprocess
import sys

tests = []


def expect(answer, *args):
    tests.append((" ".join(map(str, args)), answer))


password = "737465616479"
salt = "000102030405060708090a0b0c0d0e0f"
cases = [("argon2id 64 2 1", 65536, 131072), ("scrypt 4 8 1", 20480, 65536)]
records = Path(__file__).with_name("records")
# Require the original fixtures and exercise every later release file too.
required = {records / f"{version}.txt" for version in ("0.1.0", "0.2.0", "0.2.1", "0.3.0", "0.3.1")}
for path in sorted(required.union(records.glob("*.txt"))):
    for row, (cost, memory, work) in zip(path.read_bytes().splitlines(), cases, strict=True):
        expect(row.decode("ascii"), "hash_with_salt", cost, password, salt)
        text = row.hex()
        expect("false", "needs_rehash_with", cost, text)
        expect("false", "is_below", cost, text)
        expect("yes", "verify", password, text)
        expect("yes", "verify_within", memory, work, password, text)
        expect("no", "verify_within", memory, work, "00", text)
        expect("too costly", "verify_within", memory - 1, work, password, text)
        expect("too costly", "verify_within", memory, work - 1, password, text)
        expect("malformed", "verify_within", 0, 0, password, "21" + text)

for cost, _, _ in cases:
    expect("false", "needs_rehash_with", cost, "21")
    expect("true", "is_below", cost, "21")
for invalid in ("argon2id 64 0 1", "argon2id 1048577 1 1", "argon2id 8 524289 1",
                "scrypt 0 8 1", "scrypt 64 1 1", "scrypt 23 1 1", "scrypt 1 932068 1"):
    expect("refused", "hash_with_salt", invalid, password, salt)

# Keep the 22 original rows shipped in v0.2.0. Ignore comments and allow appended rows.
path = Path(__file__).with_name("stored-by-0.1.0.txt")
rows = [line for line in path.read_text().splitlines() if not line.startswith("#")]
original = hashlib.sha256("\n".join(rows[:22]).encode("ascii")).hexdigest()
if original != "facdf6a62f097ecc26ea14ecea7617c2f12453399f8f0c3ae08634c59afa0ec2":
    sys.exit(f"{path.name} must keep its original 22 records in order")
for line in rows:
    pw, stored = line.split()
    expect("yes", "verify", pw, stored.encode("ascii").hex())

answers = subprocess.run([Path(sys.argv[1]).resolve()], check=True, text=True,
                         input="".join(cmd + "\n" for cmd, _ in tests),
                         stdout=subprocess.PIPE).stdout.splitlines()
for (cmd, wanted), got in zip(tests, answers, strict=True):
    if got != wanted:
        sys.exit(f"{cmd} expected {wanted!r}, got {got!r}")
print(len(tests), "password compatibility checks passed")
