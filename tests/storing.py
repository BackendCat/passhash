"""What README says about storing texts: with a database, and with texts of other programs. Each rule is played, and so is what happens
without it. Usage: tests/storing.py PROGRAM"""

import re
import sqlite3
import subprocess
import sys
import tempfile
from base64 import b64encode
from pathlib import Path

SMALL, DEARER, DEAREST = ((memory, passes, 1) for memory, passes in ((64, 1), (128, 1), (256, 2)))
root = Path(__file__).resolve().parent.parent


def update_from(page):
    blocks = re.findall(r"^```sql\n(.*?)\n```$", (root / page).read_text(), re.MULTILINE | re.DOTALL)
    if len(blocks) != 1:
        sys.exit(f"Expected one SQL example in {page}")
    return blocks[0]


RENEW = update_from("README.md")
if update_from("docs/passwords.md") != RENEW:
    sys.exit("The two examples of renewing a stored text differ")
WITHOUT_LOOKING = "UPDATE accounts SET stored = :renewed WHERE name = :name"

process = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
count = 0


def call(*words):
    written = ((word.hex() or "-") if isinstance(word, bytes) else str(word) for word in words)
    process.stdin.write(" ".join(written) + "\n")
    process.stdin.flush()
    line = process.stdout.readline()
    if not line.endswith("\n"):
        sys.exit(f"storing: incomplete reply to {words[0]}")
    if words[0] in ("hash", "hash_with") and not line.startswith("$argon2id$"):
        sys.exit(f"storing: {words[0]} did not return an Argon2id record")
    return line[:-1]


def check(found, wanted, what):
    global count
    count += 1
    if found != wanted:
        sys.exit(f"storing: {what}: {found}, and {wanted} was expected")


def new_text(password, cost):
    return call("hash_with", "argon2id", *cost, password)


def two_logins(statement, first, second, folder):
    """Two servers read one row. Then the first stores its text, and after it the second. The text that stays."""
    path = tempfile.mktemp(dir=folder)
    one, other = sqlite3.connect(path), sqlite3.connect(path)
    with one:
        one.execute("CREATE TABLE accounts (name TEXT PRIMARY KEY, stored TEXT)")
        # Even if a record was copied, a renewal changes only the named account.
        original = new_text(b"old password", SMALL)
        one.executemany("INSERT INTO accounts VALUES (?, ?)", [("ann", original), ("bob", original)])
    row = "SELECT stored FROM accounts WHERE name = 'ann'"
    (read,), (also_read,) = one.execute(row).fetchone(), other.execute(row).fetchone()
    for base, before, renewed in ((one, read, first), (other, also_read, second)):
        with base:
            base.execute(statement, {"renewed": renewed, "name": "ann", "read": before})
    (stored,) = one.execute(row).fetchone()
    (other_account,) = one.execute("SELECT stored FROM accounts WHERE name = 'bob'").fetchone()
    one.close()
    other.close()
    check(other_account, original, "a second account with the same text")
    return stored


with tempfile.TemporaryDirectory() as folder:
    renewed, changed = new_text(b"old password", DEARER), new_text(b"new password", SMALL)
    check(two_logins(RENEW, changed, renewed, folder), changed, "a late renewal after a new password")
    check(two_logins(WITHOUT_LOOKING, changed, renewed, folder), renewed, "the same without looking at the row, which loses the new password")
    dearest = new_text(b"old password", DEAREST)
    check(two_logins(RENEW, dearest, renewed, folder), dearest, "a late renewal after a dearer one")
    check(two_logins(WITHOUT_LOOKING, dearest, renewed, folder), renewed, "the same without looking at the row")

# Two texts for one password differ, so the text itself says whether the row is still the one that was read.
check(new_text(b"old password", SMALL) == new_text(b"old password", SMALL), False, "two texts for one password")


def of_another_program(password, secret=b"", salt=bytes(18), length=64):
    key = bytes.fromhex(call("argon2", "id", password, salt, secret, b"", *SMALL, length))
    parts = (b64encode(part).rstrip(b"=").decode() for part in (salt, key))
    return "$argon2id$v=19$m=64,t=1,p=1$" + "$".join(parts)


text = of_another_program(b"password")
check(call("verify", b"password", text.encode()), "yes", "a text with a longer hash")
check(call("verify", b"password", text[:101].encode()), "no", "the same in a column of 101 bytes: a wrong password, not a damaged text")
longest = of_another_program(b"password", salt=bytes(48))
check((len(longest), call("verify", b"password", longest.encode())), (179, "yes"), "the longest parts that are read")

peppered = of_another_program(b"password", secret=b"pepper")
check(call("verify", b"password", peppered.encode()), "no", "a text with a separate secret, which it doesn't mention")
check(call("verify", b"password", peppered.replace("p=1$", "p=1,keyid=AA$").encode()), "malformed", "the same, if it names its key")

# A server with room for 19 MiB in each login refuses a dearer text, and does not call the password wrong.
memory, work = 19_922_944, 39_845_888
check(call("verify_within", memory, work, b"password", call("hash", b"password").encode()), "yes", "a text of `hash` at the least limits")
check(call("verify_within", memory, work, b"password", new_text(b"password", (24576, 2, 1)).encode()), "too costly", "a dearer text")
process.stdin.close()
if process.stdout.read(1):
    sys.exit("storing: extra output from the driver")
if status := process.wait():
    sys.exit(f"storing: the driver ended with {status}")
print(f"the rules for storing texts hold: {count} results are right")
