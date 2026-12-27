"""Runs examples/accounts as its README session does, and with texts that a login must not replace. Usage: tests/accounts.py PROGRAM"""

import re
import subprocess
import sys

from argon2 import PasswordHasher, Type, low_level

SCRYPT = "$scrypt$ln=14,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$4teghB2TJSWR1jrsM0I1Fib2AsUKXTlrkx3Bhl0+aZs"
BY_HASH = re.compile(r"\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}")
WRONG = "wrong name or password"
LOGIN_LIMIT = "Login requires 1 to 1024 bytes of UTF-8 on one line.\n"


def sample(size):
    return low_level.hash_secret(b"q" * size, bytes(16), 1, 64, 1, 32, Type.ID).decode()


# The usual text of a Go program: more memory and more work than `hash` spends.
dearer = low_level.hash_secret(b"gopher", bytes(16), 1, 65536, 4, 32, Type.ID).decode()

# Each line, and the answer to it. None stands for a text of `hash`.
session = [
    ("register ann two words", "registered"),
    ("register ann again", "this name is taken"),
    ("login ann two words", "welcome"),
    ("login ann two word", WRONG),
    ("login eve two words", WRONG),
    ("show ann", None),
    (f"import bob {SCRYPT}", "imported"),
    ("login bob wrong", WRONG),
    ("show bob", SCRYPT),
    ("login bob letters from home", "welcome"),
    ("show bob", None),
    ("login bob letters from home", "welcome"),
    ("show bob", None),
    (f"import gil {dearer}", "imported"),
    ("login gil gopher", "welcome"),
    ("show gil", dearer),
    ("import dan $argon2id$v=19$m=19456,t=2,p=1$cut", "imported, but nobody can log in with it: Malformed"),
    ("login dan anything", WRONG),
    ("import kim $argon2id$v=19$m=2097152,t=1,p=4$AAECAwQFBgcICQoLDA0ODw$4teghB2TJSWR1jrsM0I1Fib2AsUKXTlrkx3Bhl0+aZs",
     "imported, but nobody can log in with it: TooCostly"),
    (f"import empty {sample(0)}", "imported, but the matching empty password cannot be entered at login"),
    ("login empty ", "something is missing"),
    (f"import limit {sample(1024)}", "imported"),
    ("login limit " + "q" * 1024, "welcome"),
    (f"import over {sample(1025)}", "imported"),
    ("login over " + "q" * 1025, WRONG),
    ("show over", sample(1025)),
    ("register long " + "a" * 1025, "no hash was made"),
    ("login ann", "something is missing"),
]
run = subprocess.run([sys.argv[1]], input="".join(line + "\n" for line, _ in session), capture_output=True, text=True, check=True)
answers = run.stdout.splitlines()
if len(answers) != len(session):
    sys.exit(f"{len(answers)} answers to {len(session)} lines")
passwords = {"show ann": "two words", "show bob": "letters from home"}
stored = {}
for (line, wanted), found in zip(session, answers, strict=True):
    if wanted is None:
        if not BY_HASH.fullmatch(found):
            sys.exit(f"accounts: {line[:100]} expected a hash record, found {found!r}")
        if stored.setdefault(line, found) != found:
            sys.exit(f"accounts: {line} changed after another login")
        PasswordHasher().verify(found, passwords[line])
    elif found != wanted:
        sys.exit(f"accounts: {line[:100]} expected {wanted!r}, found {found!r}")
if run.stderr != LOGIN_LIMIT * 2 + "a stored text gives no answer: Malformed\n" + LOGIN_LIMIT * 2:
    sys.exit(f"accounts: on the standard error stands\n{run.stderr}")
# A full diagnostic log must not stop a batch or change its replies.
with open("/dev/full", "wb") as full:
    commands = f"import a {sample(1)}\nlogin a q\nimport b cut\nlogin b q\n"
    batch = subprocess.run([sys.argv[1]], input=commands, stdout=subprocess.PIPE, stderr=full, text=True)
    if batch.returncode or batch.stdout != f"imported\nwelcome\nimported, but nobody can log in with it: Malformed\n{WRONG}\n":
        sys.exit(f"accounts: unexpected replies with a full error log (exit {batch.returncode})")
print(f"accounts: {len(session)} answers are as they should be")
