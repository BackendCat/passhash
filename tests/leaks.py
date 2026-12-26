"""Plants leaks in a copy of the sources and passes only if `secret_time.py` finds each of them where it is.

Usage: leaks.py [NAME..]

The proofs see none of these: each changed function still gives the same result. LEAK_BUILD is the command that builds the copy, in which
it is run, into `bazel-bin/tests/driver/driver`. Without it that is `bazel build //tests/driver`.
"""

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
SPEC = HERE / "tests/secret_time.txt"
BUILD = shlex.split(os.environ.get("LEAK_BUILD", "bazel build --noshow_progress //tests/driver"))
LEFT_OUT = shutil.ignore_patterns(".git", ".cache", ".scratch", "bazel-*", "work", "__pycache__")

# name: file, text, what stands there with the leak, and what is found
LEAKS = {
    "hashes compared up to the first difference": (
        "src/lib.rt", "        difference |= left[i] ^ right[i];\n",
        "        difference |= left[i] ^ right[i];\n        if difference != 0 {\n            return false;\n        }\n",
        "branch in passhash::is_same"),
    "codes compared up to the first difference": (
        "hashing/kdf/src/mac.rt", "        difference |= left[i] ^ right[i];\n",
        "        difference |= left[i] ^ right[i];\n        if difference != 0 {\n            return false;\n        }\n",
        "branch in kdf::mac::is_same"),
    "a table of Base64 symbols": (
        "src/base64.rt", "    (symbol % 128) as char\n",
        '    if symbol == 0 {\n        return \'A\';\n    }\n'
        '    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(value % 64) as usize] as char\n',
        "address in passhash::base64::to_base64"),
    "a branch for each kind of Base64 symbol": (
        "src/base64.rt", "    let capital = within(symbol, b'A', b'Z') * symbol.wrapping_sub(65);\n",
        "    if symbol == b'/' {\n        return 63;\n    }\n    let capital = within(symbol, b'A', b'Z') * symbol.wrapping_sub(65);\n",
        "branch in passhash::base64::from_base64"),
    "zeros of a key passed over": (
        "hashing/kdf/src/hmac.rt", "        mixed[i] = block[i] ^ pad;\n",
        "        mixed[i] = pad;\n        if block[i] != 0 {\n            mixed[i] = core::hint::black_box(block[i]) ^ pad;\n        }\n",
        "branch in kdf::hmac::"),
    "a table inside SHA-256": (
        "hashing/sha256/src/lib.rt", "        let [b0, b1, b2, b3] = state[i].to_be_bytes();\n",
        "        let [b0, b1, b2, b3] = state[i].to_be_bytes();\n        let b0 = b0 ^ core::hint::black_box([0; 256])[b1 as usize];\n",
        "address in sha256::"),
    "a shorter way for a zero word in ChaCha20": (
        "sealing/chacha20/src/lib.rt", "        state[i] = state[i].wrapping_add(start[i]);\n",
        "        if start[i] % 4 == 3 {\n            state[i] = core::hint::black_box(state[i]);\n        }\n"
        "        state[i] = state[i].wrapping_add(start[i]);\n",
        "branch in chacha20::"),
    "a division in PBKDF2": (
        "hashing/kdf/src/pbkdf2.rt", "        mixed[i] = left[i] ^ right[i];\n",
        "        mixed[i] = left[i] ^ right[i] ^ (core::hint::black_box(0) / (right[i] as u32 + 1)) as u8;\n",
        "division in kdf::pbkdf2::"),
    "a branch in BLAKE2b": (
        "hashing/blake2b/src/lib.rt", "    let mut mixed = *v;\n",
        "    let mut mixed = *v;\n    if v[0] % 2 == 1 {\n        mixed[0] = core::hint::black_box(mixed[0]);\n    }\n",
        "branch in blake2b::"),
    "a branch in Argon2's mixing": (
        "hashing/argon2/src/compression.rt", "        mixed[i] ^= right[i];\n",
        "        if right[i] != 0 {\n            mixed[i] = core::hint::black_box(mixed[i]) ^ right[i];\n        }\n",
        "branch in argon2::"),
    "a branch in the core of scrypt": (
        "hashing/kdf/src/salsa20.rt", "        state[i] = state[i].wrapping_add(block[i]);\n",
        "        if block[i] % 2 == 1 {\n            state[i] = core::hint::black_box(state[i]);\n        }\n"
        "        state[i] = state[i].wrapping_add(block[i]);\n",
        "branch in kdf::"),
    # What follows is in the test's own program, which has no proofs. A program that uses the library can do the same.
    "a program that looks for a space at the end of a password": (
        "tests/driver/src/main.rt", '        ("verify", [password, stored]) => return verdict(verify(&hidden(password), &text(stored))),\n',
        '        ("verify", [password, stored]) => {\n            let password = hidden(password);\n'
        '            let answer = verify(&password, &text(stored));\n            if password.ends_with(b" ") {\n'
        '                println!("a space");\n            }\n            return verdict(answer);\n        }\n',
        "branch in core::cmp::"),
    "a program that refuses one weak password": (
        "tests/driver/src/main.rt", '        ("verify", [password, stored]) => return verdict(verify(&hidden(password), &text(stored))),\n',
        '        ("verify", [password, stored]) => {\n            let answer = verify(&hidden(password), &text(stored));\n'
        '            if hidden(password)[0] == b\'1\' && hidden(password).len() < 9 {\n                println!("weak");\n            }\n'
        '            return verdict(answer);\n        }\n',
        "branch in driver::answer"),
    "a program that compares the start of a code by itself": (
        "tests/driver/src/main.rt", "            let is_right = mac::verify(&coded(key, parts), hidden(code).first_chunk::<32>().unwrap());\n",
        "            if mac::finish(&coded(key, parts))[0] != hidden(code)[0] {\n                println!(\"early\");\n            }\n"
        "            let is_right = mac::verify(&coded(key, parts), hidden(code).first_chunk::<32>().unwrap());\n",
        "branch in driver::answer"),
    "a program that names a key by a table": (
        "tests/driver/src/main.rt", '        ("chacha20", [key, first, nonce, text]) => {\n',
        '        ("chacha20", [key, first, nonce, text]) => {\n            let kept = hidden(key);\n'
        '            let sealed = chacha20(kept.first_chunk::<32>().unwrap(), number(first), bytes(nonce).first_chunk::<12>().unwrap(), &bytes(text));\n'
        '            let names = bytes(text);\n            println!("{}", names[sealed[0] as usize % names.len()]);\n',
        "driver::answer"),
    "a program that divides by a byte of a key": (
        "tests/driver/src/main.rt", '        ("chacha20", [key, first, nonce, text]) => {\n',
        '        ("chacha20", [key, first, nonce, text]) => {\n            println!("{}", bytes(text).len() / (hidden(key)[0] as usize + 1));\n',
        "division in driver::answer"),
    "a program that looks for a zero in a key": (
        "tests/driver/src/main.rt", '        ("hmac", ',
        '        ("hmac", [key, ..]) if hidden(key).contains(&0) => panic!("no zeros"),\n        ("hmac", ',
        "branch in core::"),
}


def planted(name, copy):
    file, text, leak, wanted = LEAKS[name]
    source = (copy / file).read_text()
    if source.count(text) != 1:
        return f"{file} has this text {source.count(text)} times"
    (copy / file).write_text(source.replace(text, leak))
    built = subprocess.run(BUILD, cwd=copy, capture_output=True, text=True)
    (copy / file).write_text(source)
    if built.returncode:
        return f"it wasn't built: {built.stdout[-3000:]}{built.stderr[-3000:]}"

    found = subprocess.run([sys.executable, HERE / "tests/secret_time.py", SPEC, copy / "bazel-bin/tests/driver/driver"],
                           capture_output=True, text=True)
    lines = [line for line in found.stdout.splitlines() if wanted in line]
    if found.returncode != 1 or not lines:
        return f"not found: {found.stdout}{found.stderr}"
    print(f"{name}: {lines[0]}", flush=True)
    return None


names = sys.argv[1:] or list(LEAKS)
# One copy for all, so that each build has only the changed file to do.
with tempfile.TemporaryDirectory(prefix="leaks-") as folder:
    copy = Path(folder) / "copy"
    shutil.copytree(HERE, copy, ignore=LEFT_OUT, symlinks=True)
    (copy / ".cache").symlink_to(HERE / ".cache")
    failed = {name: wrong for name in names if (wrong := planted(name, copy))}
for name, wrong in failed.items():
    print(f"{name}: {wrong}", file=sys.stderr)
if failed:
    sys.exit(1)
print(f"each of the {len(names)} leaks is found where it is")
