"""Looks in a built program for branches, memory addresses and divisions that depend on a secret.

Usage: secret_time.py SPEC PROGRAM

It runs the program under Valgrind's memcheck and tells it, whenever one of the program's functions is entered, that the
secret given to it is undefined. Memcheck then reports each branch and each address that is computed from it. This is
Adam Langley's ctgrind, but the program is the one that people get: it isn't built for this. Divisions are looked for in
the machine code, because memcheck doesn't report them.

A secret is one from the place on where SPEC names it. What the program did with it before isn't seen, so SPEC should begin
where a secret is read. It says something about the runs of SPEC alone, and nothing about a processor that takes other time for other data.

It needs `valgrind`, `gdb`, `nm` and `objdump`. The lines of SPEC, with `#` for a comment:

    call WORD..                            a line for the program's input
    run WORD..                             one run with these arguments, in the folder of SPEC. Without this line: one, with none
    crate NAME                             its functions have no division but the allowed ones
    secret FUNCTION ADDRESS ; LENGTH       expressions of gdb, evaluated when the function is entered: `secret f $rdi ; 32`
    returned FUNCTION ADDRESS ; LENGTH     the same when the function returns, where $rax often has the address of its result
    public FUNCTION ADDRESS ; LENGTH       the same bytes aren't secret from here on, such as a public key
    allow KIND PLACE COUNT REASON..        KIND is branch, address or division, COUNT the most instructions that may do it

A PLACE is a function, or `FUNCTION<CALLER` for one of the language's own library. The test also fails if a function with
a secret isn't entered or if an allowed place isn't found, so that SPEC can't fall behind the code.
"""

import bisect
import collections
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LIBRARY = ("core::", "alloc::", "heap::", "std::", "global::", "access::", "os::", "rattle_", "mem")
SECONDS = int(os.environ.get("SECRET_TIME_SECONDS", "1200"))


def output(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def read_spec(path):
    lines = collections.defaultdict(list)
    for line in Path(path).read_text().splitlines():
        kind, _, rest = line.partition(" ")
        if kind and not kind.startswith("#"):
            lines[kind].append(rest.strip())
    unknown = set(lines) - {"call", "run", "crate", "secret", "returned", "public", "allow"}
    if unknown:
        sys.exit(f"{path}: no such line: {', '.join(sorted(unknown))}")
    return lines


class Program:
    def __init__(self, path):
        self.path = str(Path(path).resolve())
        symbols = [line.split() for line in output("nm", path).splitlines()]
        self.functions = sorted((int(it[0], 16), it[2]) for it in symbols if len(it) == 3 and it[1] in "tT")
        self.starts = [start for start, _ in self.functions]
        self.names = {name for _, name in self.functions}
        self.code = output("objdump", "-d", "--no-show-raw-insn", path)

    def function(self, offset):
        at = bisect.bisect_right(self.starts, offset) - 1
        return self.functions[at][1] if at >= 0 and offset < self.starts[-1] + 0x100000 else "?"

    def stack_probe(self):
        """Where the program has measured its stack, by a system call that Valgrind answers in another way than Linux."""
        inside = self.code.split("<_start>:")[1].split("\n\n")[0]
        found = re.search(r"^ *([0-9a-f]+):.*\$0xffffffffffffffea,%rax", inside, re.M)
        return int(found[1], 16) - dict((name, start) for start, name in self.functions)["_start"] if found else None

    def returns(self, function):
        inside = self.code.split(f"<{function}>:\n")[1].split("\n\n")[0]
        start = dict((name, at) for at, name in self.functions)["_start"]
        return [int(offset, 16) - start for offset in re.findall(r"^ *([0-9a-f]+):\s+(?:repz )?ret", inside, re.M)]

    def divisions(self, crates):
        for part in self.code.split("\n\n"):
            name = re.search(r"<(.+)>:", part)
            if name and name[1].split("::")[0] in crates:
                for offset in re.findall(r"^ *([0-9a-f]+):\s+(?:i?div|v?divs[sd]|v?divp[sd])[bwlq]?\b", part, re.M):
                    yield "division", name[1].removesuffix(".thunk"), int(offset, 16), ""


def gdb_script(program, marks, valgrind):
    lines = ["set debuginfod enabled off", "set pagination off", "set confirm off", "set width 0",
             f"target remote | vgdb --pid={valgrind}"]
    probe = program.stack_probe()
    if probe is not None:
        lines += [f"break *(((char*)&_start)+{probe})", "commands", "silent", "set $rax = -22", "continue", "end"]
    functions = {(function, word == "returned") for word, function, _, _ in marks}
    # One stop for each place: of two at the same one, gdb would run the commands of the first alone.
    for number, (function, at_return) in enumerate(sorted(functions)):
        lines.append(f"set $entered_{number} = 0")
        for place in [f"((char*)&_start)+({it})" for it in program.returns(function)] if at_return else [f"'{function}'"]:
            lines += [f"break *({place})" if at_return else f"break *{place}", "commands", "silent", f"set $entered_{number} += 1"]
            for word, _, address, length in (it for it in marks if (it[1], it[0] == "returned") == (function, at_return)):
                lines += [f"if (long)({length}) > 0",
                          f'eval "monitor make_memory {"defined" if word == "defined" else "undefined"} %p %d", (void*)({address}), (int)({length})', "end"]
            lines += ["continue", "end"]
    lines += ['printf "start %p\\n", &_start', "continue"]
    lines += [f'printf "entered %d {function}{" to its end" if at_return else ""}\\n", $entered_{number}'
              for number, (function, at_return) in enumerate(sorted(functions))]
    return "\n".join(lines) + "\n"


def run(program, spec, arguments, marks, folder, place):
    log = folder / "memcheck"
    calls = folder / "calls"
    calls.write_text("".join(call + "\n" for call in spec["call"]))
    with calls.open() as given:
        valgrind = subprocess.Popen(
            ["valgrind", "--vgdb=yes", "--vgdb-error=999999", "--vgdb-stop-at=startup", f"--log-file={log}", "--num-callers=6",
             "--error-limit=no", "--track-origins=yes", "--leak-check=no", program.path, *arguments],
            stdin=given, cwd=place, stdout=subprocess.PIPE, text=True, errors="replace")
    try:
        while valgrind.poll() is None and "TO DEBUG" not in (log.read_text() if log.exists() else ""):
            time.sleep(0.1)
        script = folder / "gdb"
        script.write_text(gdb_script(program, marks, valgrind.pid))
        told = subprocess.run(["gdb", "-nx", "-q", "-batch", "-x", script, program.path],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=SECONDS)
        if "\nstart " not in told.stdout:
            sys.exit(f"gdb didn't get to the program\n{told.stdout[-2000:]}{told.stderr[-2000:]}")
        printed, _ = valgrind.communicate(timeout=SECONDS)
    finally:
        valgrind.kill()
    start = re.search(r"^start 0x([0-9a-f]+)", told.stdout, re.M)
    entered = {function: int(count) for count, function in re.findall(r"^entered (\d+) (.+)", told.stdout, re.M)}
    if valgrind.returncode or not start or not entered:
        sys.exit(f"the run failed with status {valgrind.returncode}\n{told.stdout[-2000:]}{told.stderr[-2000:]}{printed[-500:]}")
    moved = int(start[1], 16) - dict((name, at) for at, name in program.functions)["_start"]
    return log.read_text(), moved, entered, printed


def places(program, log, moved):
    for block in re.split(r"\n==\d+== \n", log):
        kind = re.search(r"Conditional jump|Use of uninit", block)
        used, created, origin = block.partition("Uninitialised value was created")
        # With another origin, it is the runtime that reads its own fresh memory. Memcheck forgets the origin of what went
        # through vector registers, so what has none is taken for a secret.
        if not kind or created and "client request" not in origin:
            continue
        offsets, origin = ([int(it, 16) - moved for it in re.findall(r"(?:at|by) 0x([0-9A-F]+):", part)]
                           for part in (used, origin))
        chain = [program.function(offset).removesuffix(".thunk") for offset in offsets]
        place = chain[0]
        if place.startswith(LIBRARY):
            place += "<" + next((it for it in chain[1:] if not it.startswith(LIBRARY) and it != "?"), "?")
        yield ("branch" if kind[0].startswith("C") else "address"), place, offsets[0], program.function(origin[0]) if origin else "?"


def main(spec_path, program_path):
    spec, program = read_spec(spec_path), Program(program_path)
    marks = []
    for word, kind in [("undefined", "secret"), ("returned", "returned"), ("defined", "public")]:
        for line in spec[kind]:
            function, _, rest = line.partition(" ")
            address, _, length = rest.partition(";")
            marks.append((word, function, address.strip(), length.strip()))
    wrong = [f"the program has no function {function}" for _, function, _, _ in marks if function not in program.names]
    if wrong:
        sys.exit("\n".join(wrong))

    found, origins = collections.defaultdict(set), collections.defaultdict(set)
    entered, looked = collections.Counter(), list(program.divisions(set(spec["crate"])))
    for arguments in spec["run"] or [""]:
        with tempfile.TemporaryDirectory(prefix="secret-time-") as folder:
            log, moved, now, printed = run(program, spec, shlex.split(arguments), marks, Path(folder), Path(spec_path).parent)
        entered.update(now)
        looked += places(program, log, moved)
        if os.environ.get("SECRET_TIME_PRINTED"):
            print(printed, end="")
    for kind, place, offset, origin in looked:
        found[kind, place].add(offset)
        origins[kind, place].add(origin)
    allowed = {(kind, place): int(count) for kind, place, count, _ in (line.split(None, 3) for line in spec["allow"])}

    wrong = [f"never entered: {function}" for function, count in entered.items() if not count]
    wrong += [f"{kind} in {place}, at {' '.join(f'{it:x}' for it in sorted(offsets))}, by {' '.join(sorted(origins[kind, place]))}"
              for (kind, place), offsets in sorted(found.items()) if len(offsets) > allowed.get((kind, place), 0)]
    wrong += [f"allowed, but not found: {' '.join(it)}" for it in allowed if it not in found]
    for line in wrong:
        print(line)
    print(f"{Path(spec_path).name}: {sum(entered.values())} calls followed into {len(entered)} functions, "
          f"{len(allowed)} places allowed, {len(wrong)} wrong")
    return 1 if wrong else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__.split("\n\n")[1])
    sys.exit(main(*sys.argv[1:]))
