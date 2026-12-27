"""Reads the machine code of `is_same`, which compares two hashes: no jump and no address may depend on their bytes.

Usage: tests/constant_time.py PROGRAM[:FUNCTION].. . Without a name the function is `passhash::is_same`, and the one that compares
message codes is `kdf::mac::is_same`. It needs `objdump`, and exits with 1 at the first instruction that depends on a byte, or
that it does not know. That is about the instructions, not about how the processor runs them.

All memory but the stack and constants belongs to the two hashes, since the function gets nothing else. So whatever is read
from there is secret, and so is what is computed from it. The secret registers are followed along every path."""

import re
import subprocess
import sys

FLAGS, STACK = "flags", "stack"
LOW_NAMES = {"a": "rax", "b": "rbx", "c": "rcx", "d": "rdx"}
READS_ONLY = ("cmp", "test", "vptest", "ptest", "bt")
MOVES = ("mov", "vmov", "lea", "vbroadcast", "vpbroadcast", "vextract", "vpextr", "pop", "set", "vpmov", "pmov")
COMPUTES = ("xor", "or", "and", "add", "sub", "inc", "dec", "neg", "not", "shl", "shr", "sar", "vp", "vxor", "vor", "vand", "p", "cmov",
            "adc", "sbb", "imul", "shlx", "shrx", "bzhi", "rorx")
WITHOUT_EFFECT = ("nop", "vzeroupper", "ret", "endbr64", "cs nopw", "data16", "xchg %ax,%ax")


def whole(register):
    """The name of the full register: `%r8d` is a part of `r8`, `%al` of `rax` and `%xmm1` of `ymm1`."""
    name = register.lstrip("%")
    if found := re.fullmatch(r"[xyz]mm(\d+)", name):
        return f"ymm{found[1]}"
    if found := re.fullmatch(r"(r\d+)[bwd]?", name):
        return found[1]
    if found := re.fullmatch(r"[re]?([abcd])[xlh]", name):
        return LOW_NAMES[found[1]]
    return "r" + re.fullmatch(r"[re]?(si|di|bp|sp)l?", name)[1]


def split_operands(text):
    return re.findall(r"(?:[^,(]|\([^)]*\))+", text)


def instructions(program, function):
    # Stop at the end of the function. Show zero bytes instead of an ellipsis.
    command = ["objdump", f"--disassemble={function}", "--disassemble-zeroes", "--no-show-raw-insn", program]
    text = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    found = re.search(rf"^[0-9a-f]+ <{re.escape(function)}>:\n((?:.+\n)+)", text, re.MULTILINE)
    if not found:
        sys.exit(f"{program} has no function {function}")
    code = []
    for line in found[1].splitlines():
        address, instruction = line.split("\t")[:2]
        code.append((int(address.strip(" :"), 16), instruction.split("#")[0].strip()))
    return code


def after(instruction, secret):
    """What is secret behind the instruction, given what is in front of it. Exits if it tells something secret."""
    if instruction.startswith(WITHOUT_EFFECT):
        return secret
    name, _, rest = instruction.partition(" ")
    operands = split_operands(rest.strip())

    def is_secret(operand):
        registers = {whole(register) for register in re.findall(r"%\w+", operand)}
        if "(" not in operand:
            return bool(registers & secret)
        if registers & secret:
            sys.exit(f"an address depends on a byte of a hash: {instruction}")
        if registers <= {"rsp", "rbp"}:
            return STACK in secret
        return "%rip" not in operand

    if name.startswith("j"):
        if name != "jmp" and FLAGS in secret:
            sys.exit(f"a jump depends on a byte of a hash: {instruction}")
        return secret
    if name.startswith("push"):
        return secret | {STACK} if is_secret(operands[0]) else secret
    if name.startswith(READS_ONLY):
        return secret | {FLAGS} if any([is_secret(operand) for operand in operands]) else secret - {FLAGS}
    if not name.startswith(MOVES + COMPUTES):
        sys.exit(f"an instruction that this script does not know: {instruction}")

    *sources, target = operands
    # `lea` computes an address and reads nothing there.
    if name.startswith("lea"):
        inputs = [bool({whole(register) for register in re.findall(r"%\w+", sources[0])} & secret)]
    else:
        inputs = [is_secret(source) for source in sources]
    if name.startswith(("set", "cmov")):
        inputs.append(FLAGS in secret)
    clears = len(set(sources)) == 1 and "xor" in name and (sources[0] == target or len(sources) == 2)
    if not name.startswith(MOVES) and len(operands) < 3:
        inputs.append(is_secret(target))

    is_result_secret = any(inputs) and not clears
    changed = set()
    if "(" in target:
        is_secret(target)
        # Something secret may stay in another place of the stack, so this never takes the mark away.
        if is_result_secret:
            changed.add(STACK)
    else:
        changed.add(whole(target))
    if not name.startswith(("v", "p", "cmov") + MOVES):
        changed.add(FLAGS)
    return secret | changed if is_result_secret else secret - (changed - {STACK})


def look_at(program, function):
    code = instructions(program, function)
    places = {address: i for i, (address, _) in enumerate(code)}
    before = [None] * len(code)
    before[0] = frozenset()
    waiting = [0]
    while waiting:
        i = waiting.pop()
        instruction = code[i][1]
        secret = after(instruction, before[i])
        following = [] if instruction.startswith(("jmp", "ret")) else [i + 1]
        if instruction.startswith("j"):
            target = int(instruction.split()[1], 16)
            if target not in places:
                sys.exit(f"{program}: a jump out of the function: {instruction}")
            following.append(places[target])
        for place in following:
            known = before[place]
            merged = frozenset(secret) | (known or frozenset())
            if merged != known:
                before[place] = merged
                waiting.append(place)

    jumps = sum(instruction.startswith("j") and not instruction.startswith("jmp") for _, instruction in code)
    if not any(state and state - {FLAGS} for state in before):
        sys.exit(f"{program}: {function} reads no hash, so this script looks at the wrong code")
    print(f"{program}: {len(code)} instructions and {jumps} jumps of {function}, none depends on a byte of a hash")


for argument in sys.argv[1:]:
    program, _, function = argument.partition(":")
    look_at(program, function or "passhash::is_same")
