# Contributing

## Before a change

- Open an issue first for a change of a promise: a clause in `src/` or `hashing/*/src/`, or a definition in a `specs/` folder. A weaker
  clause, or a precondition, breaks callers' proofs. A stronger clause breaks none.
- `docs/guarantees.md` is the list of promises. A new function brings its rows, and is held against each row that is there. Do not add a
  sentence that no clause or test backs.

## Setting up

You need x86-64 Linux with AVX2, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, a C compiler, and Python 3.14. Rattle has to be
in `.cache/upstream`, at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` and with its compiler in `rattle/build/rattle`.
[rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt#on-your-computer) says how to unpack one that is already built.

## Checks

```sh
bazel build //:passhash //hashing/... //sealing/... //examples/... //tests/parts  # with all proofs. The first time: minutes, up to 14 GiB of memory
bazel-bin/tests/parts/parts
tests/refused/code.sh                                   # plants 27 bugs, which the proved build has to refuse: 2 minutes
python3 tests/readme.py                                 # the README shows its examples as the files have them
bazel build //tests/driver && python3 tests/secret_time.py tests/secret_time.txt bazel-bin/tests/driver/driver
python3 tests/leaks.py                                  # plants 17 leaks, which the line above has to find
```

The last two need `valgrind`, `gdb`, `nm` and `objdump`. They look for branches and addresses that depend on a secret, and `tests/secret_time.txt` lists where that is allowed and why.

The tests compare a build without proofs with Python's hashlib and the reference Argon2, run the example, and read the machine code of the comparison
with `objdump`. They take half a minute and up to 2 GiB of memory, and need Rattle's library, compiled once:

```sh
(cd .cache/upstream/rattle && bazel build --output_groups=code //library/{core,os,access,heap,global,alloc,std})
python3 -m venv .scratch/python
. .scratch/python/bin/activate
python3 -m pip install --require-hashes -r tests/requirements.txt
tests/run.sh
```

`tests/storing.py` plays what the README says about databases and texts of other programs. `tests/run.sh SEED` repeats the random cases of a run. After it, this repeats the times in docs/passwords.md, in 2 minutes:

```sh
taskset -c 3 python3 tests/speed.py .scratch/unproved/driver
```

## Rules

- A new function gets its `requires` and `ensures`. Everything that makes no system call is `#[total]`: no `partial`, no `unproved`.
- A proof has no hole (`?`) and no `axiom`.
- A new planted bug is a patch in `tests/refused/code/PACKAGE/`, with a text that the refusal has to say.
- `tests/stored-by-VERSION.txt` only grow, and no line of them changes. Each holds texts that this released version made, or took from
  others, at its limits too, and every later version has to accept them. A release that makes new kinds of texts adds a file, made
  by a build of its tag: `hash_with ALGORITHM A B C PASSWORD` of the test driver gives the text.
- A definition follows its standard, and names the section. Code that is ported names its source, which has to be under MIT or Apache-2.0.
- Comments say why, not what. Text in code and documents is plain ASCII, except for AnTT's own symbols and real output.
- One change in one commit, with a one-line message that says what it does.
