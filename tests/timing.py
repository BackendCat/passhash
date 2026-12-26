"""Compares the times of calls with one secret and with ever new ones, by Welch's t-test as in dudect.

Usage: timing.py PROGRAM [COUNT]

PROGRAM prints `CALL CLASS NANOSECONDS` lines, as ratchet's `tests/timing` does, where CLASS is `fixed` or `random`. A |t| over 10 says
that the times of the two differ. `PLANTED` is a comparison that stops early: if that one isn't found, the machine is too noisy and the
rest says nothing. Below 10 says only that this many calls on this machine showed no difference.
"""

import collections
import math
import statistics
import subprocess
import sys

LIMIT = 10


def welch(left, right):
    spread = statistics.variance(left) / len(left) + statistics.variance(right) / len(right)
    return (statistics.fmean(left) - statistics.fmean(right)) / math.sqrt(spread) if spread else 0.0


def main(program, count="20000"):
    times = collections.defaultdict(lambda: {"fixed": [], "random": []})
    with subprocess.Popen([program, count], stdout=subprocess.PIPE, text=True) as running:
        for line in running.stdout:
            call, kind, nanoseconds = line.split()
            times[call][kind].append(int(nanoseconds))
    if running.returncode:
        sys.exit(f"the program ended with {running.returncode}")

    wrong = []
    for call, both in times.items():
        # What an interrupt has made long says nothing. The same border for both classes, so that it can't make a difference.
        found = 0.0
        for share in (0.5, 0.9, 0.99):
            border = statistics.quantiles(both["fixed"] + both["random"], n=100)[round(share * 100) - 1]
            t = welch(*([it for it in both[kind] if it <= border] for kind in ("fixed", "random")))
            found = max(found, t, key=abs)
        medians = [statistics.median(both[kind]) for kind in ("fixed", "random")]
        print(f"{call:24} t {found:8.1f}   medians {medians[0]:9.0f} and {medians[1]:9.0f} ns")
        if (abs(found) > LIMIT) != (call == "PLANTED"):
            wrong.append(call)
    print(f"{len(times)} calls, wrong: {', '.join(wrong) or 'none'}")
    return 1 if wrong else 0


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__.split("\n\n")[1])
    sys.exit(main(*sys.argv[1:]))
