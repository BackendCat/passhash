"""Checks that README.md shows its examples as the files have them. A block that stands below a line
`<!-- example: FILE FIRST-LAST -->` has to be these lines of the file."""

import pathlib
import re
import sys

root = pathlib.Path(__file__).parent.parent
blocks = re.findall(r"<!-- example: (\S+) (\d+)-(\d+) -->\n```\w*\n(.*?)```\n", (root / "README.md").read_text(), re.DOTALL)
if len(blocks) != 2:
    sys.exit(f"README.md has {len(blocks)} blocks from files, and 2 are expected")
for name, first, last, shown in blocks:
    lines = (root / name).read_text().splitlines(keepends=True)
    if "".join(lines[int(first) - 1 : int(last)]) != shown:
        sys.exit(f"README.md does not show {name} as it is")
print("README.md shows its examples as they are")
