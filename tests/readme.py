"""Checks that the documentation shows its examples as the files have them. A block that stands below a line
`<!-- example: FILE FIRST-LAST -->` has to be these lines of the file."""

import pathlib
import re
import sys

root = pathlib.Path(__file__).parent.parent
pages = "\n".join((root / page).read_text() for page in ("README.md", "docs/passwords.md"))
blocks = re.findall(r"<!-- example: (\S+) (\d+)-(\d+) -->\n```\w*\n(.*?)```\n", pages, re.DOTALL)
if len(blocks) != 3:
    sys.exit(f"Documentation has {len(blocks)} blocks from files, and 3 are expected")
for name, first, last, shown in blocks:
    lines = (root / name).read_text().splitlines(keepends=True)
    if "".join(lines[int(first) - 1 : int(last)]) != shown:
        sys.exit(f"Documentation does not show {name} as it is")
print("the documentation shows its examples as they are")
