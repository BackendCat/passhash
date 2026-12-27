"""Checks that the documentation shows its examples as the files have them. A block that stands below a line
`<!-- example: FILE FIRST-LAST -->` has to be these lines of the file. Each target that is named has to be there for other modules,
and the version in README.md is that of MODULE.bazel."""

import pathlib
import re
import sys

root = pathlib.Path(__file__).parent.parent
pages = "\n".join(page.read_text() for page in [root / "README.md", *sorted((root / "docs").glob("*.md"))])
blocks = re.findall(r"<!-- example: (\S+) (\d+)-(\d+) -->\n```\w*\n(.*?)```\n", pages, re.DOTALL)
if len(blocks) != pages.count("<!-- example:"):
    sys.exit("An example marker has no matching code block")
if len(blocks) < 4:
    sys.exit(f"Expected at least four source examples, found {len(blocks)}")
if len(set(blocks)) != len(blocks):
    sys.exit("A source example is repeated")
for name, first, last, shown in blocks:
    lines = (root / name).read_text().splitlines(keepends=True)
    start, end = int(first), int(last)
    if not 1 <= start <= end <= len(lines):
        sys.exit(f"No such lines in {name}: {first}-{last}")
    if "".join(lines[start - 1 : end]) != shown:
        sys.exit(f"Documentation does not show {name} as it is")
for folder, target in re.findall(r"@passhash//([\w/.-]*)(?::([\w.-]+))?", pages):
    build = root / folder / "BUILD.bazel"
    text = build.read_text() if build.exists() else ""
    if f'name = "{target or pathlib.Path(folder).name}"' not in text or '"//visibility:public"' not in text:
        label = f"@passhash//{folder}" + (f":{target}" if target else "")
        sys.exit(f"Documentation names {label}, and there is no such public target")
version = re.search(r'version = "(.+?)"', (root / "MODULE.bazel").read_text())[1]
named = re.findall(r'tags/v([\d.]+)\.tar|passhash-([\d.]+\d)|tag = "v([\d.]+)"', (root / "README.md").read_text())
if len(named) != 4 or {"".join(it) for it in named} != {version}:
    sys.exit(f"README.md names the versions {named}, and this is {version}")
caller = (root / "docs/first-use.md").read_text()
if re.findall(r'tag = "v([\d.]+)"', caller) != [version]:
    sys.exit(f"The first-use caller must pin v{version}")
print("the documentation shows its examples as they are")
