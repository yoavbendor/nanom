#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check docs/SYMMETRY.md against the code: the read <-> write map must stay complete and true.

  python3 tools/check_symmetry.py

Fails if a read-side or shared header (side R or B in tools/metrics.py TIERS) has no row in
docs/SYMMETRY.md, if a row names a header that does not exist, if a row's status is not one of
two-way / read-only / n/a, if a two-way row names no test, or if a named test is not registered
with ctest in CMakeLists.txt. No dependencies; run by CI and as the `symmetry_map` ctest.
"""
from __future__ import annotations

import fnmatch
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import metrics  # noqa: E402  (TIERS and tier_of)

DOC = ROOT / "docs" / "SYMMETRY.md"
CMAKE = ROOT / "CMakeLists.txt"
HEADER = re.compile(r"`(nanom[_a-z]*/[\w/*.]+\.hpp)`")
TEST = re.compile(r"`([a-z0-9_]+)`")


def read_headers() -> list[str]:
    out = []
    for p in sorted((ROOT / "include").rglob("*.hpp")):
        rel = p.relative_to(ROOT / "include").as_posix()
        if metrics.tier_of(rel)[1] in ("R", "B"):
            out.append(rel)
    return out


def ctest_names() -> set[str]:
    text = CMAKE.read_text()
    names = set(re.findall(r"add_test\(\s*NAME\s+([A-Za-z0-9_]+)", text))
    for var, items in re.findall(r"foreach\((\w+)\s+([^)]*)\)", text):   # example_${ex} loops
        for m in re.findall(r"add_test\(\s*NAME\s+([A-Za-z0-9_]*)\$\{" + var + r"\}", text):
            names.update(m + it for it in items.split())
    return names


def rows():
    for n, line in enumerate(DOC.read_text().splitlines(), 1):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 4 and HEADER.search(cells[0]):
            yield n, cells


def main() -> int:
    headers, tests = read_headers(), ctest_names()
    all_headers = {p.relative_to(ROOT / "include").as_posix() for p in (ROOT / "include").rglob("*.hpp")}
    covered, problems = set(), []
    for n, (read, _write, proved, status) in rows():
        for pat in HEADER.findall(read):
            hits = fnmatch.filter(all_headers, pat)
            if not hits:
                problems.append(f"SYMMETRY.md:{n}: `{pat}` matches no header")
            covered.update(hits)
        kind = status.replace("*", "").split(" ")[0]
        if kind not in ("two-way", "read-only", "n/a"):
            problems.append(f"SYMMETRY.md:{n}: status must start with two-way, read-only or n/a: {status!r}")
        named = TEST.findall(proved)
        if kind == "two-way" and not named:
            problems.append(f"SYMMETRY.md:{n}: a two-way row needs a test that proves it")
        problems += [f"SYMMETRY.md:{n}: no ctest named `{t}`" for t in named if t not in tests]
    problems += [f"{h}: read-side header with no row in docs/SYMMETRY.md" for h in headers if h not in covered]
    for p in problems:
        print(p)
    two_way = sum(1 for _, c in rows() if c[3].replace("*", "").startswith("two-way"))
    print(f"symmetry check: {len(headers)} read headers, {two_way} two-way rows, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
