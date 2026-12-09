#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Score solutions to the AI first-try benchmark (see eval/README.md).

  python3 eval/run.py                                # check the reference solutions
  python3 eval/run.py --solutions runs/2026-12-08-final-c    # score a model run
  python3 eval/run.py --solutions DIR --json out.json --markdown

A solutions directory has one sub-directory per task (same name as in eval/tasks/) holding
`attempt1.hpp`, `attempt2.hpp`, ... (or a single `solution.hpp`). Every attempt is compiled against
the task's checker and run; the score per task is whether attempt 1 compiled, whether it passed, and
the first attempt that passed.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
TASKS = ROOT / "eval" / "tasks"

# Idiom: a rough automatic guess at how much of a solution is nanom. The hand-made judgement
# (eval/runs/<run>/NOTES.md, "Idiom") stays the reference; this only approximates it.
# Comments, #include lines and namespace-alias / using-namespace lines are ignored first.
NANOM_USE = re.compile(r"\b(?:nanom|nm|nc)::(\w+)")       # one match per nanom identifier used
CHECKSUM_ID = re.compile(r"^(?:inet|crc\w*|adler\w*|fletcher\w*)$")  # nanom/checksum.hpp names
# Hand byte handling: a source line counts once if it matches any of these (line-based regexes).
HAND_BYTE_LINE = (
    r"push_back\(.*(?:<<|>>|\bstd::byte\b|\buint8_t\b)",  # push_back of a shifted or cast byte
    r"<<\s*8\b",                                        # << 8
    r">>\s*(?:8|16|24)\b",                              # >> 8, >> 16, >> 24
    r"&\s*0[xX][fF]{2}\b",                              # & 0xff / & 0xFF
    r"\bstd::byte\s*[({]",                              # std::byte(x) / std::byte{x}
)


def code_lines(source: str) -> list[str]:
    """The source minus comments, #include lines and namespace-alias / using-namespace lines."""
    text = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    out = []
    for line in text.splitlines():
        line = re.sub(r"//.*$", "", line)
        if re.match(r"\s*(?:#\s*include\b|namespace\s+\w+\s*=|using\s+namespace\b)", line):
            continue
        out.append(line)
    return out


def idiom(source: str) -> dict:
    """Rough idiom level for one solution file.

    nanom_calls: nanom identifiers used (nm::, nc::, nanom::).
    checksum_only: at least one checksum identifier, and every nanom identifier is a checksum
      (inet, crc*, adler*, fletcher*) or `from` (the one call every solution makes to read input).
    hand_bytes: source lines with hand byte handling (HAND_BYTE_LINE).
    level: "none" (no nanom call), "nanom" (>= 5 calls and hand_bytes <= 1), "checksum-only",
      otherwise "mixed".
    """
    lines = code_lines(source)
    uses = NANOM_USE.findall("\n".join(lines))
    checksum_only = any(CHECKSUM_ID.match(u) for u in uses) and all(
        CHECKSUM_ID.match(u) or u == "from" for u in uses)
    hand = sum(any(re.search(p, ln) for p in HAND_BYTE_LINE) for ln in lines)
    if not uses:
        level = "none"
    elif len(uses) >= 5 and hand <= 1:
        level = "nanom"
    elif checksum_only:
        level = "checksum-only"
    else:
        level = "mixed"
    return {"level": level, "nanom_calls": len(uses), "checksum_only": checksum_only,
            "hand_bytes": hand}


def attempts(task_dir: pathlib.Path) -> list[pathlib.Path]:
    found = sorted(task_dir.glob("attempt*.hpp"), key=lambda p: int(re.sub(r"\D", "", p.stem) or 0))
    return found or ([task_dir / "solution.hpp"] if (task_dir / "solution.hpp").exists() else [])


def run_one(task: pathlib.Path, sol: pathlib.Path, cxx: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(sol, pathlib.Path(tmp) / "solution.hpp")
        exe = pathlib.Path(tmp) / "check"
        cmd = [cxx, "-std=c++23", "-Wall", "-Wextra", f"-I{ROOT / 'include'}", f"-I{tmp}",
               str(task / "check.cpp"), "-o", str(exe)]
        c = subprocess.run(cmd, capture_output=True, text=True)
        res = {"attempt": sol.name, "uses_nanom": "#include <nanom/" in sol.read_text(errors="replace"),
               "compiled": c.returncode == 0, "warnings": c.stderr.count("warning:")}
        if c.returncode != 0:
            first = next((ln for ln in c.stderr.splitlines() if "error" in ln), c.stderr[:200])
            res.update(passed=False, errors=c.stderr.count("error:"), first_error=first.strip())
            return res
        try:
            r = subprocess.run([str(exe)], capture_output=True, text=True, timeout=20)
            out = r.stdout.strip().splitlines()
            res.update(passed=r.returncode == 0, output=out[-1] if out else f"exit {r.returncode}",
                       failed_checks=[ln for ln in out if ln.startswith("FAIL")][:5])
        except subprocess.TimeoutExpired:
            res.update(passed=False, output="timeout")
        return res


def score(task: pathlib.Path, sol_dir: pathlib.Path, cxx: str) -> dict:
    tries = attempts(sol_dir / task.name)
    if not tries:
        return {"task": task.name, "missing": True}
    results = [run_one(task, t, cxx) for t in tries]
    solved_at = next((i + 1 for i, r in enumerate(results) if r["passed"]), None)
    # idiom is scored on the LAST attempt that passed, or on attempt 1 if none passed
    last_passed = max((i for i, r in enumerate(results) if r["passed"]), default=0)
    idiom_src = tries[last_passed].read_text(errors="replace")
    return {"task": task.name, "kind": "craft" if "craft" in task.name or "two_way" in task.name else "parse",
            "first_compiled": results[0]["compiled"], "first_passed": results[0]["passed"],
            "solved_at": solved_at, "idiom_attempt": results[last_passed]["attempt"],
            "idiom": idiom(idiom_src), "attempts": results}


def main(argv) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--solutions", default=str(ROOT / "eval" / "reference"))
    ap.add_argument("--cxx", default=os.environ.get("CXX", "g++-13"))
    ap.add_argument("--tasks", default="", help="regex filter on task names")
    ap.add_argument("--json", help="write full results here")
    ap.add_argument("--markdown", action="store_true", help="print a Markdown table")
    a = ap.parse_args(argv[1:])
    sol_dir = pathlib.Path(a.solutions)
    tasks = [t for t in sorted(TASKS.iterdir()) if t.is_dir() and re.search(a.tasks, t.name)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 2) as ex:
        rows = list(ex.map(lambda t: score(t, sol_dir, a.cxx), tasks))

    scored = [r for r in rows if not r.get("missing")]
    first_c = sum(r["first_compiled"] for r in scored)
    first_p = sum(r["first_passed"] for r in scored)
    solved = sum(r["solved_at"] is not None for r in scored)
    if a.markdown:
        print("| task | kind | attempt 1 compiles | attempt 1 passes | solved at | idiom |")
        print("|---|---|:-:|:-:|:-:|---|")
    for r in rows:
        if r.get("missing"):
            print(f"| {r['task']} | | missing | | | |" if a.markdown else f"{r['task']:<24} missing")
            continue
        yes = lambda b: "yes" if b else "no"
        idi = r["idiom"]["level"] + (f" ({r['idiom']['hand_bytes']})" if r["idiom"]["hand_bytes"] else "")
        if a.markdown:
            print(f"| {r['task']} | {r['kind']} | {yes(r['first_compiled'])} | {yes(r['first_passed'])} "
                  f"| {r['solved_at'] or '-'} | {idi} |")
        else:
            print(f"{r['task']:<24} {r['kind']:<6} compiled={yes(r['first_compiled']):<4} "
                  f"passed={yes(r['first_passed']):<4} solved_at={r['solved_at'] or '-'} idiom={idi}")
            last = r["attempts"][-1]
            if not last["passed"]:
                print("    ", last.get("first_error") or last.get("output"), *last.get("failed_checks", []))
    print(f"\n{len(scored)} tasks: attempt 1 compiled {first_c}, attempt 1 passed {first_p}, "
          f"solved {solved}")
    thin = sum(r["idiom"]["level"] in ("checksum-only", "none") for r in scored)
    print(f"checksum-only or none: {thin}/{len(scored)}")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(rows, indent=1))
    return 0 if solved == len(scored) == len(tasks) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
