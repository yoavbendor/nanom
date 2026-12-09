#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""nanom size & simplicity metrics, with no dependencies.

Counts only the library (include/). Examples, tests, benches, apps and bindings are never counted.

  python3 tools/metrics.py              # per-tier table + longest/most complex functions
  python3 tools/metrics.py --markdown   # the README "What's in the box" table
  python3 tools/metrics.py --check-readme   # fail if README's table (between the metrics markers) is stale
  python3 tools/metrics.py --write-readme   # rewrite README's table from --markdown
  python3 tools/metrics.py --json       # everything, machine-readable
  python3 tools/metrics.py --check      # CI gate: fail on any NEW over-budget function
  python3 tools/metrics.py --update-budget   # re-record the allow-list (only after shrinking it!)

Function metrics are a deliberate approximation, the same for every header and stable across runs.
A "function" is a brace block whose header looks like a signature (has `(...)` or `->`, is not a
control statement) and is not nested inside another function. Lambdas a function returns therefore
count toward it, which is right for combinators. Complexity is 1 plus the number of
`if/for/while/case/catch` keywords plus ` && `, ` || ` and ` ? ` (with spaces, so `T&&` is not
counted).

Budget (the ratchet): tools/metrics_budget.json lists every function that exceeds the limits today.
--check fails if a function not on the list exceeds a limit, or a listed one grows. When a listed
function is fixed, --check asks you to drop it with --update-budget. The list can only shrink.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
INCLUDE = ROOT / "include"
BUDGET = ROOT / "tools" / "metrics_budget.json"
README = ROOT / "README.md"
BEGIN, END = "<!-- metrics:begin -->", "<!-- metrics:end -->"
MAX_LINES = 60
MAX_CC = 15

# Tier of each header (path relative to include/; a trailing '/' matches a whole directory).
# Side: R = read (parse), W = write (craft/encode), B = both or shared. The second item is README's
# "you get" text: `--write-readme` regenerates README's table, `--check-readme` (CI) fails on drift.
TIERS = [
    ("Core parser", "every nom combinator under its nom name, binary + text numbers, bits, varints, streaming, runtime-composed parsers (`dyn<T>`), parsing across split buffers", [
        ("nanom/nom.hpp", "R"), ("nanom/prelude.hpp", "B"), ("nanom/generation.hpp", "B"),
        ("nanom/dyn.hpp", "R"), ("nanom/segmented.hpp", "R")]),
    ("Structs & schemas", "`strct<T>()` / zero-copy `overlay<T>()`, Arrow / Avro / JSON / CSV, columnar `soa<T>`, Arrow C Data export, `explain<T>()` debugging, round-trip property tests", [
        ("nanom/reflect.hpp", "R"), ("nanom/nanom26.hpp", "B"), ("nanom/describe_macro.hpp", "B"),
        ("nanom/schema.hpp", "R"), ("nanom/soa.hpp", "R"), ("nanom/arrow.hpp", "R"),
        ("nanom/bulk.hpp", "R"), ("nanom/debug.hpp", "R"), ("nanom/testing.hpp", "B")]),
    ("Write & craft", "write structs, a crafter for every parser, compose frames (`+`, `framed_by`, `prefixed_with`, `each`), computed lengths and checksums (or wrong ones on purpose), in-place patching, two-way variable-length records, CRCs, COBS/SLIP/HDLC", [
        ("nanom/sink.hpp", "W"), ("nanom/emit.hpp", "W"), ("nanom/craft.hpp", "W"), ("nanom/craft_values.hpp", "W"),
        ("nanom/record.hpp", "B"), ("nanom/checksum.hpp", "B"), ("nanom/framing.hpp", "B")]),
    ("Data formats", "Thrift compact and protobuf (read + write), Parquet / Lance metadata, columnar page codecs, Snappy / LZ4, FSST", [
        ("nanom/tagged.hpp", "R"), ("nanom/tagged_encode.hpp", "W"), ("nanom/protobuf.hpp", "R"),
        ("nanom/protobuf_encode.hpp", "W"), ("nanom/columnar.hpp", "R"),
        ("nanom/columnar_encode.hpp", "W"), ("nanom/values.hpp", "R"), ("nanom/codec.hpp", "R"),
        ("nanom/fastlanes.hpp", "R"), ("nanom/fsst.hpp", "R"), ("nanom/fsst_encode.hpp", "W"),
        ("nanom/formats/", "R")]),
    ("Domain modules", "(optional) JSONL layouts and AUTOSAR signals + E2E, `nanom_shark` (PCAP/PCAPNG, L2–L4, defrag, SOME/IP, gPTP, LLDP)", [
        ("nanom/layout.hpp", "B"), ("nanom/layout/", "B"),
        ("nanom_shark/pcap_write.hpp", "W"), ("nanom_shark/fragment.hpp", "W"),
        ("nanom_shark/someip_write.hpp", "W"), ("nanom_shark/lldp_write.hpp", "W"),
        ("nanom_shark/gptp_write.hpp", "W"), ("nanom_shark/", "R")]),
]

# Umbrella headers only #include other tiers; they are listed (so --check knows them) but belong to no
# layer, so their lines are not counted in any row of the table.
UMBRELLA = [("nanom/nanom.hpp", "includes the read-side tiers; the one-line `#include <nanom/nanom.hpp>`")]
UMBRELLA_TIER = -1

CTRL = re.compile(r"^\s*(?:}\s*)?(?:if|for|while|switch|else|do|try|catch)\b")
DECISION = re.compile(r"\b(?:if|for|while|case|catch)\b| && | \|\| | \? ")
NAME = re.compile(r"(~?[A-Za-z_]\w*)\s*(?:<[^()]*>)?\s*\(")
NOT_NAMES = {"if", "for", "while", "switch", "return", "requires", "decltype", "noexcept", "sizeof",
             "alignof", "static_assert", "constexpr", "consteval", "operator", "explicit", "catch",
             "template", "typename"}


def tier_of(rel: str):
    if any(rel == pat for pat, _ in UMBRELLA):
        return UMBRELLA_TIER, "U"
    for ti, (_, _, entries) in enumerate(TIERS):
        for pat, side in entries:
            if rel == pat or (pat.endswith("/") and rel.startswith(pat)):
                return ti, side
    return None, None


def strip_code(lines):
    """Yield (code_without_comments_and_literals, kind) per line; kind in code/comment/blank."""
    in_block = False
    for ln in lines:
        s, out, i, had_comment = ln, [], 0, False
        while i < len(s):
            if in_block:
                j = s.find("*/", i)
                had_comment = True
                if j < 0:
                    i = len(s)
                    continue
                in_block, i = False, j + 2
            elif s.startswith("//", i):
                had_comment = True
                break
            elif s.startswith("/*", i):
                in_block, i = True, i + 2
            elif s[i] in "\"'":
                q, j = s[i], i + 1
                while j < len(s) and s[j] != q:
                    j += 2 if s[j] == "\\" else 1
                out.append(q + q)
                i = j + 1
            else:
                out.append(s[i])
                i += 1
        code = "".join(out)
        kind = "code" if code.strip() else ("comment" if had_comment else "blank")
        yield code, kind


def scan(path: pathlib.Path):
    lines = path.read_text(errors="replace").splitlines()
    stripped = list(strip_code(lines))
    counts = {"code": 0, "comment": 0, "blank": 0}
    for _, kind in stripped:
        counts[kind] += 1
    funcs, stack, seen = [], [], {}
    for i, (code, _) in enumerate(stripped):
        for ch in code:
            if ch == "{":
                in_fn = any(f for f, _, _ in stack)
                head = " ".join(c for c, _ in stripped[max(0, i - 3):i + 1])
                head = head[head.rfind(";") + 1:]
                is_fn = (not in_fn and ("(" in head and ")" in head or "->" in head)
                         and not CTRL.search(code) and not re.search(r"\b(struct|class|union|enum|namespace)\b[^(]*$", code))
                name = "?"
                if is_fn:
                    names = [n for n in NAME.findall(head) if n not in NOT_NAMES]
                    name = names[-1] if names else "?"
                    if re.search(r"\]\s*\(", head) and not names:
                        name = "lambda"
                stack.append((is_fn, i, name))
            elif ch == "}" and stack:
                is_fn, start, name = stack.pop()
                if is_fn:
                    body = [c for c, _ in stripped[start:i + 1]]
                    cc = 1 + sum(len(DECISION.findall(b)) for b in body)
                    k = seen.get(name, 0)
                    seen[name] = k + 1
                    funcs.append({"name": name, "key": f"{name}#{k}" if k else name,
                                  "line": start + 1, "lines": i - start + 1, "cc": cc})
    return counts, funcs


def collect():
    files = []
    for p in sorted(INCLUDE.rglob("*.hpp")):
        rel = p.relative_to(INCLUDE).as_posix()
        ti, side = tier_of(rel)
        counts, funcs = scan(p)
        for f in funcs:
            f["file"] = rel
        files.append({"file": rel, "tier": ti, "side": side, **counts, "functions": funcs})
    return files


def over(f):
    return f["lines"] > MAX_LINES or f["cc"] > MAX_CC


def report(files, top):
    unknown = [f["file"] for f in files if f["tier"] is None]
    total = {"code": 0, "comment": 0}
    print(f"{'tier':<20}{'headers':>8}{'code':>8}{'read':>7}{'write':>7}{'both':>7}{'comment':>9}{'fns':>6}{'over':>6}")
    for ti, (name, _, _) in enumerate(TIERS):
        fs = [f for f in files if f["tier"] == ti]
        side = {s: sum(f["code"] for f in fs if f["side"] == s) for s in "RWB"}
        fns = [x for f in fs for x in f["functions"]]
        code = sum(f["code"] for f in fs)
        cmt = sum(f["comment"] for f in fs)
        total["code"] += code
        total["comment"] += cmt
        print(f"{name:<20}{len(fs):>8}{code:>8}{side['R']:>7}{side['W']:>7}{side['B']:>7}{cmt:>9}"
              f"{len(fns):>6}{sum(over(x) for x in fns):>6}")
    print(f"{'total':<20}{len(files):>8}{total['code']:>8}{'':>21}{total['comment']:>9}")
    fns = [x for f in files for x in f["functions"]]
    print(f"\n{len(fns)} functions; over {MAX_LINES} lines: {sum(x['lines'] > MAX_LINES for x in fns)}; "
          f"complexity over {MAX_CC}: {sum(x['cc'] > MAX_CC for x in fns)}")
    print(f"\nlongest {top}:")
    for x in sorted(fns, key=lambda x: -x["lines"])[:top]:
        print(f"  {x['lines']:4d} lines  cc {x['cc']:3d}  {x['file']}:{x['line']}  {x['name']}")
    print(f"most complex {top}:")
    for x in sorted(fns, key=lambda x: -x["cc"])[:top]:
        print(f"  cc {x['cc']:3d}  {x['lines']:4d} lines  {x['file']}:{x['line']}  {x['name']}")
    if unknown:
        print("\nheaders with no tier (add them to TIERS):", ", ".join(unknown))


def markdown_text(files) -> str:
    rows = ["| layer | you get | headers | code lines |", "|---|---|---:|---:|"]
    for ti, (name, what, _) in enumerate(TIERS):
        fs = [f for f in files if f["tier"] == ti]
        rows.append(f"| **{name}** | {what} | {len(fs)} | {sum(f['code'] for f in fs):,} |")
    return "\n".join(rows) + "\n"


def markdown(files):
    print(markdown_text(files), end="")


def readme_check(files) -> int:
    text = README.read_text()
    if BEGIN not in text or END not in text:
        print(f"README.md: no {BEGIN} / {END} markers around the metrics table", file=sys.stderr)
        return 1
    current = text.split(BEGIN, 1)[1].split(END, 1)[0].strip()
    if current != markdown_text(files).strip():
        print("README.md metrics table is out of date with `python3 tools/metrics.py --markdown`.\n"
              "Run `python3 tools/metrics.py --write-readme` and commit the result.", file=sys.stderr)
        return 1
    print("README.md metrics table matches tools/metrics.py --markdown")
    return 0


def readme_write(files) -> int:
    text = README.read_text()
    if BEGIN not in text or END not in text:
        print(f"README.md: add {BEGIN} and {END} around the metrics table first", file=sys.stderr)
        return 1
    block = BEGIN + "\n" + markdown_text(files) + END
    head, rest = text.split(BEGIN, 1)
    tail = rest.split(END, 1)[1]
    README.write_text(head + block + tail)
    print("wrote the metrics table into README.md")
    return 0


def budget_entries(files):
    return {f"{x['file']}::{x['key']}": {"lines": x["lines"], "cc": x["cc"]}
            for f in files for x in f["functions"] if over(x)}


def check(files) -> int:
    budget = json.loads(BUDGET.read_text()) if BUDGET.exists() else {"functions": {}}
    allowed = budget["functions"]
    now = budget_entries(files)
    bad, fixed = [], [k for k in allowed if k not in now]
    for k, v in now.items():
        a = allowed.get(k)
        if a is None:
            bad.append(f"NEW  {k}: {v['lines']} lines, cc {v['cc']} (limits {MAX_LINES} lines, cc {MAX_CC})")
        elif v["lines"] > max(a["lines"], MAX_LINES) or v["cc"] > max(a["cc"], MAX_CC):
            bad.append(f"GREW {k}: {a['lines']}->{v['lines']} lines, cc {a['cc']}->{v['cc']}")
    unknown = [f["file"] for f in files if f["tier"] is None]
    for u in unknown:
        bad.append(f"TIER {u}: header has no tier in tools/metrics.py TIERS")
    for b in bad:
        print(b)
    for k in fixed:
        print(f"note: {k} is now within limits; run --update-budget to drop it from the list")
    print(f"metrics check: {len(now)} over-limit functions on the budget list, "
          f"{len(bad)} problem(s)")
    return 1 if bad else 0


def main(argv) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--markdown", action="store_true")
    g.add_argument("--json", action="store_true")
    g.add_argument("--check", action="store_true")
    g.add_argument("--update-budget", action="store_true")
    g.add_argument("--check-readme", action="store_true")
    g.add_argument("--write-readme", action="store_true")
    ap.add_argument("--top", type=int, default=10)
    a = ap.parse_args(argv[1:])
    files = collect()
    if a.markdown:
        markdown(files)
    elif a.json:
        print(json.dumps({"limits": {"lines": MAX_LINES, "cc": MAX_CC},
                          "tiers": [t[0] for t in TIERS], "files": files}, indent=1))
    elif a.check:
        return check(files)
    elif a.check_readme:
        return readme_check(files)
    elif a.write_readme:
        return readme_write(files)
    elif a.update_budget:
        old = json.loads(BUDGET.read_text())["functions"] if BUDGET.exists() else None
        new = budget_entries(files)
        if old is not None and [k for k in new if k not in old]:
            print("refusing: new over-limit functions would be added; fix them first:")
            for k in new:
                if k not in old:
                    print("  ", k, new[k])
            return 1
        BUDGET.write_text(json.dumps({
            "comment": "Functions over the limits in tools/metrics.py. This list may only shrink.",
            "limits": {"lines": MAX_LINES, "cc": MAX_CC},
            "functions": dict(sorted(new.items()))}, indent=1) + "\n")
        print(f"wrote {BUDGET.relative_to(ROOT)}: {len(new)} entries")
    else:
        report(files, a.top)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
