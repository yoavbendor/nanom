# AI first-try benchmark

Most people who evaluate nanom will ask an AI assistant to write a parser or crafter for their
favourite format and look at what comes out. This directory measures that experience: ten small,
realistic tasks (five parse, five craft, one of them two-way), each with a self-checking test, and a
script that scores solutions.

| task | direction | what it exercises |
|---|---|---|
| `01_png_parse` | parse | length-prefixed chunks, CRC-32 over a sub-range |
| `02_dns_parse` | parse | header struct, label sequences, counts |
| `03_ipv4_parse` | parse | bit fields, header length, Internet checksum |
| `04_midi_parse` | parse | variable-length quantities (7-bit groups) |
| `05_csv_parse` | parse | text numbers, separators, line endings |
| `06_mqtt_craft` | craft | nested length prefixes, MQTT varint |
| `07_udp_craft` | craft | IPv4 + UDP with computed lengths and checksums (pseudo-header) |
| `08_png_craft` | craft | repeated chunks with a CRC trailer each |
| `09_bad_checksum_craft` | craft | deliberately wrong checksum (negative testing) |
| `10_sensor_two_way` | both | optional field, counted samples, CRC-16/MODBUS, round trip |

Each checker (`tasks/NN_*/check.cpp`) includes `solution.hpp`, compares the output with bytes built
by an independent reference in [check.hpp](check.hpp) (its own CRCs, no nanom), and checks error
cases. `reference/` holds one nanom solution per task, written from the docs alone; CI keeps them
passing, so the tasks are known to be solvable.

## Results

| run | docs | attempt 1 compiles | attempt 1 passes | solved | notes |
|---|---|:-:|:-:|:-:|---|
| baseline | phase 1 | 9/10 | 9/10 | 10/10 | [notes](runs/2026-12-08-baseline/NOTES.md) |
| final A | phases 1–6 | 10/10 | 10/10 | 10/10 | [notes](runs/2026-12-08-final-b/NOTES.md) |
| final B | + fixes from A | 10/10 | 10/10 | 10/10 | [notes](runs/2026-12-08-final-b/NOTES.md) |
| final C | + IPv4/UDP, record + CRC, CSV recipes | 8/10 | 8/10 | 10/10 after a library fix | [notes](runs/2026-12-08-final-c/NOTES.md) |
| Haiku baseline | before the review changes | 9/10 | 9/10 | 10/10 | [results](runs/2026-12-09-haiku-baseline/results.md) |
| Haiku after | + `parse`/`try_parse`, `with_crc` both ways, `put_record`, `finite_double`, `llms-mini.txt` | 10/10 | 10/10 | 10/10 | [notes](runs/2026-12-09-haiku-after/NOTES.md) |

One fresh agent per task, a mid-tier general-purpose coding model, no compiler for attempt 1. The
notes also score *idiom* (how much of each solution is nanom) and list what is still open. In
run C, both failures came from one library limitation (`NANOM_DESCRIBE` only worked at global
scope). It has been removed, and the same two files now pass unchanged.

## Running a model

1. Give a fresh assistant **only** `llms-full.txt` (or the public docs URL) and one task's
   `prompt.md`. Do not give it this directory or `reference/`.
2. Save its answer as `runs/<date>/<task>/attempt1.hpp`.
3. If it does not compile or pass, give it the compiler errors or the `FAIL` lines from the checker
   and save the next answer as `attempt2.hpp`; stop after 3 attempts.
4. Score:

```sh
python3 eval/run.py --solutions runs/<date> --markdown      # table for the README
python3 eval/run.py --solutions runs/<date> --json out.json # full results incl. first errors
```

The score per task: did attempt 1 compile, did attempt 1 pass, and which attempt first passed. Also
recorded: whether the solution used nanom at all (`uses_nanom`), and the warning count. Compiler:
`$CXX` or `g++-13`, `-std=c++23 -Wall -Wextra`.

The `idiom` column is a rough automatic guess at how much of a solution is nanom, taken from the
last attempt that passed (attempt 1 if none did). It counts nanom identifiers (`nm::`, `nc::`,
`nanom::`) and lines of hand byte handling (shifts, byte masks, `std::byte` casts; the regexes are
listed in `eval/run.py`), and reports one of `nanom`, `mixed`, `checksum-only` or `none`, with the
hand-byte line count in parentheses. It is a heuristic and can disagree with a reader: the hand
judgement in the run's `NOTES.md` stays the reference, and the summary line `checksum-only or none`
counts the same thing across a run.

## What to do with the results

The first compile error a model hits is the most useful data here: each one is either a missing
gotcha in [docs/GOTCHAS.md](../docs/GOTCHAS.md) / the skill file, a missing recipe, or an API that
should accept what the model wrote. Fix the cause, then re-run the same prompts.

`python3 eval/run.py` with no arguments checks the reference solutions (about 15 s).
