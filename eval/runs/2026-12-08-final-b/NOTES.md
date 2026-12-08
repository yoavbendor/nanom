# Final runs (phase 7), 2026-12-08

Same protocol as the [baseline](../2026-12-08-baseline/NOTES.md): one fresh agent per task (the
same mid-tier general-purpose coding model), a copy of the repository without `eval/` and `.git`,
the task's `prompt.md`, and no compiler. Attempt 1 is written from the docs alone.

- **Run A** ([../2026-12-08-final-a](../2026-12-08-final-a/)) used the docs at the end of phases 1–6.
- **Run B** (this directory) was made after the doc fixes that run A pointed to (below).

## Score

| run | docs | attempt 1 compiles | attempt 1 passes | solved |
|---|---|:-:|:-:|:-:|
| baseline | phase 1 | 9/10 | 9/10 | 10/10 (one at attempt 2) |
| final A | phases 1–6 | **10/10** | **10/10** | 10/10 |
| final B | + run A fixes | **10/10** | **10/10** | 10/10 |

Tables: [A](../2026-12-08-final-a/results.md), [B](results.md).

## Idiom: how much of the solution is nanom

Passing was already high, so these runs also looked at *how* the agents solved the tasks. A
solution that only calls a CRC from nanom and hand-codes the rest still passes, but it doesn't show
that the library is easy to pick up.

| task | final A | final B |
|---|---|---|
| 01 PNG parse | hand loop + `crc32` | **chunk-stream recipe**: `flat_map`, `verify`, `many0`, `all_consuming` |
| 02 DNS parse | custom parser on `nm::input` | described header + `strct`, `count`, custom label parser |
| 03 IPv4 parse | hand fields + `inet::verify` | same |
| 04 MIDI parse | `vlq`, `take`, `many0`, `all_consuming` | `vlq`, `take`, a loop |
| 05 CSV parse | `double_` + hand splitting | same |
| 06 MQTT craft | `prefixed_with(put_be16/put_uleb128)` | same |
| 07 UDP craft | hand bytes + `inet::udp_checksum` | same |
| 08 PNG craft | hand bytes + `crc32` | **`put_*`, `each`, `to_vector`** (from `examples/png.cpp`) |
| 09 bad checksum | hand bytes + `inet` | same |
| 10 sensor two-way | hand bytes + `crc16_modbus` | same |

Solutions that use nanom only for a checksum went from 6 of 10 (run A) to 4 of 10 (run B). The
agents gave the same reason each time: *"I couldn't compile, so I picked the lowest-risk code"*.
Where a recipe or example matched the task closely, they copied it (PNG, MQTT, DNS); where none
did, they wrote plain C++.

## Fixes made after run A

| finding (run A) | fix |
|---|---|
| no recipe for "chunks with a CRC each" (PNG); agents fell back to loops | RECIPES "Chunk stream" (compiled in `tests/recipes.cpp`), SKILL idiom table |
| the skill pointed at URLs only; agents with a checkout did not find `docs/RECIPES.md` | SKILL: local paths, and a "pick the idiom" table that says the recipes are CI-compiled |
| `inet::verify`, `udp_checksum`, `pseudo_header_v4` and the `crc16_modbus::compute` call shape were in headers only | SKILL checksum line, GOTCHAS "Checksums" |
| checksums are not in `nanom.hpp` | SKILL + GOTCHAS |
| `vlq<T>` missing from the skill's API list | SKILL |
| `double_` accepts `inf`/`nan`, rejects a leading `+` (checked) | SKILL + GOTCHAS |

## Still open (from run B)

- **IPv4 with options, UDP over IPv4, the bad-checksum frame:** these are the most common network
  tasks, and there is no RECIPES entry that shows a described IPv4 header with `computed<T>`
  (length + checksum) and `keep<"csum">` for the broken copy. `examples/craft_frame.cpp` has the
  pieces, but no agent connected them.
- **Sensor frame:** `record_rules` covers it (magic, `present_if` on a flag bit, `counted_by`), but
  a CRC over a range of a record is not expressible as a rule, and no recipe shows the
  "record + CRC trailer" combination.
- **CSV:** the Text recipe is key=value; a row/field CSV recipe would be copied.
- Two agents asked whether `nm` is a real namespace (it is the conventional alias
  `namespace nm = nanom;`); GOTCHAS says so under Names, but the skill's "Minimal shape" is the only
  place most agents look.
- One agent believed multi-part `inet::checksum` misaligns odd-length parts. It does not (`sum`
  carries the odd byte), and the header says "any lengths".
