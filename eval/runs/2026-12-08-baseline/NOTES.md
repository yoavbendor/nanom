# Baseline run, 2026-12-08

**Setup.** One fresh agent per task, a mid-tier general-purpose coding model, with a copy of the
repository *without* `eval/` and `.git` (what an evaluator who clones nanom has), the task's
`prompt.md`, and no compiler: attempt 1 is written from the docs alone. Compiler errors or `FAIL`
lines were then sent back for the next attempt (protocol in [../../README.md](../../README.md)).
The docs were those of commit 90c6377 (phase 1 of the docs plan).

**Score: attempt 1 compiled 9/10, passed 9/10; all 10 solved by attempt 2.** Table:
[results.md](results.md); full output: [results.json](results.json).

| task | attempt 1 | nanom used for |
|---|---|---|
| 01 PNG parse | compile error | `take`, `be_u32`, `crc32`, hand-written loop |
| 02 DNS parse | pass | `seq`, `count`, `flat_map`, custom label parser |
| 03 IPv4 parse | pass | described struct with `ubits`/`be`, `strct`, `inet::checksum` |
| 04 MIDI parse | pass | custom VLQ parser, `many0`, `all_consuming` |
| 05 CSV parse | pass | `separated_list1`, `double_`, `chr`, `all_consuming` |
| 06 MQTT craft | pass | `prefixed_with(put_be16)` / `prefixed_with(put_uleb128)` |
| 07 UDP craft | pass | `put_*` + hand-computed `inet` checksums |
| 08 PNG craft | pass | `each`, `put_*`, streaming `crc32` |
| 09 bad checksum | pass | `computed<T>` + `framed_by` (copied from `examples/craft_frame.cpp`), byte patch |
| 10 sensor two-way | pass | `put_*` crafters; decoding as a chain of `tag`, `u8`, `be_*` calls with `if`s |

## What the agents tripped on, and what changed

| finding | source | fix |
|---|---|---|
| `nm::bytes[i]` is `std::uint8_t`, assumed `std::byte` (the only compile error) | 01 | GOTCHAS + SKILL; use `tag(...)` for signatures |
| "no doc shows how to write a custom parser" (it was only in EXTENDING) | 02, 04 | RECIPES "Your own parser" section + SKILL line |
| unsure `crc32` is the PNG/zlib CRC; streaming `update()` only in a header comment | 01, 08 | GOTCHAS "Checksums" + RECIPES + SKILL |
| unsure `inet::checksum` of a valid header is 0 | 03 | GOTCHAS + SKILL |
| `nm` / `nc` aliases never stated as the convention | 07, 08 | GOTCHAS names table |
| big-endian varint (MIDI VLQ) has no primitive | 04 | done in phase 3: `nm::vlq<T>()` / `nc::put_vlq` (GOTCHAS: `vlq` is not `uleb128`) |
| `record_rules` can't say "present if bit 0 of flags" + CRC over a span | 10 | phase 5 (record_rules depth) |
| `put_u8`/`put_be16` force casts; `put_bytes` of `std::array<uint8_t,N>` unclear | 07, 10 | checked puts done in phase 3 (out-of-range is an `encode_error`; negatives are two's complement) |
| `to_vector` returns `expected`: everyone wrote `*` or a fallback | 06–10 | consider `to_vector_or_throw` / docs |

**Reading the score.** Passing is high, but several solutions use nanom lightly (hand-written loops
in 01 and 02, hand-computed checksums in 07). The next run should also score idiom: e.g. no
hand-written cursor loops when a combinator exists.
