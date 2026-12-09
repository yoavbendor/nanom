# Haiku re-run after the Gemini-review changes (2026-12-09)

Same protocol as [the Haiku baseline](../2026-12-09-haiku-baseline/results.md): one fresh agent per
task on the newest Haiku model, a copy of the repository without `eval/` and `.git`, the same prompt
word for word, no compiler for attempt 1. One difference: the copy also held the generated
`llms-mini.txt` that README and `llms.txt` now point to (it is a concatenation of existing docs, so it
adds no new content).

| | baseline | after |
|---|:-:|:-:|
| attempt 1 compiles | 9/10 | 10/10 |
| attempt 1 passes | 9/10 | 10/10 |
| solved | 10/10 (DNS at attempt 2) | 10/10 |
| idiom `checksum-only` or `none` (run.py) | 1/10 (08) | 0/10 |
| idiom `mixed` | 1/10 (04) | 0/10 |
| total lines of the 10 solutions | 677 | 619 |

What the new API and docs changed, by task:

- **05 csv**: `nm::finite_double` in place of `verify(double_, isfinite)`.
- **04 midi**, **10 sensor**: `nm::try_parse` for "whole buffer or nothing" instead of
  `all_consuming(p)(nm::from(...))` plus a check of the rest.
- **10 sensor**: the new record path end to end: `present_if_flag<"timestamp","flags">(0x01)`,
  `nm::with_crc<nm::crc16_modbus>(parse_record<...>, le_u16)` and
  `nc::put_record(w, big) | nc::with_crc<nm::crc16_modbus>(nc::put_le16)`. 105 lines in the baseline,
  91 now, no hand byte handling.
- **03 ipv4**: no `std::as_bytes(std::span(...))` / `.first(n)` ceremony this time (`nm::bytes` passed
  straight to `nm::inet::verify`).
- **08 png craft**: was `checksum-only` (7 hand byte lines). Now every byte is written by `nc::put_*`,
  but the CRC is still computed explicitly (`nm::crc32{}.update(type).update(data).value()`) and put
  with `put_be32` instead of `nc::with_crc`. PNG's CRC covers type and data but not the length, so the
  idiomatic form is `nc::put_be32(len) + ((nc::put_lit(type) + nc::put_bytes(data)) |
  nc::with_crc<nm::crc32>(nc::put_be32))`. Fixed after this run: the "Chunk stream" recipe (which this
  solution copied) computed the CRC by hand; it, `examples/png.cpp`, the reference solution and a
  SKILL.md row now use `with_crc` on both sides.
- **02 dns**: compiled first time (baseline needed attempt 2). It still hand-writes the label loop as
  a lambda; no single combinator covers "length-prefixed labels until a zero byte".

Agent behaviour: one agent (07) made a stray call to an unrelated session tool; it was denied and
did not affect its answer.
