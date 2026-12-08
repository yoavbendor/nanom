# Final run C, 2026-12-08

Same protocol as runs [A and B](../2026-12-08-final-b/NOTES.md): one fresh agent per task, the
same mid-tier coding model, a copy of the repository without `eval/` and `.git`, no compiler for
attempt 1. The docs now include three more recipes: IPv4 and UDP, a record with a CRC trailer,
and CSV rows. These are the three gaps run B left open.

The agents were cut off by a usage limit partway through and were resumed from where they
stopped. Most then finished in one to three tool calls, so they may have read less than an
uninterrupted agent would.

## Score

| | attempt 1 compiles | attempt 1 passes |
|---|:-:|:-:|
| as run (docs and headers of commit 3a3b8c2) | 8/10 | 8/10 |
| the same files, unchanged, after the library fix below | **10/10** | **10/10** |

Tables: [as run](results.md), [after the fix](results_after_fix.md).

## Both failures had one cause, and it was the library's

`02_dns_parse` and `07_udp_craft` were the most idiomatic solutions of any run. DNS used described
headers with `strct`, `flat_map` and `count`. UDP copied the IPv4/UDP recipe's described headers,
`computed<T>`, `framed_by` and the pseudo-header context. Both put their structs, and the
`NANOM_DESCRIBE` lines, **inside a namespace**, which is normal practice in a header. The macro
used to specialize `nanom::describe<T>`, and that is only legal at global scope:

    error: declaration of 'struct nanom::describe<dns_detail::dns_hdr>' in namespace 'dns_detail'
           which does not enclose 'nanom'

The docs said "global scope" in four places, but that rule is easy to miss and costly to obey, so
the library now drops it. `NANOM_DESCRIBE` declares two constexpr functions that
`nanom::describe<T>` finds by argument-dependent lookup. It now works in the struct's own
namespace as well as at global scope, and existing code and hand-written specializations are
unchanged ([ADVANCED_CPP: ADL registration](../../../docs/ADVANCED_CPP.md#adl-registration)).
Both solutions then compile and pass without any edit.

## Idiom

| task | run B | run C |
|---|---|---|
| 01 PNG parse | chunk-stream recipe | chunk-stream recipe |
| 02 DNS parse | described header + `strct`, custom labels | described headers, `flat_map`, `count`, custom labels |
| 03 IPv4 parse | hand fields + `inet::verify` | **described header + `strct`, `take`, `inet::verify`** (IPv4 recipe) |
| 04 MIDI parse | `vlq`, `take`, loop | `vlq`, `take`, loop |
| 05 CSV parse | `double_` + hand splitting | hand-written, no nanom (did not find the CSV recipe) |
| 06 MQTT craft | `prefixed_with` | `prefixed_with` |
| 07 UDP craft | hand bytes + `inet` | **described headers, `computed<T>`, `framed_by`, pseudo-header context** (IPv4/UDP recipe) |
| 08 PNG craft | `put_*`, `each` | hand bytes + `crc32` |
| 09 bad checksum | hand bytes + `inet` | hand bytes + `inet` |
| 10 sensor two-way | hand bytes + `crc16_modbus` | **`put_*`, `when`, `each_counted`; parse with `tag`, `be_*`** |

Solutions that use nanom for no more than a checksum: run A 6, run B 4, run C 3. The new IPv4/UDP
recipe was copied twice (03, 07). The record + CRC and CSV recipes were not used: the sensor agent
chose crafters and a hand-written decoder, and the CSV agent wrote plain `from_chars`.
