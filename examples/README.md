# Examples

Complete programs. Each one checks its own output and runs in CI (most as ctest `example_*`;
`parquet_meta` through the pyarrow differential test, `reflect26` in the C++26 job), so an API
change that breaks an example fails CI. Short answers to single problems are in
[Recipes](https://github.com/yoavbendor/nanom/blob/main/docs/RECIPES.md); examples are not counted
in the library's line counts.

## Two-way gallery

Each of these reads a format **and** writes it, and checks both against bytes made by an
independent tool (named at the top of each file): parsing the tool's bytes and writing the result
back gives the same bytes. They share [`golden.hpp`](https://github.com/yoavbendor/nanom/blob/main/examples/golden.hpp) (hex goldens and
`EXPECT`). Build and run one: `ctest --test-dir build -R example_png`.

| file | lines | format | shows | checked against |
|---|---:|---|---|---|
| [png.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/png.cpp) | 79 | PNG chunks | `many0`, CRC-32 in `verify`, `cut` so a bad CRC is an error, a described IHDR | Python zlib |
| [wav.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/wav.cpp) | 74 | WAV / RIFF | little-endian struct, computed `byte_rate`, `prefixed_with(put_le32)`, `padded_to(2)` | Python `wave` |
| [midi.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/midi.cpp) | 80 | Standard MIDI File | `vlq` / `put_vlq`, `alt` into a variant / `put_variant`, `length_value` | MIDI 1.0 spec table, mido |
| [mqtt.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/mqtt.cpp) | 85 | MQTT CONNECT, PUBLISH | flag bits (`bits` / `put_bits`), fields present only if a flag is set (`cond` / `when`), LEB128 remaining length | scapy |
| [ini.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/ini.cpp) | 76 | INI text | typed values: `dec` / `double_` / text, `put_dec` / `put_float` | Python `configparser` |
| [dns.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/dns.cpp) | 113 | DNS response | name compression: a hand-written parser that follows pointers, a writer with a suffix table | dnspython |
| [zip.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/zip.cpp) | 138 | ZIP (stored) | three `record_rules` records (signatures, sized names and data, both ways); reading from the end, seeking to offsets, CRC per file | Python `zipfile` |
| [fragment.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/fragment.cpp) | 81 | IPv4 fragments | a fragmenter (computed length and checksum per fragment) undone by `nanom_shark::defrag`; `strct_seg` across fragments | scapy `fragment()` |
| [someip_sd.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/someip_sd.cpp) | 79 | SOME/IP-SD | `nanom_shark`'s described structs written with `put_struct`, read back by its SD walker | scapy |
| [bad_packets.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/bad_packets.cpp) | 77 | IPv4 / UDP | `nm::keep<"field">()` gets exactly one field wrong; a reader whose errors point at that field | — |

DNS and ZIP are the longest. DNS name compression points at names written earlier, which no
declarative rule covers, so both its parser and its writer are hand-written. ZIP's offsets point
from one record to another across the file, so the reader seeks and the writer records offsets
by hand; within each record, `record_rules` does the lengths.

## Protocol and system programs

| file | direction | demonstrates |
|---|---|---|
| [ethernet.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/ethernet.cpp) | parse | Eth → VLAN → IPv4 → UDP → TLV: bit fields, protocol switches, `verify`, `context` errors, `soa` export |
| [elf.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/elf.cpp) | parse | magic tags, runtime big/little-endian selection, `cut()`, seeking to an absolute offset, `count()` |
| [fat16.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/fat16.cpp) | parse | zero-copy views, lsb0 attribute bits, misaligned `le<>` fields, fixed 32-byte records |
| [craft_frame.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/craft_frame.cpp) | **craft** + parse | Eth → VLAN → IPv4 → UDP → SOME/IP crafted with `nanom::craft`, computed lengths and checksums (UDP pseudo-header), checked against scapy; in-place patch via `overlay_mut` + RFC 1624 update |
| [layout_encode_e2e.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/layout_encode_e2e.cpp) | **encode** + decode | AUTOSAR PDUs: encode physical signals (Intel / Motorola, mux, update bit), E2E P05 / P01 protect + check, decode to nullable columns; checked against cantools + autosar-e2e |
| [layout_to_arrow.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/layout_to_arrow.cpp) | decode | a JSON-described raw file → Arrow columns, all fields or only the ones you pick, enums as dictionaries |
| [parquet_meta.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/parquet_meta.cpp) | decode | Parquet footer, page headers and offset index as JSON through the reflected Thrift model; checked against pyarrow |
| [reflect26.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/reflect26.cpp) | parse | C++26 (P2996) with zero registration: no `NANOM_DESCRIBE` anywhere |
| [nanotins_parity/](https://github.com/yoavbendor/nanom/tree/main/examples/nanotins_parity/) | parse | ports of the nanotins examples (pcap, pcapng → JSON, columns, bulk decode), byte-identical to upstream |
