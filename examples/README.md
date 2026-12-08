# Examples

Complete programs. Each one checks its output and runs in CI (most as ctest `example_*`;
`parquet_meta` through the pyarrow differential test, `reflect26` in the C++26 job), so an API
change that breaks an example fails CI. Short answers to single problems are in
[docs/RECIPES.md](../docs/RECIPES.md); examples are not counted in the library's line counts.

| file | direction | demonstrates |
|---|---|---|
| [ethernet.cpp](ethernet.cpp) | parse | Eth → VLAN → IPv4 → UDP → TLV: bit fields, protocol switches, `verify`, `context` errors, `soa` export |
| [elf.cpp](elf.cpp) | parse | magic tags, runtime big/little-endian selection, `cut()`, seeking to an absolute offset, `count()` |
| [fat16.cpp](fat16.cpp) | parse | zero-copy views, lsb0 attribute bits, misaligned `le<>` fields, fixed 32-byte records |
| [craft_frame.cpp](craft_frame.cpp) | **craft** + parse | Eth → VLAN → IPv4 → UDP → SOME/IP crafted with `nanom::craft`, computed lengths and checksums (UDP pseudo-header), checked against scapy; in-place patch via `overlay_mut` + RFC 1624 update |
| [layout_encode_e2e.cpp](layout_encode_e2e.cpp) | **encode** + decode | AUTOSAR PDUs: encode physical signals (Intel / Motorola, mux, update bit), E2E P05 / P01 protect + check, decode to nullable columns; checked against cantools + autosar-e2e |
| [layout_to_arrow.cpp](layout_to_arrow.cpp) | decode | a JSON-described raw file → Arrow columns, all fields or only the ones you pick, enums as dictionaries |
| [parquet_meta.cpp](parquet_meta.cpp) | decode | Parquet footer, page headers and offset index as JSON through the reflected Thrift model; checked against pyarrow |
| [reflect26.cpp](reflect26.cpp) | parse | C++26 (P2996) with zero registration: no `NANOM_DESCRIBE` anywhere |
| [nanotins_parity/](nanotins_parity/) | parse | ports of the nanotins examples (pcap, pcapng → JSON, columns, bulk decode), byte-identical to upstream |
