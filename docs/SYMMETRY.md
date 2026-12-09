# Read ↔ write symmetry

**What you can parse with nanom, you can write.** Every parser building block has a writer, every
struct you describe is written exactly as it is read, and every built-in format module is two-way,
except the few rows marked *read-only* below. This page is checked: `tools/check_symmetry.py` (a
ctest and a CI step) fails if a read header has no row here, or if a test named here does not exist.

## Building blocks

| read | write | proved by | status |
|---|---|---|---|
| `nanom/nom.hpp`: bytes, integers, floats, LEB128, zigzag, `vlq`, bit fields, text numbers, C strings | `put_*` in `craft.hpp` / `craft_values.hpp` ([cheat sheet](CHEATSHEET.md#crafting-counterparts)) | `nanom_craft_values_tests`, `nanom_craft_tests` | **two-way** |
| `nanom/nom.hpp`: `seq`, `pair`, `many0`, `count`, `length_data`, `length_count`, `alt`, `cond`, `verify` | `+`, `each`, `prefixed_with`, `each_counted`, `put_variant`, `when`; checks are the caller's | `nanom_craft_values_tests`, `recipes` | **two-way** |
| `nanom/reflect.hpp`: `strct<T>`, `overlay<T>`, bit fields, nested structs | `put_struct`, `to_bytes`, `emit`, `overlay_mut<T>` (`emit.hpp`) | `nanom_emit_tests`, `emit_fuzz`, `symmetry` | **two-way** |
| `nanom/nanom26.hpp`, `nanom/describe_macro.hpp`: the struct description itself | the same description drives both directions | `nanom_emit_tests` | **two-way** |
| `nanom/record.hpp`: magic, optional, length- and count-prefixed fields, tagged unions, terminators, offsets | `emit_record`, `record_size`, `nc::put_record` (a crafter); `present_if_flag` sets its flag bits on write | `nanom_extensions_tests`, `nanom_record_tests`, `recipes` | **two-way** |
| `nanom/checksum.hpp`: CRCs, Internet checksum; a CRC trailer read with `nm::with_crc` | the same functions; `nc::with_crc` writes the trailer; `computed<T>` fills fields, `nm::keep<"f">()` writes wrong ones on purpose | `nanom_checksum_tests`, `nanom_craft_values_tests` | **two-way** |
| `nanom/framing.hpp`: COBS, SLIP, HDLC | the encoders in the same header | `nanom_extensions_tests` | **two-way** |
| `nanom/testing.hpp` | round-trip property tests for described structs | `nanom_extensions_tests` | **two-way** |
| `nanom/nanom.hpp`, `nanom/prelude.hpp`, `nanom/generation.hpp` | infrastructure: the umbrella header, configuration, buffer lifetime tracking | | n/a |
| `nanom/dyn.hpp` | parsers composed at run time from data; a runtime-described layout that must be written is what `layout.hpp` is for (row below) | | n/a |
| `nanom/segmented.hpp` | input spread over several buffers; on the write side any `byte_sink` plays that role | | n/a |
| `nanom/schema.hpp`, `nanom/soa.hpp`, `nanom/arrow.hpp`, `nanom/bulk.hpp`, `nanom/debug.hpp` | views of *parsed* values (schemas, columns, Arrow export, bulk decode, dumps): outputs, not wire formats | | n/a |

## Data formats

| read | write | proved by | status |
|---|---|---|---|
| `nanom/tagged.hpp`, `nanom/formats/parquet_thrift.hpp`: Thrift compact, Parquet metadata | `tagged_encode.hpp` | `nanom_tagged_encode_tests`, `parquet_differential` | **two-way** |
| `nanom/protobuf.hpp`, `nanom/formats/lance_protobuf.hpp`, `nanom/formats/lance_encodings.hpp` | `protobuf_encode.hpp` | `nanom_protobuf_tests`, `protobuf_differential` | **two-way** |
| `nanom/columnar.hpp`, `nanom/fastlanes.hpp`: bit unpacking, RLE hybrid, deltas, byte stream split, FastLanes | `columnar_encode.hpp` | `nanom_columnar_encode_tests`, `columnar_encode_fuzz` | **two-way** |
| `nanom/values.hpp`, `nanom/formats/parquet_values.hpp`: levels, byte arrays, dictionaries | `columnar_encode.hpp` (levels, deltas, dictionaries); PLAIN byte arrays with `each(put_le32(len) + put_lit(s))`. INT96 timestamps (a deprecated Parquet type) are read-only. | `nanom_columnar_encode_tests`, `symmetry` | **two-way** |
| `nanom/fsst.hpp` | `fsst_encode.hpp` | `nanom_fsst_tests` | **two-way** |
| `nanom/codec.hpp`: Snappy, LZ4 block | decompressors only: nanom does not ship compressors (use the reference libraries) | `codec_differential` | read-only |
| `nanom/layout.hpp`, `nanom/layout/*.hpp`: JSON-described layouts, AUTOSAR signals, E2E | `plan.encode`, `plan.set`, `plan.set_raw`; E2E `protector` | `nanom_layout_tests`, `nanom_layout_autosar_tests`, `layout_autosar_oracle` | **two-way** |

## Packets (`nanom_shark`)

| read | write | proved by | status |
|---|---|---|---|
| `nanom_shark/protocols.hpp`: Ethernet, 802.1Q, IPv4, IPv6 + extension headers, UDP, TCP | `put_struct` / `framed_by` with `computed<T>` for lengths and checksums ([example](https://github.com/yoavbendor/nanom/blob/main/examples/craft_frame.cpp)) | `symmetry`, `example_craft_frame` | **two-way** |
| `nanom_shark/pcap.hpp`: pcap and pcapng | `nanom_shark/pcap_write.hpp`: `write_pcap_header` / `write_pcap_packet`, `write_pcapng_header` / `_interface` / `_packet`, either byte order | `symmetry`, `nanom_shark_writers_tests` (scapy golden, read back) | **two-way** |
| `nanom_shark/someip.hpp`: SOME/IP header, SD entries and options | header, SD entries and TLV tags with `put_struct`, entry and option arrays with `prefixed_with` ([example](https://github.com/yoavbendor/nanom/blob/main/examples/someip_sd.cpp)); `nanom_shark/someip_write.hpp`: the `sd_message` builder (offer/find, subscribe, IPv4/IPv6 endpoints) | `symmetry`, `example_someip_sd`, `nanom_shark_writers_tests` | **two-way** |
| `nanom_shark/gptp.hpp`, `nanom_shark/lldp.hpp` | `nanom_shark/gptp_write.hpp`: Sync, Follow_Up (with the 802.1AS TLV), Pdelay_Req / _Resp / _Resp_Follow_Up; `nanom_shark/lldp_write.hpp`: the `lldpdu` builder | `nanom_shark_writers_tests` (decoded by the decode pass) | **two-way** |
| `nanom_shark/defrag.hpp`: IPv4 / IPv6 reassembly | `nanom_shark/fragment.hpp`: `fragment::ipv4` (byte-identical to scapy) and `fragment::ipv6`; the same in 15 lines as an [example](https://github.com/yoavbendor/nanom/blob/main/examples/fragment.cpp) | `nanom_shark_writers_tests`, `example_fragment` | **two-way** |
| `nanom_shark/nanom_shark.hpp`, `nanom_shark/protocol.hpp`, `nanom_shark/core_protocols.hpp`, `nanom_shark/l2l3_nodes.hpp`, `nanom_shark/l4_dispatch.hpp`, `nanom_shark/decode_pass.hpp`, `nanom_shark/decode_options.hpp`, `nanom_shark/packet_visitor.hpp`, `nanom_shark/streaming.hpp` | decode plumbing: dispatch, visitors, streaming sessions | | n/a |
| `nanom_shark/json_tree.hpp`, `nanom_shark/*_rows.hpp`, `nanom_shark/node_row.hpp`, `nanom_shark/packet_row.hpp`, `nanom_shark/soa_columns.hpp`, `nanom_shark/avro_dump.hpp`, `nanom_shark/avro_ocf.hpp` | outputs of decoded packets (JSON, tables, Avro files): written, not parsed | | n/a |

The planned writers are tracked in [Crafting](CRAFTING.md#read-only-today-planned). Until then,
any of those protocols can be written with the building blocks above, as
[`examples/craft_frame.cpp`](https://github.com/yoavbendor/nanom/blob/main/examples/craft_frame.cpp)
does for a SOME/IP frame.
