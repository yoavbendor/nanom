# Header map

Every header, what it holds and what it depends on. The README groups them into five layers;
`python3 tools/metrics.py` prints the size of each.


`#include <nanom/nanom.hpp>` pulls in everything (that umbrella is all any consumer needs). But the
code lives in layered headers, so the file structure itself is the map — pure nom parallel, then the
reflection add-on, then the data-tooling extras:

| header | what | depends on |
|---|---|---|
| `nanom/nom.hpp` | **the rust-nom parallel** — `input`/`result`/`Parser`, every combinator (tag/take/alt/many0/preceded/…), binary numbers (`be_u16`…), variable-length integers (`uleb128`/`sleb128`/`zigzag_varint`), hostile-count guards (`count_fits`), little-endian arrays (`le_array<T>`), text numbers (`dec`/`hex`/`float`), bit-level parsing. **Include this alone for the parser-only subset.** | — (self-contained) |
| `nanom/reflect.hpp` | struct reflection: `fixed_string`, wire types (`be<>`/`ubits<>`), the `describe<T>` seam, `strct<T>()`, `footer<T>()` (trailers), `overlay<T>()`/`view<T>` | `nom.hpp` |
| `nanom/schema.hpp` | *extra* — `schema_of<T>()`, Arrow format strings, `avro_schema`, `to_json`/`csv_row` | `reflect.hpp` |
| `nanom/soa.hpp` | *extra* — `soa<T>` columnar (SoA) chunked storage (`push`, `push_wire`, `push_wire_batch`) | `schema.hpp` |
| `nanom/arrow.hpp` | *extra* — zero-copy Arrow C Data Interface & `ArrowArrayStream` export for `soa<T>` (nanoarrow / Polars / Lance, zero deps) ([docs](EXTENSIONS.md#1-zero-copy-arrow-c-data--stream-export-nanomarrowhpp)) | `soa.hpp` |
| `nanom/bulk.hpp` | *extra, opt-in* — data-parallel (GPU-ready) SoA scatter | `soa.hpp` |
| `nanom/dyn.hpp` | *extra* — **parsers composed at run time**: the type-erased `nm::dyn<T>` (cheap non-atomic copies, one indirect call), `alt`/`seq`/`seq_fold` over runtime lists, `length_fold`, `dispatch` on a parsed key, `recursive` ([docs](RUNTIME_COMPOSE.md)) | `nom.hpp` |
| `nanom/segmented.hpp` | *extra* — zero-copy parsing across disjoint spans (`seg_input`, `strct_seg<T>()` for reassembled IP fragments / scatter-gather I/O) | `reflect.hpp` |
| `nanom/layout.hpp` | *extra* — runtime JSONL binary layouts & AUTOSAR I-PDU signals (Intel/Motorola bit packing, scaling, mux, update bits, encode/decode, Arrow C Data export) + `layout/e2e.hpp` (AUTOSAR E2E P01–P22) ([guide](LAYOUT_GUIDE.md), [ref](LAYOUT.md)) | `nom.hpp`, `checksum.hpp` |
| `nanom/tagged.hpp` | *extra* — reflected **tagged messages**: `field<Id, T>` members, the Thrift compact decoder, lazy `list<>`/`lazy<>` views ([docs](TAGGED.md)). Read-only. | `reflect.hpp` |
| `nanom/protobuf.hpp` | *extra* — **protobuf** (proto3 wire format) for the same `field<Id, T>` structs: `protobuf<M>()`, `pb_sint<>` / `pb_fixed<>`, packed and unpacked repeated, open enums, maps as entry vectors ([docs](PROTOBUF.md)). Read-only. | `tagged.hpp` |
| `nanom/columnar_encode.hpp` | *extra, write side* — columnar page encoders, each the inverse of a decoder: `pack_bits`, RLE / bit-packed hybrid (values, levels, straight from a bitmap), DELTA_BINARY_PACKED, BYTE_STREAM_SPLIT, DELTA_LENGTH / DELTA_BYTE_ARRAY, dictionary builders, Parquet-ordered statistics, FastLanes blocks ([docs](COLUMNAR.md#encoders)) | `values.hpp` |
| `nanom/emit.hpp` | *extra, write side* — write fixed-layout described structs: `to_bytes` (constexpr), `emit`, `emit_frame` (header + payload into a sink), `overlay_mut<T>` / `mut_view` in-place patching, binrw-style computed fields (`calc<"len">`, `checksum<"csum">`) and `verify_computed` ([plan](WRITERS.md)) | `reflect.hpp`, `sink.hpp` |
| `nanom/craft.hpp` | *extra, write side* — composable binary crafters (`nanom::craft`: `put_*`, `framed_by`, `prefixed_with`, `padded_to`, `each`, `when`, `+` / `|` operators) with zero-temp-vector back-patching into `span_sink` / `vector_sink` ([example](https://github.com/yoavbendor/nanom/blob/main/examples/craft_frame.cpp), [perf](PERF_NETWORK.md)) | `emit.hpp` |
| `nanom/craft_values.hpp` | *extra, write side, included by `craft.hpp`* — the remaining leaf writers, one per value parser: `put_be_f32`…`put_le_f64`, `put_sleb128`, `put_zigzag`, `put_vlq`, `put_bits<W...>` / `put_bits_lsb0`, `put_dec`, `put_hex`, `put_float`, `put_cstr`, `each_counted`, `put_variant` ([symmetry](SYMMETRY.md)) | `craft.hpp` |
| `nanom/record.hpp` | *extra, write + read* — declarative two-way variable-length & conditional structs (`record_rules<T>`: `magic`, `sized_by`, `counted_by`, `present_if`, `variant_on`, `until`, `offset_of`, `parse_record`, `emit_record`) ([docs](EXTENSIONS.md#2-declarative-variable-length--conditional-structs-nanomrecordhpp)) | `reflect.hpp`, `emit.hpp` |
| `nanom/framing.hpp` | *extra* — serial byte-stuffing for UART/RS-485/SPI: COBS, SLIP (RFC 1055), and HDLC encode/decode + streaming `*_frame()` parsers ([docs](EXTENSIONS.md#5-custom-crcs-nanomchecksumhpp--serial-framing-nanomframinghpp)) | `nom.hpp`, `sink.hpp` |
| `nanom/checksum.hpp` | *extra, standalone* — the Internet checksum (RFC 1071/1624), the AUTOSAR CRC set, industrial presets (`crc8_maxim`, `crc16_modbus`, `crc16_xmodem`, `crc32c`), and `crc_custom<...>` as compile-time slicing-by-8 tables. All `constexpr` ([perf](PERF_NETWORK.md)) | — (std only) |
| `nanom/testing.hpp` | *extra, test side* — reflection-driven `random_value<T>` and `check_roundtrip<T>` property testing (emit/parse/overlay parity, sink bounds, streaming truncations) ([docs](EXTENSIONS.md#4-reflection-driven-round-trip-property-testing-nanomtestinghpp)) | `reflect.hpp`, `emit.hpp` |
| `nanom/debug.hpp` | *extra, debug side* — Wireshark-style `explain<T>(wire)` breakdown + dynamic `traced()` and zero-overhead `trace()` combinator debugger ([docs](EXTENSIONS.md#7-wire-inspector--zero-overhead-combinator-tracing-nanomdebughpp)) | `reflect.hpp` |
| `nanom/sink.hpp` | *write side* — byte sinks (`vector_sink`, `span_sink`, `counting_sink`, any `put()`) and `encode_error`, shared by the encoders | `prelude.hpp` |
| `nanom/tagged_encode.hpp` | *extra, write side* — Thrift compact encoding of the same structs into byte sinks (vector, fixed span, counter, stream), with i32 and sink-overflow checks ([docs](TAGGED.md#writing), [plan](WRITERS.md)) | `tagged.hpp` |
| `nanom/protobuf_encode.hpp` | *extra, write side* — canonical proto3 encoding into byte sinks: `protobuf_encode(m, sink)`, `protobuf_size(m)`, linear in the message size whatever the nesting ([docs](PROTOBUF.md)) | `protobuf.hpp`, `sink.hpp` |
| `nanom/columnar.hpp`, `nanom/codec.hpp` | *extra* — page decode kernels (width-specialized bit unpacking, RLE/bit-packed hybrid, DELTA_BINARY_PACKED, BYTE_STREAM_SPLIT) and dependency-free Snappy / LZ4-block decompression ([docs](COLUMNAR.md)) | `nom.hpp` |
| `nanom/fastlanes.hpp` | *extra* — FastLanes 1024-value block unpacking, Lance's bit packing ([docs](COLUMNAR.md)) | — |
| `nanom/fsst.hpp`, `nanom/fsst_encode.hpp` | *extra* — FSST string decompression; training, compression and table serialization on the write side (Lance's table format) ([docs](COLUMNAR.md)) | `codec.hpp` |
| `nanom/values.hpp` | *extra* — value kernels for columnar readers: bitmaps, Dremel levels and record assembly, null spreading, byte arrays (length-prefixed, DELTA_LENGTH / DELTA_BYTE_ARRAY) into offsets + data, dictionary gathers, UTF-8 validation, decimal widening ([docs](COLUMNAR.md)) | `columnar.hpp` |
| `nanom/formats/parquet_thrift.hpp` | *format model, opt-in* — Parquet footer / page headers / page index as reflected structs + `read_file_metadata` | `tagged.hpp` |
| `nanom/formats/lance_protobuf.hpp` | *format model, opt-in* — Lance manifests, schemas, data files, deletion files and column metadata as reflected protobuf messages ([docs](PROTOBUF.md#lance-model)) | `protobuf.hpp` |
| `nanom/formats/lance_encodings.hpp` | *format model, opt-in* — Lance page encodings: the 2.1+ PageLayout / CompressiveEncoding tree and the 2.0 ArrayEncoding tree, children as `pb_lazy` (decoded on demand, no allocation) ([docs](PROTOBUF.md#lance-model)) | `protobuf.hpp` |
| `nanom/formats/parquet_values.hpp` | *format, opt-in* — Parquet-only value layouts: INT96 timestamps, dictionary-index framing | `values.hpp` |
| `nanom_shark/nanom_shark.hpp` | *protocol suite* — PCAP/PCAPNG reader, L2–L4 walk, IPv4/IPv6 defrag, SOME/IP (+ SD), gPTP, LLDP → SoA tables & streaming session ([docs](NANO_SHARK.md), [perf](PERF_NETWORK.md)) | `nanom.hpp`, `segmented.hpp` |
| `nanom_shark/pcap_write.hpp` | *write* — pcap and pcapng files, either byte order, straight into a sink | `craft.hpp`, `pcap.hpp` |
| `nanom_shark/fragment.hpp` | *write* — IPv4 and IPv6 fragmentation (the other half of defrag) | `craft.hpp`, `checksum.hpp`, `protocols.hpp` |
| `nanom_shark/someip_write.hpp` | *write* — SOME/IP-SD `sd_message` builder: entries, endpoint options, lengths | `craft.hpp`, `someip.hpp` |
| `nanom_shark/gptp_write.hpp` | *write* — gPTP Sync, Follow_Up, Pdelay messages | `craft.hpp`, `gptp_rows.hpp` |
| `nanom_shark/lldp_write.hpp` | *write* — LLDP `lldpdu` builder | `craft.hpp`, `lldp.hpp` |
| `nanom/nanom26.hpp`, `nanom/describe_macro.hpp` | the two `describe<T>` providers (C++26 reflection / `NANOM_DESCRIBE` macro), included by `reflect.hpp` | — |
| `nanom/prelude.hpp` | shared config: std includes, `NANOM_HD`, feature probes | — |
