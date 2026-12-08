# Crafting: writing binary formats

nanom writes what it reads. The struct that describes a header for parsing also writes it, and every
writer is checked against the matching reader in the test suite. Writing lives in separate headers
(`craft.hpp`, `emit.hpp`, `record.hpp`, the `*_encode.hpp` files), so a program that only parses never
compiles them.

```cpp
#include <nanom/craft.hpp>       // composing frames (pulls in emit.hpp and sink.hpp)
#include <nanom/record.hpp>      // variable-length records, both ways
#include <nanom/checksum.hpp>    // CRCs, Internet checksum
namespace nc = nanom::craft;
```

## Five ways to write, from simplest to most flexible

| you have | use | recipe |
|---|---|---|
| one fixed-layout struct | `nc::put_struct(v)`, `nm::to_bytes(v)`, `nm::emit(v, span)` | [Describe once](RECIPES.md#describe-once-parse-and-craft) |
| headers with length / checksum fields | `nm::computed<T>` + `body \| nc::framed_by(hdr)`; read side `nm::verify_computed<T>` | [Computed fields](RECIPES.md#computed-length-and-checksum) |
| a sequence of pieces | `nc::put_u8 / put_be16 … / put_uleb128 / put_bytes / put_lit / put_pad`, joined with `+`, `nc::each(range, fn)`, `nc::when(cond, c)`, `\| nc::prefixed_with(len)`, `\| nc::padded_to(n)` | [TLV](RECIPES.md#tlv-lists), [Varints](RECIPES.md#varints) |
| magic, optional parts, length- or count-prefixed fields | `nm::record_rules<T>` + `nm::emit_record(v, sink)` (and `nm::parse_record<T>()`) | [Records](RECIPES.md#variable-length-records) |
| an existing buffer to change | `nm::overlay_mut<T>(span)->set<"field">(v)`, `->recompute(ctx)`, RFC 1624 `inet::update16` | [Bad packets](RECIPES.md#bad-packets-for-negative-tests) |

Every writer goes into a **sink**: `nm::vector_sink` (grows), `nm::span_sink` (fixed buffer; overflow is
an error, never a write past the end), `nm::counting_sink` (exact size, nothing stored), or
[your own](EXTENDING.md#4-a-sink). Crafters also have `nc::size_of(c)` (exact size, no writing) and
`nc::to_vector(c)`. Writing never truncates silently: a value that does not fit its field, or a full
sink, is an `encode_error` that names the struct and the field.

## A real frame, inside out

From [examples/craft_frame.cpp](https://github.com/yoavbendor/nanom/blob/main/examples/craft_frame.cpp),
which compares the result byte-for-byte with scapy. Each `framed_by` reserves its header, writes the
body, then fills in the header's computed fields (IPv4 total length and checksum, UDP length and the
checksum over the RFC 768 pseudo-header, SOME/IP length) with the body in view:

<!-- snippet: examples/craft_frame.cpp#frame_chain -->
```cpp
// 2. craft inside-out: each framed_by() reserves its header, writes the body, then back-patches
//    the header with the body as its context payload (lengths, checksums) -----------------------
auto frame = nc::put_bytes(bspan(payload))  //
             | nc::framed_by(sip)           //
             | nc::framed_by(udp, udp_v4_ctx{{}, src_ip, dst_ip}) | nc::framed_by(ip) | nc::framed_by(vlan) |
             nc::framed_by(eth);
auto size = nc::size_of(frame);
CHECK(size && *size == kPayload + payload.size());  // exact size without writing

std::array<std::byte, 128> buf{};
nm::span_sink sink{buf};  // fixed buffer: overflow is an error, never a write past the end
auto n = nc::write(frame, sink);
CHECK(n && *n == 71 && sink.used == 71);
const std::span<std::byte> wire = sink.written();
```

## What is two-way today

| read | write |
|---|---|
| `strct<T>()`, `overlay<T>()` | `put_struct`, `to_bytes`, `emit`, `emit_frame`, `overlay_mut<T>` |
| combinators (`u8`, `be_u16`…, `uleb128`, `tag`, `take`, `length_data`, `many0`…) | crafters (`put_u8`, `put_be16`…, `put_uleb128`, `put_lit`, `put_bytes`, `prefixed_with`, `each`…); see the [cheat sheet](CHEATSHEET.md#crafting-counterparts) |
| `be_i16`…, `be_f32`/`le_f64`, `sleb128`, `zigzag_varint`, `vlq` | `put_be16(-2)` (signed values in range), `put_be_f32`…`put_le_f64`, `put_sleb128`, `put_zigzag`, `put_vlq` |
| `bits(bseq(take_bits(3), …))`, msb0 / lsb0 | `put_bits<3, 1, 12>(a, b, c)`, `put_bits_lsb0<…>` |
| `dec<T>()`, `hex<T>()`, `double_`; C strings | `put_dec`, `put_hex(v, digits)`, `put_float`; `put_cstr` |
| `length_count(u8, p)`; `alt` into a `std::variant` | `each_counted(put_u8, items, fn)`; `put_variant(v, fn)` |
| `parse_record<T>()` | `emit_record`, `record_size` |
| `verify_computed<T>()` | `computed<T>` (`calc<"f">`, `checksum<"f">`); `nm::keep<"f">()` writes a chosen wrong value |
| Thrift compact `thrift_compact<M>()` | `thrift_compact_encode`, `thrift_compact_size` ([Tagged](TAGGED.md#writing)) |
| protobuf `protobuf<M>()` | `protobuf_encode`, `protobuf_size` ([Protobuf](PROTOBUF.md)) |
| columnar page decoders | `rle_hybrid_encode`, `delta_binary_packed_encode`, `byte_stream_split_encode`, `delta_prefix_encode`, dictionaries, statistics, `fastlanes::pack_1024` ([Columnar](COLUMNAR.md)) |
| FSST decompression | FSST `train`, `compress`, `serialize` |
| layouts / AUTOSAR signal decode | `plan.set`, `plan.encode`; E2E `protector` / `checker` ([Layout](LAYOUT_GUIDE.md)) |
| COBS / SLIP / HDLC `*_frame()` and `*_decode` | `cobs_encode`, `slip_encode`, `hdlc_encode` ([Extensions](EXTENSIONS.md)) |
| `inet::checksum`, CRC presets, `crc_custom<…>` | the same functions compute what you write |

### Read-only today (planned)

In this order: tagged unions, terminator-ended lists and offset fields in `record_rules` (today the
[DNS](https://github.com/yoavbendor/nanom/blob/main/examples/dns.cpp) and
[ZIP](https://github.com/yoavbendor/nanom/blob/main/examples/zip.cpp) examples write offsets by hand);
library writers in `nanom_shark` (PCAP / PCAPNG files, IPv4 and IPv6 fragmentation, SOME/IP-SD,
gPTP, LLDP builders; its header structs already write with `put_struct`, and the
[fragmenter](https://github.com/yoavbendor/nanom/blob/main/examples/fragment.cpp) and
[SOME/IP-SD](https://github.com/yoavbendor/nanom/blob/main/examples/someip_sd.cpp) examples build
them from those); Snappy / LZ4 compression; a runtime-composed crafter to match `dyn<T>`. The full
read ↔ write map, checked by CI, is [Symmetry](SYMMETRY.md).

## Testing what you write

- `nm::test::check_roundtrip<T>()` (`<nanom/testing.hpp>`) generates random values of a described
  struct and checks write → read → write, the zero-copy view, small sinks and truncated streams
  ([details](EXTENSIONS.md#4-reflection-driven-round-trip-property-testing-nanomtestinghpp)).
- For any parser + crafter pair, including variable-length formats, nanom's own tests use
  `CHECK_ROUNDTRIP(parser, crafter_of, value)` and `CHECK_BYTES_ROUNDTRIP(parser, crafter_of, bytes)`
  from [`tests/check.hpp`](https://github.com/yoavbendor/nanom/blob/main/tests/check.hpp), a
  single file you can copy into your own tests ([Testing](TESTING.md#write-a-test)).
- `nm::explain<T>(wire)` (`<nanom/debug.hpp>`) prints a Wireshark-style field breakdown of bytes you
  wrote.
- Speed: a template frame patched with RFC 1624 takes ~7 ns, a fully composed frame ~138 ns
  ([network perf](PERF_NETWORK.md)).
