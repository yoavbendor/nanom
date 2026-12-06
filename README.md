# nanom

[![ci](https://github.com/yoavbendor/nanom/actions/workflows/ci.yml/badge.svg)](https://github.com/yoavbendor/nanom/actions/workflows/ci.yml) [![fuzz](https://github.com/yoavbendor/nanom/actions/workflows/fuzz.yml/badge.svg)](https://github.com/yoavbendor/nanom/actions/workflows/fuzz.yml) [![bench](https://github.com/yoavbendor/nanom/actions/workflows/bench.yml/badge.svg)](https://github.com/yoavbendor/nanom/actions/workflows/bench.yml) [![docs](https://img.shields.io/badge/docs-yoavbendor.github.io%2Fnanom-indigo)](https://yoavbendor.github.io/nanom/)

A **header-only C++23 parser-combinator library** for binary formats, modeled
on Rust's [nom](https://github.com/rust-bakery/nom) — plus struct reflection,
automatic schemas (Arrow / Avro / JSON / CSV) and columnar chunked storage for
[nanoarrow](https://github.com/apache/arrow-nanoarrow) / Lance. The nom-parallel
parser is one self-contained header ([`nom.hpp`](#library-layout)); the reflection
and data-tooling extras layer cleanly on top.

📖 **[Documentation site](https://yoavbendor.github.io/nanom/)** ·
🗺️ **[nom → nanom cheat sheet](docs/CHEATSHEET.md)** ·
📐 **[API reference](https://yoavbendor.github.io/nanom/api/)** ·
🛡️ **[Safety for Rust reviewers](docs/RUST_SAFETY_REVIEW.md)** ·
🛡️ **[Memory safety model](docs/MEMORY_SAFETY.md)** ·
🎯 **[Threat model + reviewer checklist](docs/THREAT_MODEL.md)**

## Streaming + safety first

nanom supports nom-style **incremental streaming** out of the box (`nm::streaming` + `errk::incomplete`)
and defaults to the strongest practical memory-safety posture:

- `NANOM_GENERATION=1` (default): `wire_arena` stale-buffer detection on `view` / `bytes` access
- `NANOM_GUARD_VIEWS=1` (default): null/uninitialized `view` access guard
- `from(nullptr, n>0)` safe handling (returns empty input)
- `max_incomplete_needed` cap for streaming `incomplete.needed` (64 KiB)
- bounds-checked consume on every combinator; **`overlay` does not `reinterpret_cast` wire to `T*`** — it decodes via byte assembly + `std::bit_cast` ([details](docs/MEMORY_SAFETY.md#overlay-decode-strict-aliasing-and-unaligned-reads))
- continuous libFuzzer in CI + ASan/UBSan matrix
- bounds-checked cursor helpers: `input::safe_at()` / `input::checked_advance()` for hand-rolled paths

**Rust nom audience:** see [Safety for Rust reviewers](docs/RUST_SAFETY_REVIEW.md) for lifetime, UB, and overflow defenses.

### Strict profile — compile-time safety at the unchecked speed

For safety- **and** performance-obsessed users, `-DNANOM_STRICT=1` narrows the API at
compile time so the runtime can drop the checks those APIs made necessary. It removes the
raw `from(ptr, len)` entry, **deletes** `from(std::string&&)` (owning-temporary dangle is a
compile error), refuses `<nanom/bulk.hpp>` (GPU/bulk raw-pointer scatter), and adds
`[[clang::lifetimebound]]` diagnostics — then runs with generation tracking and view guards
**off** for a leaner data model (`input` 40→24 B, `bytes` 32→16 B).

Proven, not asserted (verified byte-identical output, best-of-5):

| profile | ns/packet | throughput |
|---|---:|---:|
| minimal (unchecked) | 84 | 17.5 GiB/s |
| full (safety-first) | 82 | 17.8 GiB/s |
| **strict** (compile-time enforced) | **83** | 17.5 GiB/s |

All three at parity → **compile-time-enforced memory safety with zero runtime cost**. The
restrictions are proven by `WILL_FAIL` negative compile tests. See
[Compile-time safety](docs/COMPILE_TIME_SAFETY.md).

Users can still tune behavior per target/build with compile definitions:

```sh
# examples
-DNANOM_STRICT=1        # safe routes only, lean runtime
-DNANOM_GENERATION=0
-DNANOM_GUARD_VIEWS=0
```

## As fast as Rust nom — proven, not asserted

The point of a C++ nom-alike is *"is it actually as fast as Rust nom?"* nanom answers falsifiably: the
**same streaming pcapng parse in both languages, on the same file, with output proven byte-identical
before any timing is reported** (the harness asserts the aggregate checksums match, then prints the
table — [full methodology](docs/BENCH_RUST_NOM.md)). Every parser reads each Enhanced Packet Block's
fixed fields **and walks all of its option TLVs** — the full block, not a subset.

| parser | work | ns/packet | throughput | output |
|---|---|---:|---:|---|
| **nanom** (`minimal`) | EPB fields + all options | **~84** | ~17 GiB/s | identical |
| **nanom** (`full`) | same + generation tracking | ~82 | ~18 GiB/s | identical |
| **Rust nom** (hand-written) | EPB fields + all options (equal work) | ~83 | ~18 GiB/s | identical |
| Rust `pcap-parser` lib | same, + allocates options | ~138 | ~11 GiB/s | identical |

**Equal-work head-to-head: nanom ~84 ns/pkt vs stable Rust nom ~83 ns/pkt — parity**, both parsing the
full block (fixed fields + every option) zero-copy with no per-packet allocation. The **full safety**
profile (`NANOM_GENERATION=1` + tracked refill buffer) shows no measurable regression on this workload
(best-of-5 noise). Scoped and reproducible (`python3 bench/compare_rust.py --build --safety both`);
it is *not* "nanom beats nom in general".

## Try it

**▶ Try it live in Compiler Explorer** — a one-click, no-setup [tour](try/godbolt.cpp) (parse → overlay
view → `soa<>` columns → Avro schema).
<!-- maintainers: run `python3 tools/make_godbolt.py` to mint the permalink, then replace the line above
     with:  **▶ [Try it live in Compiler Explorer](https://godbolt.org/z/XXXX)** -->

Mint that permalink in one command (it inlines the single-header amalgamation and the tour into one
Compiler Explorer session, then prints the `godbolt.org/z/…` link):

```sh
python3 tools/make_godbolt.py            # prints the permalink to drop into the link above
```

Or run the tour locally / paste it yourself — the generated single-file
[`nanom-single.hpp`](https://yoavbendor.github.io/nanom/nanom-single.hpp) (an amalgamation of the
layered headers; the modular ones stay canonical) plus [`try/godbolt.cpp`](try/godbolt.cpp):

```sh
python3 tools/amalgamate.py --out nanom-single.hpp   # regenerate locally
g++-13 -std=c++23 -I . try/godbolt.cpp -o tour && ./tour
```

- **Zero-copy, always.** Parsers return spans/views into your buffer.
- **nom names.** If you know nom, you already know nanom
  ([cheat sheet](docs/CHEATSHEET.md)). All of nom's combinators are here.
- **Structs are parsers.** Under **C++26 (P2996 reflection), any eligible struct
  just works — zero registration, zero macros** ([nanom26](#c26-macro-free-nanom26)).
  Under C++23, one `NANOM_DESCRIBE` line registers it. Endian (`be<>`, `le<>`,
  mixed) and bit fields (`ubits<>`, msb0 *and* lsb0) live in the field types.
  `strct<T>()` parses by value, `overlay<T>()` gives a zero-copy `view<T>` with
  `v.get<"field">()`.
- **Schemas for free.** `schema_of<T>()`, Arrow C-data format strings,
  `avro_schema<T>()`, `to_json` / `csv_row` for debugging, and `soa<T>` —
  column-wise chunked accumulation ready for Arrow/Lance buffers.
- **Localized errors.** Allocation-free error values; `render()` prints
  offset, `context()` chain, and a hex window with a caret.
- Header-only, no dependencies. gcc ≥ 13, clang ≥ 18 for the C++23 macro path;
  a P2996 compiler (Bloomberg clang-p2996) for the macro-free C++26 path.

```
cmake: add_subdirectory(nanom) + link nanom::nanom     — or copy the include/nanom/ folder
```

## Library layout

`#include <nanom/nanom.hpp>` pulls in everything (that umbrella is all any consumer needs). But the
code lives in layered headers, so the file structure itself is the map — pure nom parallel, then the
reflection add-on, then the data-tooling extras:

| header | what | depends on |
|---|---|---|
| `nanom/nom.hpp` | **the rust-nom parallel** — `input`/`result`/`Parser`, every combinator (tag/take/alt/many0/preceded/…), binary numbers (`be_u16`…), variable-length integers (`uleb128`/`sleb128`/`zigzag_varint`), hostile-count guards (`count_fits`), little-endian arrays (`le_array<T>`), text numbers (`dec`/`hex`/`float`), bit-level parsing. **Include this alone for the parser-only subset.** | — (self-contained) |
| `nanom/reflect.hpp` | struct reflection: `fixed_string`, wire types (`be<>`/`ubits<>`), the `describe<T>` seam, `strct<T>()`, `footer<T>()` (trailers), `overlay<T>()`/`view<T>` | `nom.hpp` |
| `nanom/schema.hpp` | *extra* — `schema_of<T>()`, Arrow format strings, `avro_schema`, `to_json`/`csv_row` | `reflect.hpp` |
| `nanom/soa.hpp` | *extra* — `soa<T>` columnar (SoA) chunked storage (`push`, `push_wire`, `push_wire_batch`) | `schema.hpp` |
| `nanom/arrow.hpp` | *extra* — zero-copy Arrow C Data Interface & `ArrowArrayStream` export for `soa<T>` (nanoarrow / Polars / Lance, zero deps) ([docs](docs/EXTENSIONS.md#1-zero-copy-arrow-c-data--stream-export-nanomarrowhpp)) | `soa.hpp` |
| `nanom/bulk.hpp` | *extra, opt-in* — data-parallel (GPU-ready) SoA scatter | `soa.hpp` |
| `nanom/dyn.hpp` | *extra* — **parsers composed at run time**: the type-erased `nm::dyn<T>` (cheap non-atomic copies, one indirect call), `alt`/`seq`/`seq_fold` over runtime lists, `length_fold`, `dispatch` on a parsed key, `recursive` ([docs](docs/RUNTIME_COMPOSE.md)) | `nom.hpp` |
| `nanom/segmented.hpp` | *extra* — zero-copy parsing across disjoint spans (`seg_input`, `strct_seg<T>()` for reassembled IP fragments / scatter-gather I/O) | `reflect.hpp` |
| `nanom/layout.hpp` | *extra* — runtime JSONL binary layouts & AUTOSAR I-PDU signals (Intel/Motorola bit packing, scaling, mux, update bits, encode/decode, Arrow C Data export) + `layout/e2e.hpp` (AUTOSAR E2E P01–P22) ([guide](docs/LAYOUT_GUIDE.md), [ref](docs/LAYOUT.md)) | `nom.hpp`, `checksum.hpp` |
| `nanom/tagged.hpp` | *extra* — reflected **tagged messages**: `field<Id, T>` members, the Thrift compact decoder, lazy `list<>`/`lazy<>` views ([docs](docs/TAGGED.md)). Read-only. | `reflect.hpp` |
| `nanom/protobuf.hpp` | *extra* — **protobuf** (proto3 wire format) for the same `field<Id, T>` structs: `protobuf<M>()`, `pb_sint<>` / `pb_fixed<>`, packed and unpacked repeated, open enums, maps as entry vectors ([docs](docs/PROTOBUF.md)). Read-only. | `tagged.hpp` |
| `nanom/columnar_encode.hpp` | *extra, write side* — columnar page encoders, each the inverse of a decoder: `pack_bits`, RLE / bit-packed hybrid (values, levels, straight from a bitmap), DELTA_BINARY_PACKED, BYTE_STREAM_SPLIT, DELTA_LENGTH / DELTA_BYTE_ARRAY, dictionary builders, Parquet-ordered statistics, FastLanes blocks ([docs](docs/COLUMNAR.md#encoders)) | `values.hpp` |
| `nanom/emit.hpp` | *extra, write side* — write fixed-layout described structs: `to_bytes` (constexpr), `emit`, `emit_frame` (header + payload into a sink), `overlay_mut<T>` / `mut_view` in-place patching, binrw-style computed fields (`calc<"len">`, `checksum<"csum">`) and `verify_computed` ([plan](docs/WRITERS.md)) | `reflect.hpp`, `sink.hpp` |
| `nanom/craft.hpp` | *extra, write side* — composable binary crafters (`nanom::craft`: `put_*`, `framed_by`, `prefixed_with`, `padded_to`, `each`, `when`, `+` / `|` operators) with zero-temp-vector back-patching into `span_sink` / `vector_sink` ([example](examples/craft_frame.cpp), [perf](docs/PERF_NETWORK.md)) | `emit.hpp` |
| `nanom/record.hpp` | *extra, write + read* — declarative two-way variable-length & conditional structs (`record_rules<T>`: `magic`, `sized_by`, `counted_by`, `present_if`, `parse_record`, `emit_record`) ([docs](docs/EXTENSIONS.md#2-declarative-variable-length--conditional-structs-nanomrecordhpp)) | `reflect.hpp`, `emit.hpp` |
| `nanom/framing.hpp` | *extra* — serial byte-stuffing for UART/RS-485/SPI: COBS, SLIP (RFC 1055), and HDLC encode/decode + streaming `*_frame()` parsers ([docs](docs/EXTENSIONS.md#5-custom-crcs-nanomchecksumhpp--serial-framing-nanomframinghpp)) | `nom.hpp`, `sink.hpp` |
| `nanom/checksum.hpp` | *extra, standalone* — the Internet checksum (RFC 1071/1624), the AUTOSAR CRC set, industrial presets (`crc8_maxim`, `crc16_modbus`, `crc16_xmodem`, `crc32c`), and `crc_custom<...>` as compile-time slicing-by-8 tables. All `constexpr` ([perf](docs/PERF_NETWORK.md)) | — (std only) |
| `nanom/testing.hpp` | *extra, test side* — reflection-driven `random_value<T>` and `check_roundtrip<T>` property testing (emit/parse/overlay parity, sink bounds, streaming truncations) ([docs](docs/EXTENSIONS.md#4-reflection-driven-round-trip-property-testing-nanomtestinghpp)) | `reflect.hpp`, `emit.hpp` |
| `nanom/debug.hpp` | *extra, debug side* — Wireshark-style `explain<T>(wire)` breakdown + dynamic `traced()` and zero-overhead `trace()` combinator debugger ([docs](docs/EXTENSIONS.md#7-wire-inspector--zero-overhead-combinator-tracing-nanomdebughpp)) | `reflect.hpp` |
| `nanom/sink.hpp` | *write side* — byte sinks (`vector_sink`, `span_sink`, `counting_sink`, any `put()`) and `encode_error`, shared by the encoders | `prelude.hpp` |
| `nanom/tagged_encode.hpp` | *extra, write side* — Thrift compact encoding of the same structs into byte sinks (vector, fixed span, counter, stream), with i32 and sink-overflow checks ([docs](docs/TAGGED.md#writing), [plan](docs/WRITERS.md)) | `tagged.hpp` |
| `nanom/protobuf_encode.hpp` | *extra, write side* — canonical proto3 encoding into byte sinks: `protobuf_encode(m, sink)`, `protobuf_size(m)`, linear in the message size whatever the nesting ([docs](docs/PROTOBUF.md)) | `protobuf.hpp`, `sink.hpp` |
| `nanom/columnar.hpp`, `nanom/codec.hpp` | *extra* — page decode kernels (width-specialized bit unpacking, RLE/bit-packed hybrid, DELTA_BINARY_PACKED, BYTE_STREAM_SPLIT) and dependency-free Snappy / LZ4-block decompression ([docs](docs/COLUMNAR.md)) | `nom.hpp` |
| `nanom/fastlanes.hpp` | *extra* — FastLanes 1024-value block unpacking, Lance's bit packing ([docs](docs/COLUMNAR.md)) | — |
| `nanom/fsst.hpp`, `nanom/fsst_encode.hpp` | *extra* — FSST string decompression; training, compression and table serialization on the write side (Lance's table format) ([docs](docs/COLUMNAR.md)) | `codec.hpp` |
| `nanom/values.hpp` | *extra* — value kernels for columnar readers: bitmaps, Dremel levels and record assembly, null spreading, byte arrays (length-prefixed, DELTA_LENGTH / DELTA_BYTE_ARRAY) into offsets + data, dictionary gathers, UTF-8 validation, decimal widening ([docs](docs/COLUMNAR.md)) | `columnar.hpp` |
| `nanom/formats/parquet_thrift.hpp` | *format model, opt-in* — Parquet footer / page headers / page index as reflected structs + `read_file_metadata` | `tagged.hpp` |
| `nanom/formats/lance_protobuf.hpp` | *format model, opt-in* — Lance manifests, schemas, data files, deletion files and column metadata as reflected protobuf messages ([docs](docs/PROTOBUF.md#lance-model)) | `protobuf.hpp` |
| `nanom/formats/lance_encodings.hpp` | *format model, opt-in* — Lance page encodings: the 2.1+ PageLayout / CompressiveEncoding tree and the 2.0 ArrayEncoding tree, children as `pb_lazy` (decoded on demand, no allocation) ([docs](docs/PROTOBUF.md#lance-model)) | `protobuf.hpp` |
| `nanom/formats/parquet_values.hpp` | *format, opt-in* — Parquet-only value layouts: INT96 timestamps, dictionary-index framing | `values.hpp` |
| `nanom_shark/nanom_shark.hpp` | *protocol suite* — PCAP/PCAPNG reader, L2–L4 walk, IPv4/IPv6 defrag, SOME/IP (+ SD), gPTP, LLDP → SoA tables & streaming session ([docs](docs/NANO_SHARK.md), [perf](docs/PERF_NETWORK.md)) | `nanom.hpp`, `segmented.hpp` |
| `nanom/nanom26.hpp`, `nanom/describe_macro.hpp` | the two `describe<T>` providers (C++26 reflection / `NANOM_DESCRIBE` macro), included by `reflect.hpp` | — |
| `nanom/prelude.hpp` | shared config: std includes, `NANOM_HD`, feature probes | — |

## 60-second tour

```cpp
#include <nanom/nanom.hpp>
namespace nm = nanom;

// 1. describe the wire format as a struct — endianness/bits in the types
struct eth_hdr {
  std::array<std::uint8_t, 6> dst, src;
  nm::be<std::uint16_t>       eth_type;      // big-endian on the wire
};
NANOM_DESCRIBE(eth_hdr, dst, src, eth_type); // at global scope

struct vlan_hdr {
  nm::ubits<3>  pcp;                         // bit fields, msb0 (network) order
  nm::ubits<1>  dei;
  nm::ubits<12> vid;
  nm::be<std::uint16_t> eth_type;
};
NANOM_DESCRIBE(vlan_hdr, pcp, dei, vid, eth_type);

// 2. parse — result is {value, rest} or a localized error
nm::input in = nm::from(buf, len);
auto r = nm::strct<eth_hdr>()(in);
if (!r) { std::puts(r.error().render(in).c_str()); return; }
std::uint16_t etype = r->value.eth_type;     // host order via implicit convert

// zero-copy alternative: decode on access
auto v = nm::overlay<vlan_hdr>()(r->rest);
unsigned vid = v->value.get<"vid">();        // unknown names = compile error

// 3. combine — nom vocabulary
auto frames  = nm::many0(nm::strct<eth_hdr>());
auto tlv     = nm::flat_map(nm::u8, [](auto len) { return nm::take(len); });
auto request = nm::seq(nm::alt(nm::tag("GET"), nm::tag("POST")),
                       nm::preceded(nm::space1, nm::take_until(" ")));

// 4. dump — schema + columnar storage for nanoarrow / lance
nm::soa<eth_hdr> table;                      // SoA, chunked (default 64Ki rows)
table.push(r->value);
for (auto& c : table.columns())              // c.arrow == "w:6", "S", ...
  std::printf("%s %s\n", c.name.c_str(), c.arrow.c_str());
table.for_each_chunk([](auto& ch) { /* ch.col(i) -> contiguous bytes */ });
nm::avro_schema<eth_hdr>();                  // {"type":"record",...}
nm::to_json(r->value); nm::csv_header<eth_hdr>(); nm::csv_row(r->value);
```

## C++26: macro-free (nanom26)

With a P2996 compiler the `NANOM_DESCRIBE` lines above simply disappear — the struct definitions
ARE the registration ([include/nanom/nanom26.hpp](include/nanom/nanom26.hpp) auto-describes every
eligible aggregate by static reflection, synthesizing the exact metadata the macro would have):

```cpp
struct eth_hdr {
  std::array<std::uint8_t, 6> dst, src;
  nm::be<std::uint16_t>       eth_type;
};  // ...that's it. strct<>/overlay<>/soa<>/to_json/avro all work; nothing to register.
```

Eligible = named non-union class, no bases, ≥1 member, all members public/named/non-bitfield, and
not inside `std`/`nanom` (`nanom::Reflectable`). Existing `NANOM_DESCRIBE` lines still compile:
each becomes a `static_assert` proving reflection covers that type (define
`NANOM_DESCRIBE_FORCE_MACRO` to keep explicit registration, which also overrides reflection
per-type, e.g. for a member subset). See [examples/reflect26.cpp](examples/reflect26.cpp) — the
zero-registration showcase — and [docs/P2996_COMPAT.md](docs/P2996_COMPAT.md) for the toolchain
survey. Build:

```sh
# today's P2996 compiler: the Bloomberg clang-p2996 fork (<meta> needs its libc++)
cmake -B b26 -DCMAKE_CXX_COMPILER=<fork>/bin/clang++ -DNANOM_CXX26_REFLECTION=ON
cmake --build b26 -j && ctest --test-dir b26        # full suite runs macro-free
```

The whole test + parity corpus passes in pure-reflection mode byte-identically; CI runs it as the
advisory `reflection-cxx26` job. One thing reflection cannot replace: `NANOM_HD` (the CUDA
host/device qualifier) stays a macro, and nvcc TUs keep the macro path automatically.

## Copy-paste starters

**Length-prefixed record (TLV):**
```cpp
struct tlv_hdr { std::uint8_t type, len; };
NANOM_DESCRIBE(tlv_hdr, type, len);
auto tlv  = nm::flat_map(nm::strct<tlv_hdr>(), [](tlv_hdr h) {
  return nm::map(nm::take(h.len), [h](nm::bytes v) { return std::pair{h, v}; });
});
auto tlvs = nm::all_consuming(nm::many0(tlv));    // parse a whole payload
```

**Runtime endianness (ELF-style — `EI_DATA` decides):**
```cpp
struct hdr { std::uint16_t type; std::uint64_t entry; };  // plain fields
NANOM_DESCRIBE(hdr, type, entry);
auto order = data_byte == 2 ? std::endian::big : std::endian::little;
auto h = nm::strct<hdr>(order)(in);               // one struct, both orders
```

**Precise errors with context + cut:**
```cpp
auto ip = nm::context("ipv4",
    nm::verify(nm::strct<ipv4_hdr>(), [](auto& h) { return h.version == 4; }));
auto pkt = nm::preceded(nm::tag("\x08\x00"), nm::cut(ip));  // cut = commit
// on failure: r.error().render(in) ->
//   parse failure at offset 18: expected verify: predicate
//     in ipv4 (starting at offset 18)
//     ... hex window with ^^ caret ...
```

**Streaming (packet reassembly):**
```cpp
auto r = parser(nm::streaming(nm::from(buf, have)));
if (!r && r.error().kind == nm::errk::incomplete)
  refill(r.error().needed);                        // fetch and re-run
// default (non-streaming) inputs treat end-of-input as a normal error,
// so many0/alt just stop — no complete() wrapping needed.
```

**Text parsing works too:**
```cpp
auto kv = nm::separated_pair(nm::alpha1, nm::chr('='), nm::dec<int>());
auto csv = nm::separated_list1(nm::chr(','), nm::dec<int>());
```

## Worked examples

| file | demonstrates |
|---|---|
| [examples/ethernet.cpp](examples/ethernet.cpp) | Eth → VLAN → IPv4 → UDP → TLV: bit fields, protocol switches, verify, context errors, soa export |
| [examples/elf.cpp](examples/elf.cpp) | magic tags, runtime BE/LE selection, cut(), offset seeking, count() |
| [examples/fat16.cpp](examples/fat16.cpp) | zero-copy views, lsb0 attribute bits, misaligned le<> fields, fixed 32-byte records |
| [examples/craft_frame.cpp](examples/craft_frame.cpp) | writing: Eth → VLAN → IPv4 → UDP → SOME/IP crafted with `nanom::craft`, computed lengths + checksums (UDP pseudo-header), checked against scapy; in-place patch via `overlay_mut` + RFC 1624 update |
| [examples/layout_encode_e2e.cpp](examples/layout_encode_e2e.cpp) | AUTOSAR PDUs: encode physical signals (Intel / Motorola, mux, update bit), E2E P05 / P01 protect + check, decode to nullable columns; checked against cantools + autosar-e2e |

## Data-parallel bulk decode (CPU now, GPU-ready)

For throughput, `<nanom/bulk.hpp>` decodes many packets in parallel into SoA
columns — one task per packet, each scattering its row at its own index
(disjoint writes: no locks, no atomics, no allocation). The per-packet kernel is
a POD, `NANOM_HD`-annotated function written with `overlay<>`/`get<>`, so the
same code runs on a CPU thread pool today and compiles for a CUDA/HIP grid.

```cpp
nm::bulk_table<PacketRow> tbl;
nm::bulk_decode(packets, tbl, kernel, nm::par_exec{});   // kernel: bool(pkt_ref&, Row&)
auto ports = tbl.column<std::uint16_t>("dst_port");      // contiguous, Arrow-ready
```

Verified bit-identical to the serial path and ThreadSanitizer-clean; the decode
path is `static_assert`ed constexpr (device-pure). See [docs/GPU.md](docs/GPU.md).

## From Python (zero-copy into Arrow / polars)

Because `soa<T>` columns are already Arrow buffers, you can parse a binary format in C++ with nanom and
hand Python a **zero-copy** Arrow table — straight into polars / pandas / pyarrow / duckdb. On a pcapng
capture producing the same table, nanom is **~35× faster than dpkt and ~90× faster than python-pcapng**
(it parses in C++; the columns need no conversion).

```python
import nanom_pcap, pyarrow as pa, polars as pl
df = pl.from_arrow(pa.table(nanom_pcap.parse(open("cap.pcapng","rb").read())))   # zero-copy both hops
df.group_by("ethertype").agg(pl.col("caplen").mean())
```

The C++ side is one struct + a parse loop; the Arrow bridge (`soa<T>` → `ArrowArrayStream` via the
Arrow PyCapsule protocol) is reusable and nanoarrow-free. Full worked example — both sides, build, and
the benchmark — in [`bindings/python/`](bindings/python/).

## Raw records from a JSON layout description

Got a binary dump plus a JSON Lines description of its fields (`raw_file`, `scalar_name`,
`bit_offset`, `bit_width`, `type` per line)? [`layout.hpp`](include/nanom/layout.hpp) compiles the
description into a plan once (stride, one fixed load + shift per field, enum names, a nested name
tree) and then decodes zero-copy at memory speed — within ~1.2x of a hand-written static decoder,
see [docs/LAYOUT.md](docs/LAYOUT.md).

```cpp
namespace lay = nanom::layout;
auto desc  = lay::load_description("desc.jsonl").value();        // JSON Lines, untrusted-safe
auto enums = lay::load_enums("enums.json").value();               // optional
auto plan  = lay::plan::compile(desc, "/dev/vdiZ/pacemaker/gfi.raw", &enums).value();
auto t     = lay::decode(plan, bytes).value();                    // one typed column per scalar
std::span<const uint32_t> grab = t.column<uint32_t>("GFI[1].grab_index");
auto brain = plan.find("GFI.brain_type").value();                 // precomputed handle
for (auto rec : plan.records(bytes)) use(rec.get<int>(brain));    // random access, no strings
lay::export_jsonl(plan, bytes, sink, plan.select({"GFI[1]"}).value());  // nested JSON Lines
```

CLI: `nanom_layout --layout desc.jsonl --enums enums.json --raw-file-name /proc/app/devices.raw
--input devices.raw [--select MEIO::IOAppDevices._uartWrite.] [--format jsonl|csv|summary]`.

## Docs

- [docs/CHEATSHEET.md](docs/CHEATSHEET.md) — every nom name → nanom name, one line each
- [docs/LAYOUT_GUIDE.md](docs/LAYOUT_GUIDE.md) — how to use it: JSON struct descriptions → Arrow tables (all fields / picked fields, enums as dictionaries, alignment)
- [docs/LAYOUT.md](docs/LAYOUT.md) — raw records described by JSON Lines: rules, API, CLI, benchmarks
- [docs/NOM_PARITY_AUDIT.md](docs/NOM_PARITY_AUDIT.md) — nom's own test suite ported
  against nanom (`tests/test_nom_parity.cpp`), verifying combinators like `alt`/`flat_map`
  work like Rust's and documenting the real divergences found (`fold_many0`'s
  mutate-by-reference contract, custom error types, `escaped`)
- [docs/GPU.md](docs/GPU.md) — device readiness: what's `NANOM_HD`, and the CUDA launcher
- [docs/NANOTINS_COMPARISON.md](docs/NANOTINS_COMPARISON.md) — measured scorecard vs nanotins
- [DESIGN.md](DESIGN.md) — architecture, nom feature matrix, what was borrowed
  from Boost.Parser / parsi / ezpz / monadic-parser-combinator and why

## Build & test

```sh
cmake -B build && cmake --build build -j && ctest --test-dir build
```

CI (see `.github/workflows/`) runs on every push/PR:

| workflow | what it does |
|---|---|
| **ci** | build + full `ctest` across `{g++-13, g++-14, clang-18} × {Debug, Release}` with `-Werror`; ASan+UBSan and TSan runs; installed-package `find_package` consumer; each header compiles standalone; macOS portability, extra-warnings, clang-tidy and coverage as advisory jobs |
| **fuzz** | coverage-guided libFuzzer over the pcap scan + L2–L4 walk (ASan+UBSan), 2 min per push, 15 min nightly, seeded from the pcap fixtures |
| **bench** | Release benchmarks tracked over time with regression alerts (`benchmark-action`) |

Reproduce any CI mode locally via CMake options:

```sh
cmake -B b -DNANOM_WERROR=ON                          # warnings are errors
cmake -B b -DNANOM_SANITIZER=address,undefined        # or =thread
cmake -B b -DNANOM_BUILD_FUZZERS=ON -DCMAKE_CXX_COMPILER=clang++-18
python3 bench/collect.py b                             # benchmark numbers as JSON
```

Licensed under [Apache-2.0](LICENSE) — see [NOTICE](NOTICE) and [THIRD-PARTY.md](THIRD-PARTY.md).
The library has no third-party code dependencies (C++ standard library only).
