# Extension Headers & Protocol Toolkit

This page documents the opt-in headers and customization points that extend `nanom`'s core
parser/struct/crafting stack for real-world sensor, automotive, serial, and analytics workflows.
Every header compiles standalone, has zero third-party dependencies, and respects Rule Zero
(read-only `nanom/nanom.hpp` never includes any write-side encoder).

---

## 1. Zero-Copy Arrow C Data & Stream Export (`nanom/arrow.hpp`)

Export any `nm::soa<T>` directly to `ArrowSchema` / `ArrowArray` / `ArrowArrayStream` (zero-copy
over the 64-byte-aligned chunk buffers; interoperable with `nanoarrow`, `pyarrow`, Polars, DuckDB,
and Lance):

```cpp
#include <nanom/arrow.hpp>

nm::soa<eth_hdr> tbl;
tbl.push_wire_batch(nm::from(capture_bytes));  // direct wire -> SoA scatter

ArrowArrayStream stream{};
nm::arrow::export_stream(std::move(tbl), &stream, {.name_separator = "/"});  // "/" for Lance
```

* **`export_stream(std::move(tbl), &stream[, opts])`** — streams every sealed + open chunk as
  zero-copy struct RecordBatches.
* **`export_chunk(shared_tbl, idx, &schema, &array[, opts])`** — exports one chunk. Every child
  `ArrowArray` holds its own `shared_ptr` keepalive, so consumers can safely move a single column
  out and release the parent struct first.
* **`export_schema<T>(&schema[, opts])`** — exports the schema without requiring any rows.

---

## 2. Declarative Variable-Length & Conditional Structs (`nanom/record.hpp`)

When a message has magic tags, length-prefixed payloads, counted arrays, or flag-gated optional
extensions, keep **one** `NANOM_DESCRIBE` struct and declare its rules in `nanom::record_rules<T>`:

```cpp
#include <nanom/record.hpp>

struct sensor_pkt {
  std::array<std::uint8_t, 2> sync;
  std::uint8_t                flags;
  nm::be<std::uint16_t>       payload_len;
  std::uint8_t                item_count;
  std::optional<ext_hdr>      ext;
  std::vector<std::byte>      payload;
  std::vector<nm::be<std::uint16_t>> items;
};
NANOM_DESCRIBE(sensor_pkt, sync, flags, payload_len, item_count, ext, payload, items);

template <> struct nm::record_rules<sensor_pkt> {
  static constexpr auto rules = std::tuple{
      nm::magic<"sync">(std::array<std::uint8_t, 2>{0xAA, 0x55}),
      nm::present_if<"ext">([](const sensor_pkt& p) { return (p.flags & 1u) != 0; }),
      nm::sized_by<"payload", "payload_len">(),        // or sized_by<"body","words">(from_fn, to_fn)
      nm::counted_by<"items", "item_count">(),
  };
};

auto parsed = nm::parse_record<sensor_pkt>()(in);      // real nanom::Parser (streaming-safe)
auto written = nm::emit_record(pkt, sink);             // auto-fills magic, payload_len, item_count
auto exact_sz = nm::record_size(pkt);
```

All rule field names are checked at compile time (`static_assert`), hostile counts are guarded
against `in.size()` before `reserve()`, and `emit_record` refuses inconsistent `present_if` states.

The other rules, each read and written:

| rule | field type | read | write |
|---|---|---|---|
| `variant_on<"body", "type">(t0, t1, ...)` | `std::variant<A0, A1, ...>`; a last byte-vector alternative needs no tag | the alternative whose tag matches; unknown tag: the raw alternative, or an error | sets `type` from the active alternative (the raw one keeps the tag you gave) |
| `until<"f">("\0")` | byte payload, `std::string` or `std::vector<E>` | up to the terminator, which is consumed | the field, then the terminator; a payload containing it is an error |
| `until<"f">()` | the same | to the end of the input or of the field's `sized_by` window | the field |
| `offset_of<"f", "off">()` (or `(from_fn, to_fn)`) | any | skips to `off` bytes from the record's start (backwards is an error) | sets `off` to where the field lands |

List elements and variant alternatives can be records themselves (their own `record_rules`). A
`sized_by` field must use up its window exactly. Full examples: [`tests/test_record.cpp`](https://github.com/yoavbendor/nanom/blob/main/tests/test_record.cpp).

---

## 3. User-Defined Wire Field Codecs (`nanom::wire_codec<T>`)

Specialize `nanom::wire_codec<MyType>` (defined in `nanom/reflect.hpp`) to teach `strct<T>`,
`overlay<T>`, `emit`, `soa<T>`, `schema_of<T>`, `to_json`, `arrow.hpp`, and `testing.hpp` about
domain-specific sensor types (fixed-point, `float16`, scaled units, validated `enum class`, BCD):

```cpp
struct q8_8 { double value = 0.0; };

template <> struct nm::wire_codec<q8_8> {
  using wire_type = nm::be<std::int16_t>;              // any built-in wire type (be/le/ubits/...)
  static constexpr q8_8 decode(std::int16_t raw) { return {double(raw) / 256.0}; }
  static constexpr nm::expected<std::int16_t, const char*> encode(const q8_8& v) {
    const double s = v.value * 256.0;
    if (s < -32768.0 || s > 32767.0) return nm::unexpected<const char*>{"q8_8 out of range"};
    return static_cast<std::int16_t>(s >= 0 ? s + 0.5 : s - 0.5);
  }
  static constexpr double to_arrow(const q8_8& v) { return v.value; }  // optional Arrow/SoA type
};
```

`encode()` may return either the wire scalar directly (infallible) or `expected<WireScalar, const char*>`
(fallible — errors propagate through `emit` with the field name attached).

---

## 4. Reflection-Driven Round-Trip Property Testing (`nanom/testing.hpp`)

Verify any fixed-layout `Described` struct (including `ubits<N>`, `ibits<N>`, `CustomWireCodec`,
and `computed<T>` checksums) with one line in `ctest`:

```cpp
#include <nanom/testing.hpp>

auto rep = nm::test::check_roundtrip<my_sensor_hdr>({.trials = 256});
assert(rep.ok);  // checks emit->strct->emit, overlay parity, small span_sinks, streaming truncations
```

---

## 5. Custom CRCs (`nanom/checksum.hpp`) & Serial Framing (`nanom/framing.hpp`)

* **Any Rocksoft-model CRC in one line** (slicing-by-8 compile-time tables, `constexpr`):
  ```cpp
  using crc16_kermit = nm::crc_custom<std::uint16_t, 0x1021, 0x0000, true, 0x0000>;
  ```
  Built-in presets now include the 7 AUTOSAR CRCs plus `crc8_maxim` (1-Wire), `crc16_modbus`
  (RS-485), `crc16_xmodem` (UART), and `crc32c` (Castagnoli).
* **Serial byte-stuffing (`nanom/framing.hpp`)** for UART / RS-485 / SPI streams:
  * **COBS** (`0x00` delimiter): `cobs_encode(payload, sink)`, `cobs_decode(stuffed)`, `cobs_frame()`
  * **SLIP** (RFC 1055): `slip_encode(payload, sink)`, `slip_decode(escaped)`, `slip_frame()`
  * **HDLC** (`0x7E`/`0x7D` XOR `0x20`): `hdlc_encode(payload, sink)`, `hdlc_decode(escaped)`, `hdlc_frame()`
  All `*_frame()` parsers are streaming-aware (`errk::incomplete` when the closing delimiter has not
  arrived yet).

---

## 6. Direct Wire-to-SoA Scatter (`soa<T>::push_wire` / `push_wire_batch`)

In `nanom/soa.hpp`, decode packed records straight from wire bytes into SoA columns without
materializing an intermediate `T`:

```cpp
auto r   = tbl.push_wire(in);         // single record, streaming-safe result<unit>
auto rem = tbl.push_wire_batch(in);   // pre-reserves & scatters all complete records, returns tail
```

---

## 7. Wire Inspector & Zero-Overhead Combinator Tracing (`nanom/debug.hpp`)

```cpp
#include <nanom/debug.hpp>

// Wireshark-style field-by-field breakdown (byte/bit offsets, decoded value, hex, raw bytes):
std::puts(nm::explain<ipv4_hdr>(wire_bytes).c_str());

// Thread-safe dynamic combinator trace into a string:
std::string log;
auto r = nm::traced("pkt", parser, log)(in);

// Compile-time-gated trace: identity no-op when NANOM_TRACE == 0 (default):
auto p = nm::trace("ipv4", nm::strct<ipv4_hdr>());
```
