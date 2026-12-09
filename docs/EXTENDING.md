# Extending nanom

nanom has four extension points. Each is a plain C++ type with no base framework and no
registration: write one, and every combinator, crafter and tool that uses that point works with it.
All four examples below are compiled and run by the test suite
([`tests/recipes.cpp`](https://github.com/yoavbendor/nanom/blob/main/tests/recipes.cpp)).

| to add | write | works with |
|---|---|---|
| a way to **read** something | a callable `nm::input -> nm::result<T>` | every combinator (`many0`, `alt`, `context`, ...) |
| a way to **write** something | a struct deriving `nc::crafter_tag` with `write(sink)` | every crafter (`+`, `each`, `prefixed_with`, `framed_by`, ...) |
| a **field type** (fixed point, BCD, validated enum, ...) | a `nm::wire_codec<T>` specialization | `strct`, `overlay`, `emit`, `soa`, `schema_of`, `to_json`, Arrow export, `check_roundtrip` |
| a **destination** for bytes | any type with `bool put(const std::byte*, std::size_t)` | every writer and encoder |

## 1. A parser

<!-- snippet: tests/recipes.cpp#ext_parser -->
```cpp
// A parser is any callable `nm::input -> nm::result<T>`: no base class, no registration.
// This one reads one packed-BCD byte (0x42 -> 42) and works with every combinator.
inline constexpr auto bcd_byte = [](nm::input in) -> nm::result<int> {
  auto r = nm::u8(in);
  if (!r) return nm::unexp(r.error());
  const int hi = r->value >> 4, lo = r->value & 0xF;
  if (hi > 9 || lo > 9) return nm::make_err(in, "BCD digit");   // error at this byte
  return nm::done{hi * 10 + lo, r->rest};                        // value + remaining input
};
auto bcd_date = nm::seq(bcd_byte, bcd_byte, bcd_byte);           // yy mm dd
```

The result is `nm::done{value, rest}` on success; on failure, `nm::make_err(at, "what was expected")`
reports the offset, or pass a sub-parser's error on with `nm::unexp(r.error())`.

## 2. A crafter

<!-- snippet: tests/recipes.cpp#ext_crafter -->
```cpp
// A crafter is the write-side twin: derive from nc::crafter_tag, write into any byte sink.
struct put_bcd : nc::crafter_tag {
  int value;  // 0..99
  template <nm::byte_sink S>
  nm::expected<std::size_t, nm::encode_error> write(S& sink) const {
    if (value < 0 || value > 99)
      return nm::unexpected<nm::encode_error>(nm::encode_error{"out of range", "BCD", {}});
    const auto b = std::byte(((value / 10) << 4) | (value % 10));
    if (!sink.put(&b, 1))
      return nm::unexpected<nm::encode_error>(nm::encode_error{"sink full", "BCD", {}});
    return 1;
  }
};
auto craft_date(int yy, int mm, int dd) {   // composes with +, each, prefixed_with, ...
  return nc::to_vector(put_bcd{{}, yy} + put_bcd{{}, mm} + put_bcd{{}, dd});
}
```

Return the number of bytes written, or an `encode_error` (what went wrong and where). `nc::size_of`
and `nc::to_vector` work on it straight away.

## 3. A field type

<!-- snippet: tests/recipes.cpp#ext_wire_type -->
```cpp
// A wire type: teach strct/overlay/emit/soa/to_json a domain type once (here 8.8 fixed point).
struct q8_8 { double value = 0.0; };

template <> struct nm::wire_codec<q8_8> {
  using wire_type = nm::be<std::int16_t>;                 // how it sits on the wire
  static constexpr q8_8 decode(std::int16_t raw) { return {double(raw) / 256.0}; }
  static constexpr nm::expected<std::int16_t, const char*> encode(const q8_8& v) {
    const double s = v.value * 256.0;
    if (s < -32768.0 || s > 32767.0) return nm::unexpected<const char*>{"q8_8 out of range"};
    return static_cast<std::int16_t>(s >= 0 ? s + 0.5 : s - 0.5);
  }
  static constexpr double to_arrow(const q8_8& v) { return v.value; }   // optional: column type
};

struct reading { std::uint8_t sensor; q8_8 celsius; };   // now usable like any field
NANOM_DESCRIBE(reading, sensor, celsius);
```

`encode` may return the wire value directly (it cannot fail) or `expected<wire, const char*>` (the
error is reported with the field's name). `to_arrow` is optional; it chooses the column type in
`soa<T>` and Arrow export.

## 4. A sink

<!-- snippet: tests/recipes.cpp#ext_sink -->
```cpp
// A sink is anything with `bool put(const std::byte*, std::size_t)`; return false when full.
// This one computes a CRC of everything written, without storing it.
struct crc32_sink {
  nm::crc32 crc;
  bool put(const std::byte* p, std::size_t n) { crc.update(std::span(p, n)); return true; }
};
// crc32_sink s; nc::write(frame, s); s.crc.value();
```

A sink that also provides `pos()`, `reserve_at(n)` and `span_at(off, n)` (the `nm::patchable_sink` concept) gets lengths and checksums filled in place, without staging a copy of the body.

## Adding a header to nanom itself

New modules follow the layering in [`AGENTS.md`](https://github.com/yoavbendor/nanom/blob/main/AGENTS.md):
read headers never include write headers; every header compiles on its own; each new header gets a
test, a line in the [header map](HEADERS.md) and in `llms.txt`, and a tier in `tools/metrics.py`; and
new functions stay under 60 lines and complexity 15. Larger extension examples:
[Extensions & toolkit](EXTENSIONS.md) (Arrow export, records, property tests, framing, debugging) and
[Runtime composition](RUNTIME_COMPOSE.md) (`nm::dyn<T>` for parsers assembled at run time).
