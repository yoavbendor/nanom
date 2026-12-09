---
name: nanom
description: Parse or craft binary formats (network protocols, file formats, sensor frames, TLV, varints, CRCs) in C++23 with the header-only nanom library, whose API uses Rust nom's names. Use when writing C++ code that reads or writes binary data with nanom, or when the user asks for a C++ binary parser or packet crafter.
---

# Parsing and crafting binary formats with nanom

nanom is header-only C++23 (gcc ≥ 13, clang ≥ 18): `-std=c++23 -I <nanom>/include`. Its combinators
have Rust nom's names. A described struct can be both parsed and written.

## Workflow

1. **Describe fixed-layout parts as structs.** Field order = wire order. Use `nm::be<T>` / `nm::le<T>`
   for byte order, `nm::ubits<N>` / `nm::ibits<N>` for bit fields (msb0 by default), `std::array` for
   fixed byte runs, nested described structs for sub-headers. Put
   `NANOM_DESCRIBE(Type, every, field, in, order);` right after the struct (in its namespace or at
   global scope).
2. **Parse** with `nm::strct<T>()` (by value) or `nm::overlay<T>()` (zero-copy view,
   `v.get<"field">()`), and compose variable parts with combinators (`length_data`, `many0`, `alt`,
   `flat_map`, `verify`, `context`, `cut`).
3. **Craft** with `nanom::craft` (`<nanom/craft.hpp>`): `nc::put_struct(v)`, `put_u8/be16/…`,
   `put_bytes`, `put_lit`, `put_bits<…>`, `put_cstr`, joined with `+`; `nc::each` / `each_counted`
   for lists, `nc::put_variant` for alternatives; `body | nc::prefixed_with(nc::put_be16)` for length
   prefixes; `nm::computed<T>` + `body | nc::framed_by(hdr)` for length/checksum fields filled in
   automatically; `nm::record_rules<T>` for magic / optional / length- and count-prefixed fields in
   both directions.
4. **Verify with a round trip**: craft a value, parse it back, compare; and parse known bytes, craft
   them again, compare bytes.
5. **Compile with `-Wall -Wextra -Werror`** and fix the first error that mentions your file.

## Pick the idiom first

Every recipe below is compiled and run by CI (`tests/recipes.cpp`), so it is safe to copy even
when you cannot compile: start from the closest one rather than a hand-written byte loop. In a
checkout they are in `docs/RECIPES.md`; online at the URL under "Where to look".

| the format has... | use | recipe |
|---|---|---|
| a fixed header, bit fields | described struct + `nm::strct<T>()`; `nc::put_struct` | Describe once |
| type/length/value items | `length_data`, `many0`; `prefixed_with` | TLV lists |
| a CRC after a payload | `nm::with_crc<nm::crc32>(p, nm::be_u32)`; `c \| nc::with_crc<nm::crc32>(nc::put_be32)` | CRC trailer |
| chunks with a CRC each (PNG) | `flat_map` + `verify` + `many0` + `all_consuming` | Chunk stream |
| length/checksum fields to fill in | `nm::computed<T>` + `nc::framed_by` | Computed fields |
| a deliberately wrong field | `nm::keep<"field">()`, `overlay_mut<T>(...)->set<"f">(x)` | Bad packets |
| IPv4 / UDP (options, lengths, checksums, a broken copy) | described headers, `computed<T>`, `framed_by`, a custom context for the pseudo-header | IPv4 and UDP |
| magic, optional fields, counts | `nm::record_rules<T>` (`present_if_flag` for flag bits) + `parse_record` / `nc::put_record` | Records |
| a record, then a CRC over it | `nm::with_crc<Crc>(parse_record<T>(), le_u16)`; `nc::put_record(v) \| nc::with_crc<Crc>(nc::put_le16)` | Record + CRC |
| chunks whose CRC covers only part (PNG: type + data, not the length) | `nc::put_be32(len) + ((nc::put_lit(type) + nc::put_bytes(data)) \| nc::with_crc<nm::crc32>(nc::put_be32))`; reading: `with_crc<nm::crc32>(nm::pair(take(4), take(n)), be_u32)` inside `flat_map(be_u32, ...)` | Chunk stream |
| varints (LEB128, MIDI VLQ) | `uleb128<T>()`, `vlq<T>()`; `put_uleb128`, `put_vlq` | Varints |
| text (key=value, numbers) | `separated_list1`, `dec<T>()`, `double_` | Text |
| CSV rows | `separated_list1` inside `separated_list1`, `terminated(..., opt(chr('\n')))`, `all_consuming` | CSV |

## Minimal shape

```cpp
#include <nanom/nanom.hpp>
#include <nanom/craft.hpp>
namespace nm = nanom;
namespace nc = nanom::craft;

struct hdr { nm::be<std::uint16_t> type; nm::ubits<4> ver; nm::ubits<12> len; };
NANOM_DESCRIBE(hdr, type, ver, len);

// parse: result is {value, rest} or an error; render() shows offset, context and a hex caret
nm::input in = nm::from(buf);                  // buf: a named std::vector<std::uint8_t>
auto r = nm::context("hdr", nm::strct<hdr>())(in);
if (!r) { std::puts(r.error().render(in).c_str()); return; }
auto payload = nm::take(r->value.len)(r->rest);             // zero-copy nm::bytes

// craft: same struct, any body; to_vector returns expected<std::vector<std::byte>, encode_error>
auto out = nc::to_vector(nc::put_struct(hdr{0x0800, 1, 3}) + nc::put_lit("abc"));
```

## Most-used API

- Whole buffer: `auto r = nm::parse(p, buf);` → `expected<T, error>`, `*r` is the value, trailing
  bytes are an error; `nm::try_parse(p, buf)` → `std::optional<T>`. (Calling `p(in)` yourself gives
  `done{value, rest}`: `r->value`.)
- Input: `nm::from(v)` for a named `std::vector<uint8_t>` / `std::array`, `from(std::span<const std::byte>)`,
  `from(std::string_view)`;
  `nm::streaming(in)` when more data may arrive (`errk::incomplete`, `error().needed`).
- Bytes: `tag("..")`, `take(n)`, `take_while(pred)`, `take_until("..")`, `rest`, `eof`.
- Numbers: `u8`, `be_u16..be_u64`, `le_*`, `be_i*`, `be_f32/f64`, `uleb128<T>()`, `sleb128<T>()`,
  `vlq<T>(max_bytes)` (big-endian 7-bit groups, MIDI); text: `dec<T>()`, `hex<T>()`, `float_`,
  `double_` (`std::from_chars` rules: no leading `+`, accepts `inf`/`nan`), `finite_double` (rejects them).
- Sequence / branch / repeat: `seq` (→ `std::tuple`), `pair`, `preceded`, `terminated`, `delimited`,
  `alt` (common type), `many0`, `many1`, `count(p, n)`, `separated_list0/1`, `length_data(np)`,
  `length_value(np, p)`, `length_count(np, p)`, `fold_many0`.
- Modifiers: `map`, `map_res` (f returns optional/expected), `flat_map` (value → next parser),
  `opt`, `verify(p, pred)`, `cut`, `context("name", p)`, `recognize` (the bytes p read), `consumed`
  (bytes + value), `all_consuming`.
- Write side: `nc::put_*`, `+`, `nc::each(range, fn)`, `nc::when(cond, c)`, `nc::padded_to(n)`,
  `nc::write(c, sink)`, `nc::size_of(c)`, `nm::emit_record(v, sink)`, `nm::to_bytes(v)`,
  `nm::overlay_mut<T>(span)->set<"field">(x)` (patch in place, e.g. a deliberately bad checksum),
  `nc::put_record(v)` (a record as a crafter), `c | nc::with_crc<nm::crc32>(nc::put_be32)` (CRC trailer).
- Checksums (`<nanom/checksum.hpp>`, all take `std::span<const std::byte>`): every CRC preset is
  called the same way, `nm::crc32::compute(span)` / `nm::crc16_modbus::compute(span)` /
  `crc32c`, `crc16_ccitt_false`, ..., `crc_custom<T, Poly, Init, Reflected, XorOut>`; streaming:
  `nm::crc32{}.update(a).update(b).value()`. `compute` is overloaded, so it cannot be passed as a
  function: give `with_crc` the type (`with_crc<nm::crc16_modbus>`) or a lambda. Internet checksum: `nm::inet::checksum(span)`,
  `nm::inet::verify(span)` (true over a valid header), `nm::inet::pseudo_header_v4(src, dst, proto, len)`
  and `nm::inet::udp_checksum({pseudo, udp_hdr, payload})` (maps 0 to 0xFFFF).
- Your own parser when nothing fits (BCD, big-endian varints, ...): any lambda
  `[](nm::input in) -> nm::result<T> { ... }` returning `nm::done{value, rest}`, `nm::make_err(in, "what")`
  or `nm::unexp(r.error())`; it then composes with every combinator.
- Output: `nm::soa<T>` (columns), `nm::to_json(v)`, `nm::csv_row(v)`, `nm::avro_schema<T>()`.

## Gotchas (check these before compiling)

- **Every file that uses the short names must declare `namespace nm = nanom; namespace nc = nanom::craft;`
  after the includes; nanom does not define them for you.**
- `seq` not `tuple`; `chr` not `char`; `not_`; `float_`; error kinds are `errk::err`, `errk::fail`,
  `errk::incomplete`.
- `nm::from` takes `std::vector<std::uint8_t>`, `std::array`, and spans of `std::byte` or `std::uint8_t`,
  but not C arrays. Never a temporary container, e.g. `nm::from(std::vector<std::uint8_t>{...})` or
  `nm::from(std::string(...))`: the cursor dangles. Name the buffer first.
- `nm::bytes` converts implicitly to `std::span<const std::byte>`, so it passes directly to checksums,
  `nc::put_bytes`, `nm::from`. To copy into a vector: `std::vector<std::byte>(b.begin(), b.end())`.
  For text, `nm::as_str(b)`. `b[i]` is a `std::uint8_t`, not a `std::byte`.
- Match fixed bytes (magic, signature, sync) with `nm::tag("\xAA\x55")`, not a loop.
- `alt` branches must yield one type: map them into a `std::variant`.
- `many0(p)` fails if `p` can succeed without consuming input.
- Headers: `<nanom/nanom.hpp>` has every parser, but checksums need `<nanom/checksum.hpp>`; `nanom.hpp` is read-only: include `craft.hpp` / `emit.hpp` / `record.hpp` / `checksum.hpp` to write.
- `nc::put_u8(x)` / `put_be16(x)` fail with an `encode_error` when `x` does not fit; for lengths and
  counts prefer `prefixed_with`, `each_counted`, `record_rules` or `computed<T>`.
- A parser has a crafter for every value type (`put_be_f32`, `put_sleb128`, `put_bits<3, 13>`,
  `put_dec`, `put_cstr`, `put_variant`, ...): see the cheat sheet's "crafting counterparts".
- Negative tests: `nc::framed_by(hdr, nm::keep<"length">())` writes a wrong length on purpose.
- Specializations (`nm::computed<T>`, `nm::record_rules<T>`, `nm::wire_codec<T>`) go at global scope:
  close your namespace for them (`NANOM_DESCRIBE` does not need that).
- Initialize every field of a struct you write (computed fields too: `hdr{0xCAFE, 0, 0}`).

## Where to look

In a checkout: `docs/RECIPES.md`, `docs/GOTCHAS.md`, `docs/CRAFTING.md`, `examples/` (PNG, WAV, MIDI,
MQTT, DNS, ZIP, ...: each a complete program checked by ctest). Online:
- Tested recipes, both directions (TLV, type dispatch, CRC trailer, computed fields, bad packets,
  records, varints, streaming, text, columns):
  https://yoavbendor.github.io/nanom/RECIPES/
- All gotchas: https://yoavbendor.github.io/nanom/GOTCHAS/
- Everything in one fetch (docs + full single-header source):
  https://yoavbendor.github.io/nanom/llms-full.txt
- Single header for a quick start: https://yoavbendor.github.io/nanom/nanom-single.hpp
