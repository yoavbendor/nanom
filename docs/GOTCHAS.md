# Gotchas

The mistakes people (and AI assistants) make first, with the fix. Read this before writing your first
nanom parser; it is also the first section of `llms-full.txt`.

## Names

**Every file that uses the short names must declare `namespace nm = nanom; namespace nc = nanom::craft;`
after the includes; nanom does not define them for you.**

| you wrote | write | why |
|---|---|---|
| `nm::tuple(a, b)` | `nm::seq(a, b)` | clashes with `std::tuple`; yields a `std::tuple`, so use `std::get<I>` or structured bindings |
| `nm::char_('x')`, `nm::char('x')` | `nm::chr('x')` | `char` is a keyword |
| `nm::not(p)` | `nm::not_(p)` | `not` is a keyword |
| `nm::float(...)`, `nm::double(...)` | `nm::float_`, `nm::double_` | keywords |
| `nm::u32` for text digits | `nm::dec<std::uint32_t>()` / `nm::hex<...>()` | `nm::u8`, `nm::be_u16`, ... are **binary** parsers |
| `nm::errk::failure` / `errk::error` | `nm::errk::fail` / `nm::errk::err` | the three kinds are `err`, `fail`, `incomplete` |
| `nm::u8` as a type | `std::uint8_t` | `nm::u8` is a parser object, not a type |
| `nanom::craft::put_u8` everywhere | `namespace nm = nanom; namespace nc = nanom::craft;` | the convention every doc and example uses |

## Input

- **`nm::from()` takes:** `std::array<T, N>` of a 1-byte `T`, `std::span<const std::byte>` (so a
  `std::vector<std::byte>` too), `std::string_view`, `nm::bytes`, and `(pointer, length)` (not in the
  strict profile). **It does not take** a C array or a `std::vector<std::uint8_t>` directly: wrap
  them, e.g. `nm::from(std::as_bytes(std::span(vec)))`.
- **Don't parse a temporary string.** `nm::from(std::string("..."))` leaves the input pointing at
  freed memory once the statement ends. Bind the string to a variable first. The strict profile
  (`-DNANOM_STRICT=1`) makes this a compile error.
- **End of input is an ordinary error** by default, so `many0`/`alt`/`opt` simply stop there. Only
  inputs wrapped in `nm::streaming(...)` report `errk::incomplete` with the number of bytes needed.
- **Hand-written cursor code:** `input::operator[]` and `input::advance(n)` do not check bounds. Use
  `in.safe_at(i)` / `in.checked_advance(n)`, or better, a combinator.

## Values

- **`nm::bytes` is not a `std::span`** (it carries a stale-buffer check), but it converts implicitly to
  `std::span<const std::byte>`: pass it directly to checksums, `nc::put_bytes` and `nm::from`. It has
  `data()`, `size()`, `subspan()`, `operator[]` and iterators; for text, `nm::as_str(b)`.
- **`p(in)` yields `done{value, rest}`**: the value is `r->value`, not `*r`. For a whole buffer use
  `nm::parse(p, buf)`, where `*r` is the value and trailing bytes are an error.
- **`nm::crc32::compute` is an overload set**, so it cannot be passed as a function argument: write
  `nm::with_crc<nm::crc32>(...)`, or wrap it, `[](std::span<const std::byte> b) { return nm::crc32::compute(b); }`.
- **`nm::bytes[i]` is a `std::uint8_t`**, not a `std::byte`: compare it with `0x89` directly, no
  `std::to_integer`. To match a fixed signature, don't loop at all: `nm::tag("\x89PNG\r\n\x1a\n")`.
  Its iterators, though, yield `std::byte`: copy with `std::vector<std::byte>(b.begin(), b.end())`.
- **`be<T>` / `le<T>` / `ubits<N>` convert to plain integers implicitly** (`if (h.type == 0x0800)`,
  `int x = h.len;`). In `printf`, cast: `(unsigned)h.type`. Assign plain integers to them:
  `h.vid = 100;`.
- **Bit fields are msb0 (network order) by default.** For lsb0 hardware registers:
  `nm::ubits<4, nm::bit_order::lsb0>`.
- **`nm::double_` follows `std::from_chars`:** no leading `+`, and `inf` / `nan` are accepted;
  wrap it in `nm::verify` (or check the text first) when the format forbids them. `nm::finite_double`
  (and `nm::finite_float`) reject them.
- **`strct<T>(std::endian::big)`** sets the order of *plain* integer fields only; `be<>`/`le<>` fields
  keep their own.

## Checksums

- **`nm::crc32` is the zlib / PNG / Ethernet / gzip CRC-32** (check value `0xCBF43926`); `crc32c` is
  Castagnoli (iSCSI, ext4); `crc16_modbus`, `crc16_ccitt_false` and others are named after the
  catalogue entry; anything else is `crc_custom<T, Poly, Init, RefIn, XorOut>`.
- **One shot or streaming:** `nm::crc32::compute(span)`, or `nm::crc32{}.update(a).update(b).value()`
  when the covered bytes are in pieces (`update` takes a byte span or a `std::string_view`).
- **Verifying an Internet checksum:** `nm::inet::checksum(header)` over a header *including* its
  checksum field is `0` when the header is valid; `nm::inet::verify(header)` says the same as a bool.
  UDP/TCP: `nm::inet::udp_checksum({pseudo, hdr, payload})` with
  `pseudo = nm::inet::pseudo_header_v4(src, dst, 17, udp_len)` (a computed 0 is sent as `0xFFFF`).
- **Checksums are not in `nanom.hpp`:** include `<nanom/checksum.hpp>`. Every preset is called the
  same way (`nm::crc16_modbus::compute(span)`), and they all take `std::span<const std::byte>`.

## Combinators

- **`alt` branches must produce a common type.** Map each branch to a `std::variant` (see the
  [dispatch recipe](RECIPES.md#dispatch-on-a-type-field)).
- **`many0(p)` fails if `p` succeeds without consuming input** (as in nom), to stop infinite loops.
  Don't put `opt(...)` or `many0(...)` directly inside `many0`.
- **`cut(p)` stops backtracking**: inside `alt`, a failure after `cut` is reported instead of trying
  the next branch. That is what you want after a magic number or tag has matched.
- **`map_res(p, f)`:** `f` returns `std::optional<V>` or `expected<V, E>`; empty means "parse error
  here".
- **`verify(p, pred)`:** `pred` gets the parsed value; return `bool`.

## Structs

- **`NANOM_DESCRIBE(T, fields...)` goes after the struct**, in the struct's own namespace or at
  global scope (then with the qualified name, `NANOM_DESCRIBE(proto::hdr, a, b)`), listing *every*
  member in declaration order. Not in a different namespace, and not inside a function. Under C++26
  reflection it is not needed at all.
- **Specializations (`nm::computed<T>`, `nm::record_rules<T>`, `nm::wire_codec<T>`) go at global
  scope**, unlike `NANOM_DESCRIBE`: close your namespace for them,
  `template <> struct nm::computed<proto::hdr> { ... };`.
- **Initialize every field** when constructing a header to write, computed ones included
  (`hdr{0xCAFE, 0, 0}`): designated initializers that skip fields trigger
  `-Wmissing-field-initializers` under `-Wextra -Werror`.

## Writing

- **Include the write side explicitly.** `<nanom/nanom.hpp>` is read-only. Add `<nanom/craft.hpp>`
  (composing frames), `<nanom/emit.hpp>` (struct ↔ bytes, `overlay_mut`), `<nanom/record.hpp>`
  (variable-length records), `<nanom/checksum.hpp>` (CRCs, Internet checksum).
- **Crafters and parsers are separate vocabularies.** Crafters live in `nanom::craft`
  (`namespace nc = nanom::craft;`), join with `+`, and wrap with `|` adaptors (`body |
  nc::framed_by(hdr)`). A crafter is never a parser, and a parser is never a crafter.
- **`nc::put_u8` / `put_be16` / ... check the range**: `nc::put_u8(v.size())` with 300 elements is
  an `encode_error` ("an integer value wider than its wire width"), not a silent 44. Negative values
  down to the signed minimum are written as two's complement, so `put_be16(-2)` is `FF FE`. For
  counts and lengths, `nc::each_counted`, `body | nc::prefixed_with(...)`, `record_rules` and
  `computed<T>` write the number for you.
- **In a record, every field whose size is not fixed needs a rule**: a `std::vector`, `std::string`
  or byte vector needs `counted_by`, `sized_by` or `until`; a `std::optional` needs `present_if`; a
  `std::variant` needs `variant_on`. The `static_assert` names the rule that is missing.
- **Crafters keep references, like parsed views.** `nc::put_lit(s)`, `put_bytes(v)` and `each(v, fn)`
  remember where `s` and `v` are and read them when the crafter is written. Build crafters from
  variables that outlive the write, never from temporaries: `put_lit(opt.value_or(""))` reads a
  destroyed string. View into the object itself instead (`opt ? std::string_view(*opt) : ""`).
  Building and writing in one expression, `nc::to_vector(nc::put_lit(std::string(...)))`, is safe.
- **`nc::to_vector(c)` returns `expected<std::vector<std::byte>, encode_error>`**: check it, then use
  `*v`. Writing fails, rather than truncating, when a value does not fit its field.
- **Computed fields see the payload only through a frame.** `nc::put_struct(h)` alone computes
  lengths and checksums with an empty payload; use `payload | nc::framed_by(h)` (or `emit_frame`).
- **Deliberately wrong values** (negative tests): `nc::framed_by(hdr, nm::keep<"length">())` writes
  the length you put in `hdr` instead of computing it (the other computed fields still are); or
  patch any field afterwards with `nm::overlay_mut<T>(span)->set<"field">(value)`. See the
  [bad-packet recipe](RECIPES.md#bad-packets-for-negative-tests).
- **`vlq` is not `uleb128`**: both are 7 bits per byte, but `vlq` (MIDI, ASN.1 OIDs, Git) puts the
  most significant group first. `nc::put_vlq` / `nm::vlq<T>()` vs `nc::put_uleb128` / `nm::uleb128<T>()`.

## Build

- **C++23 is required**: `-std=c++23` with gcc ≥ 13 or clang ≥ 18.
- **Compile errors are long template traces.** Read from the first `error:` line that mentions your
  file; the usual causes are a missing `NANOM_DESCRIBE`, a member missing from it, or a non-parser
  passed to a combinator.
