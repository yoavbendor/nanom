# nom → nanom cheat sheet

Everything lives in `namespace nanom` (alias it: `namespace nm = nanom;`).
A parser is any callable `(nm::input) -> nm::result<T>`; `result` is
`{value, rest}` on success. Combinators take parsers by value and return
lambdas — compose freely, `constexpr` all the way.

```cpp
nm::input in = nm::from(buf, len);        // or from(span), from(string_view)
auto r = parser(in);
if (!r) std::puts(r.error().render(in).c_str());
else    use(r->value, r->rest);
```

## Renamed (C++ keywords / clarity) — everything else is the nom name

| nom | nanom | why |
|---|---|---|
| `tuple((a,b,c))` | `seq(a,b,c)` | std::tuple clash |
| `char('x')` | `chr('x')` | keyword |
| `not(p)` | `not_(p)` | keyword |
| `u8` (parser) | `u8` ✓ (also `be_u8`/`le_u8`) | |
| `float`/`double` (text) | `float_` / `double_` | keywords |
| finite-only `float`/`double` (text) | `finite_float` / `finite_double` (`inf`, `nan` are errors) | nanom only |
| `nom::character::complete::u32` (text int) | `dec<uint32_t>()` | clearer |
| `hex_u32` | `hex<uint32_t>()` | generalized |
| `bits::take(n)` | `take_bits<T>(n)` | value type explicit |
| `bits::tag(pat,n)` | `tag_bits(pat,n)` | |
| `bits::bytes(p)` | `bytes_(p)` | name clash with `nm::bytes` |
| `map_res` | `map_res` ✓ (f returns `std::optional`) | no Rust Result |
| streaming vs complete modules | one set; `nm::streaming(in)` opts in | see below |

## bytes

`tag("...")` `tag_no_case` `take(n)` `take_while` `take_while1`
`take_while_m_n` `take_till` `take_till1` `take_until` `is_a` `is_not`
— byte predicates get `std::uint8_t`; results are zero-copy `nm::bytes`
(`nm::as_str(b)` views as text).

## character

`chr` `satisfy` `one_of` `none_of` `anychar` `alpha0/1` `digit0/1`
`hex_digit0/1` `oct_digit0/1` `alphanumeric0/1` `space0/1` `multispace0/1`
`newline` `tab` `crlf` `line_ending` `not_line_ending`
— return `char` / `std::string_view` (zero-copy).

## sequence

`seq` `pair` `separated_pair` `preceded` `terminated` `delimited`

## branch

`alt(p...)` — same value type, backtracks on error, stops on `cut` failure;
reports the error that got **furthest** (better than nom).
`alt(range)` — nom 8's `alt([p1, p2])`: the same rules over a list built at run time
(a vector of `nm::dyn<T>`, or an array of same-typed parsers). An empty list fails at the input.
`permutation(p...)` — any order, tuple in declaration order.

## multi

`many0` `many1` `many_m_n` `many_till` `count` `separated_list0`
`separated_list1` `fold_many0` `fold_many1` `fold_many_m_n`
`length_data` `length_value` `length_count`
— collect into `std::vector`; fold variants allocate nothing.
**`fold_many0`/`fold_many1`/`fold_many_m_n` accept both styles**: mutating
`[](Acc& acc, O v) { acc += v; }` (void) AND Rust-style functional
`[](Acc acc, O v) { return acc + v; }` (assigning the returned accumulator).

## combinator

`map` `map_res` `map_opt` `map_parser` `flat_map` `opt` `cond` `peek` `not_`
`recognize` `consumed` `value` `verify` `success` `fail` `cut` `complete`
`all_consuming` `into<T>` `eof` `rest` `rest_len` `context("label", p)`
`with_crc<Crc>(p, crc_p)` (a checked CRC trailer; not in nom) · whole buffer: `parse(p, buf)` / `try_parse(p, buf)`

## number

`be_u8..be_u64` (`+ be_u24, be_u48`), `le_*`, `be_i*`, `le_i*`,
`be_f32/f64`, `le_f32/f64`, `ne_*` (native), `u8`, `i8`,
`uint_<T>(std::endian)` — **runtime** byte order (ELF trick; not in nom).
Text: `dec<T>()`, `hex<T>()`, `float_`, `double_`.

## bits

`bits(bp)` enters bit mode, `bseq(...)` sequences bit parsers,
`take_bits<T>(n [, order])`, `tag_bits(pat, n)`, `bool_bit()`, `bytes_(p)`.
Orders: `bit_order::msb0` (default, network; nom's only mode) and
`bit_order::lsb0` (register layouts) — mixable per field.

## errors (nom: Err::Error / Failure / Incomplete)

- `errk::err` — recoverable, `alt`/`opt`/`many*` backtrack over it.
- `errk::fail` — from `cut(p)`: propagates through everything.
- `errk::incomplete` — only on `nm::streaming(in)` inputs; `error().needed`
  says how many bytes to fetch. Default inputs treat end-of-input as `err`
  (nom's *complete* behavior — no `::complete::` module split needed).
- `error().render(in)` ≈ nom `convert_error`: offset, context chain, hex
  caret. Errors are POD; nothing allocates until you render.

## crafting counterparts

Writing uses its own vocabulary in `nanom::craft` (`#include <nanom/craft.hpp>`,
`namespace nc = nanom::craft;`). Crafters join with `+` and run with `nc::write(c, sink)`,
`nc::to_vector(c)` or `nc::size_of(c)`. More in [Crafting](CRAFTING.md); which modules are two-way
is in [Read ↔ write symmetry](SYMMETRY.md).

| parse | craft |
|---|---|
| `u8`, `be_u16` `be_u24` `be_u32` `be_u48` `be_u64`, `le_*` | `nc::put_u8`, `nc::put_be16` `put_be24` `put_be32` `put_be48` `put_be64`, `nc::put_le*`; a value that does not fit the width is an `encode_error` |
| `be_i*`, `le_i*` | the same `put_*`: a negative value is written as two's complement |
| `be_f32` `be_f64` `le_f32` `le_f64` | `nc::put_be_f32` `put_be_f64` `put_le_f32` `put_le_f64` |
| `uleb128<T>()`, `varint_u32` / `varint_u64` | `nc::put_uleb128(v)` |
| `sleb128<T>()`, `zigzag_varint<T>()`, `vlq<T>()` (MIDI, most significant group first) | `nc::put_sleb128(v)`, `nc::put_zigzag(v)`, `nc::put_vlq(v)` |
| `bits(bseq(take_bits<T>(3), ...))` | `nc::put_bits<3, 1, 12>(a, b, c)`; `nc::put_bits_lsb0<...>` for `bit_order::lsb0` |
| `dec<T>()`, `hex<T>()`, `double_` | `nc::put_dec(v)`, `nc::put_hex(v [, min_digits])`, `nc::put_float(v)` |
| `terminated(take_until("\0"), tag("\0"))` (C string) | `nc::put_cstr(s)` |
| `tag("...")` | `nc::put_lit("...")` |
| `take(n)`, `rest` | `nc::put_bytes(span)` |
| `length_data(np)`, `length_value(np, p)` | `body \| nc::prefixed_with(nc::put_be16)` (any fixed-width `put_*`) |
| `length_count(np, p)` | `nc::each_counted(nc::put_be16, v, fn)` (a count too large for the prefix is an error) |
| `seq`, `pair`, `preceded`, `terminated`, `delimited` | `a + b + c`, `nc::cat(a, b, c)` |
| `many0`, `count`, `separated_list0` | `nc::each(range, [](auto& x) { return crafter; })` |
| `opt(p)`, `cond(b, p)` | `nc::when(b, c)` |
| `alt(...)` into a `std::variant` | `nc::put_variant(v, fn)`: `fn` gets the active alternative and returns its crafter ([recipe](RECIPES.md#dispatch-on-a-type-field)) |
| skipping padding | `nc::put_pad(n [, fill])`, `body \| nc::padded_to(n)`, `nc::align_to(n, body)` |
| `strct<T>()`, `overlay<T>()` | `nc::put_struct(v)`, `nm::to_bytes(v)`, `nm::emit(v, span)`; in place: `nm::overlay_mut<T>(span)->set<"f">(x)` |
| `verify_computed<T>(wire)` | `nm::computed<T>` + `body \| nc::framed_by(hdr)` fill lengths and checksums in; `nc::framed_by(hdr, nm::keep<"length">())` writes the value you gave instead (negative tests) |
| `parse_record<T>()` | `nm::emit_record(v, sink)`, `nm::record_size(v)` |
| errors: `error`, `render(in)` | `encode_error{what, message, field}` |

## runtime composition (nom: `Rc<dyn Fn>`) — `<nanom/dyn.hpp>`

For layouts read at run time (schemas, configs, protocol descriptions). Details and benchmark:
[RUNTIME_COMPOSE.md](RUNTIME_COMPOSE.md).

```cpp
nm::dyn<std::uint64_t> p = nm::be_u16;          // any parser converts (no narrowing); two words
nm::dyn<std::uint64_t> q = nm::map(nm::u8, f);  // copies: non-atomic refcount; calls: one indirect call
nm::alt(vec)                                     // first success over a runtime list
nm::seq(vec)  nm::seq_fold(vec, init, f)         // all, in order: std::vector<T> / folded
nm::length_fold(nm::u8, p, init, f)              // count prefix, then count p's folded; init(n) or init()
nm::dispatch(nm::u8, arms[, otherwise])          // arms: range of {key, parser}; 256-slot table for
nm::dispatch<T>(key, {{1, p}, {2, q}})           //   1-byte keys, dense / sorted table otherwise
nm::recursive<T>([](nm::dyn<T> self) { ... })    // recursive grammars; self is non-owning
```
A grammar is kept alive by its root handle. Build it on one thread; call it from any number of threads.

## beyond nom: structs, schemas, columns

Everything above (the pure nom parallel) is in `<nanom/nom.hpp>` — include just that for the parser
alone. The reflection + schema + SoA extras below layer on top and arrive via the `<nanom/nanom.hpp>`
umbrella (or `reflect.hpp` / `schema.hpp` / `soa.hpp` individually).

```cpp
struct hdr { nm::be<uint16_t> a; nm::ubits<4> hi; nm::ubits<4> lo; nm::le<uint32_t> b; };
NANOM_DESCRIBE(hdr, a, hi, lo, b);           // C++23: after the struct, wire order
                                             // C++26 (P2996): DELETE this line — eligible
                                             //   structs auto-describe (nanom26.hpp)

nm::strct<hdr>()          // Parser<hdr>: by value.  strct<hdr>(std::endian::big)
                          //   sets the order of *plain* int fields at runtime
nm::overlay<hdr>()        // Parser<view<hdr>>: zero-copy, decode on access
view.get<"a">()           // host-order value; typo -> compile error
nm::wire_size_v<hdr>      // bytes on the wire (layout checked at compile time)

nm::schema_of<hdr>()      // walkable schema tree
nm::arrow_format(field)   // "S", "w:6", "+s"… (nanoarrow / lance)
nm::avro_schema<hdr>()    // Avro JSON
nm::to_json(v)  nm::csv_header<hdr>()  nm::csv_row(v)

nm::soa<hdr> t(65536);    // columnar accumulator, sealed in chunks
t.push(v);
t.for_each_chunk([](auto& ch) {
  ch.col(i);              // contiguous bytes -> ArrowBufferAppend
  ch.template as<uint16_t>(0);   // typed span
});
```

Field types for described structs: plain ints/floats (endianness from
`strct<T>(order)`), `nm::be<T>` / `nm::le<T>`, `nm::ubits<N[,order]>` /
`nm::ibits<N[,order]>` (runs must end byte-aligned — compile-checked),
`std::array<T,N>`, nested described structs.

## raw records from a JSON layout description (`<nanom/layout.hpp>`)

```cpp
namespace lay = nanom::layout;
auto desc = lay::load_description("desc.jsonl").value();   // {"raw_file","scalar_name","bit_offset","bit_width","type"} per line
auto plan = lay::plan::compile(desc, "/proc/app/devices.raw", &enums, {.stride = 59032}).value();
auto t    = lay::decode(plan, bytes).value();               // table: t.column<int32_t>("A.b[1].c")
auto sel  = plan.select({"MEIO::IOAppDevices._uartWrite."}).value();   // exact | subtree | prefix | glob
auto tp   = lay::decode(plan, bytes, sel).value();          // costs only what is selected
auto h    = plan.find("GFI.brain_type").value();            // handle: rec.get<int>(h), rec[h].enum_name()
lay::export_jsonl(plan, bytes, sink, sel);  lay::export_csv(...);  lay::export_arrow(std::move(t), &schema, &array);
```
How to use it (two flavors, enums, alignment): [LAYOUT_GUIDE.md](LAYOUT_GUIDE.md). Details, rules (stride, bit order, name tree) and benchmarks: [LAYOUT.md](LAYOUT.md).
