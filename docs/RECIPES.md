# Recipes

Short, complete answers to common binary-format problems, most of them **in both directions**
(parse *and* craft). Every block on this page is copied from
[`tests/recipes.cpp`](https://github.com/yoavbendor/nanom/blob/main/tests/recipes.cpp), which ctest
builds and runs (in the default and the strict profile). CI fails if the page and the file ever
differ, so the code here compiles and works as shown.

Common setup: `#include <nanom/nanom.hpp>` (parsing), `#include <nanom/craft.hpp>` (crafting),
`namespace nm = nanom; namespace nc = nanom::craft;`. Things that trip people up are in
[Gotchas](GOTCHAS.md).

| problem | recipe |
|---|---|
| a header struct, both ways | [Describe once](#describe-once-parse-and-craft) |
| type / length / value lists | [TLV](#tlv-lists) |
| a type byte selects the message | [Dispatch](#dispatch-on-a-type-field) |
| a CRC after the payload | [CRC trailer](#crc-trailer) |
| a file of chunks, each with its own CRC (PNG, RIFF-like) | [Chunk stream](#chunk-stream) |
| length and checksum fields filled in when writing | [Computed fields](#computed-length-and-checksum) |
| deliberately broken packets | [Bad packets](#bad-packets-for-negative-tests) |
| IPv4 + UDP: options, computed lengths and checksums, a broken copy | [IPv4 and UDP](#ipv4-and-udp) |
| magic, optional parts, length- and count-prefixed fields | [Records](#variable-length-records) |
| a record followed by a CRC over it | [Record + CRC](#record-with-a-crc-trailer) |
| LEB128 / protobuf varints | [Varints](#varints) |
| good error messages | [Errors](#errors-that-point-at-the-problem) |
| data that arrives in pieces | [Streaming](#streaming) |
| text | [Text](#text) |
| CSV rows of numbers | [CSV](#csv) |
| many records → Arrow columns, JSON, CSV | [Columns](#columns-schemas-and-dumps) |
| something no combinator does (BCD, MIDI varints, ...) | [Your own parser](#your-own-parser) |

## Describe once: parse and craft

The struct is the format: field order, widths, endianness (`be<>`/`le<>`) and bit fields (`ubits<>`).
`strct<T>()` parses it, `nc::put_struct(v)` writes it.

<!-- snippet: tests/recipes.cpp#tour -->
```cpp
#include <nanom/nanom.hpp>
#include <nanom/craft.hpp>      // only if you also write bytes
namespace nm = nanom;
namespace nc = nanom::craft;

struct vlan_tag {                         // describe the wire format once, as a struct
  nm::ubits<3>          pcp;              // bit fields, network (msb0) order
  nm::ubits<1>          dei;
  nm::ubits<12>         vid;
  nm::be<std::uint16_t> eth_type;         // big-endian on the wire
};
NANOM_DESCRIBE(vlan_tag, pcp, dei, vid, eth_type);  // after the struct; not needed under C++26

bool tour() {
  // parse: bytes -> struct (or an error that points at the offending byte)
  const std::array<std::uint8_t, 4> wire = {0xA0, 0x64, 0x08, 0x00};
  nm::input in = nm::from(wire);
  auto r = nm::strct<vlan_tag>()(in);
  if (!r) { std::puts(r.error().render(in).c_str()); return false; }
  vlan_tag tag = r->value;                // tag.vid == 100, tag.eth_type == 0x0800

  // craft: struct -> bytes, with the same description
  tag.vid = 200;
  auto bytes = nc::to_vector(nc::put_struct(tag));                 // {0xA0, 0xC8, 0x08, 0x00}
  auto back  = nm::strct<vlan_tag>()(nm::from(*bytes));            // round trip
  return back && back->value.vid == 200u && back->value.eth_type == 0x0800;
}
```

## TLV lists

<!-- snippet: tests/recipes.cpp#tlv -->
```cpp
struct tlv { std::uint8_t type; nm::bytes value; };

// parse: type(1) len(1) value(len), repeated to the end of the input
auto tlv_parser = nm::map(nm::pair(nm::u8, nm::length_data(nm::u8)),
                          [](auto p) { return tlv{p.first, p.second}; });
auto tlvs_parser = nm::all_consuming(nm::many0(tlv_parser));

// craft: the inverse, from a list of (type, value)
auto craft_tlvs(const std::vector<tlv>& items) {
  return nc::each(items, [](const tlv& t) {
    std::span<const std::byte> value(t.value.data(), t.value.size());
    return nc::put_u8(t.type) + (nc::put_bytes(value) | nc::prefixed_with(nc::put_u8));
  });
}
```

## Dispatch on a type field

`alt` tries each branch; `tag` fails without consuming, so the next branch sees the same bytes. All
branches must produce the same type, here a `std::variant`.

<!-- snippet: tests/recipes.cpp#dispatch -->
```cpp
struct ping { nm::be<std::uint32_t> seq; };
NANOM_DESCRIBE(ping, seq);
struct move_to { nm::be<std::int16_t> x, y; };
NANOM_DESCRIBE(move_to, x, y);
using message = std::variant<ping, move_to>;

// parse: a type byte selects the body; unknown types are an error at that byte
auto message_parser = nm::alt(
    nm::preceded(nm::tag("\x01"), nm::map(nm::strct<ping>(), [](ping p) { return message{p}; })),
    nm::preceded(nm::tag("\x02"), nm::map(nm::strct<move_to>(), [](move_to m) { return message{m}; })));

// craft: std::visit writes the matching type byte + body
auto craft_message(const message& m) {
  return std::visit([](const auto& body) {
    const std::uint8_t type = std::is_same_v<std::decay_t<decltype(body)>, ping> ? 1 : 2;
    return nc::to_vector(nc::put_u8(type) + nc::put_struct(body));
  }, m);
}
```

## CRC trailer

`recognize(p)` gives back the bytes `p` consumed, which is exactly what a CRC covers. The CRC
presets (`crc32` = zlib/PNG, `crc32c`, `crc16_modbus`, …, `crc_custom<…>`) are in `<nanom/checksum.hpp>`;
for bytes in pieces, `nm::crc32{}.update(a).update(b).value()`.

<!-- snippet: tests/recipes.cpp#crc_trailer -->
```cpp
// payload_len(be16) payload crc32(be32) — the CRC covers the length and the payload
auto checked_frame = nm::verify(
    nm::pair(nm::recognize(nm::length_data(nm::be_u16)), nm::be_u32),
    [](const auto& p) {
      std::span<const std::byte> covered(p.first.data(), p.first.size());
      return p.second == nm::crc32::compute(covered);
    });

auto craft_checked(std::span<const std::byte> payload) {
  auto body = nc::to_vector(nc::put_bytes(payload) | nc::prefixed_with(nc::put_be16));
  return nc::to_vector(nc::put_bytes(*body) + nc::put_be32(nm::crc32::compute(*body)));
}
```

## Chunk stream

A signature, then chunks until the end: `flat_map` reads the length and builds the parser for the
rest of the chunk, `verify` checks its CRC, and `many0` + `all_consuming` take chunks to the end of
the input. The crafter is the same layout with `put_*`.

<!-- snippet: tests/recipes.cpp#chunk_stream -->
```cpp
// PNG-style file: an 8-byte signature, then chunks of length(be32) type(4) data crc32(be32),
// the CRC over type and data
constexpr std::string_view png_sig{"\x89PNG\r\n\x1a\n", 8};
struct png_chunk {
  std::string_view type;
  nm::bytes data;
};
inline std::span<const std::byte> as_span(nm::bytes b) { return {b.data(), b.size()}; }

auto chunk_parser = nm::flat_map(nm::be_u32, [](std::uint32_t n) {
  auto body = nm::verify(nm::seq(nm::take(4), nm::take(n), nm::be_u32), [](const auto& t) {
    auto& [type, data, crc] = t;
    return crc == nm::crc32{}.update(as_span(type)).update(as_span(data)).value();
  });
  return nm::map(body, [](const auto& t) { return png_chunk{nm::as_str(std::get<0>(t)), std::get<1>(t)}; });
});
auto png_parser = nm::all_consuming(nm::preceded(nm::tag(png_sig), nm::many0(chunk_parser)));

auto craft_chunk(std::string_view type, std::span<const std::byte> data) {
  const auto crc = nm::crc32{}.update(std::as_bytes(std::span(type))).update(data).value();
  return nc::put_be32(std::uint32_t(data.size())) + nc::put_lit(type) + nc::put_bytes(data) +
         nc::put_be32(crc);
}
// usage: nc::to_vector(nc::put_lit(png_sig) + craft_chunk("IHDR", ihdr) + craft_chunk("IEND", {}))
```

## Computed length and checksum

Declare once which fields are computed. Writing fills them in (`framed_by` writes the header in
front of the body and fills in after the body is written); reading can check them with
`verify_computed`.

<!-- snippet: tests/recipes.cpp#computed -->
```cpp
struct msg_hdr {
  nm::be<std::uint16_t> magic;
  nm::be<std::uint16_t> length;           // header + payload, filled in when writing
  nm::be<std::uint16_t> csum;             // over the header, filled in when writing
};
NANOM_DESCRIBE(msg_hdr, magic, length, csum);

template <> struct nm::computed<msg_hdr> {
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const msg_hdr&, const nm::emit_ctx& c) { return 6 + c.payload.size(); }),
      nm::checksum<"csum">([](std::span<const std::byte> h, const nm::emit_ctx&) {
        return nm::crc16_ccitt_false::compute(h);
      })};
};

auto craft_msg(std::string_view text) {   // header + payload, length and csum computed
  return nc::to_vector(nc::put_lit(text) | nc::framed_by(msg_hdr{0xCAFE, 0, 0}));
}
bool msg_is_valid(std::span<const std::byte> wire) {   // reading side: check them
  return nm::verify_computed<msg_hdr>(wire.first(6), nm::emit_ctx{wire.subspan(6)});
}
```

## Bad packets for negative tests

`overlay_mut<T>` edits fields in place in an existing buffer, with no re-encoding: the way to make a
frame that is wrong in exactly one field.

<!-- snippet: tests/recipes.cpp#bad_packet -->
```cpp
// Negative testing: craft a valid frame, then break one field on purpose.
std::vector<std::byte> craft_bad_checksum() {
  auto wire = *craft_msg("hello");
  auto hdr = nm::overlay_mut<msg_hdr>(std::span(wire).first(6));
  (void)hdr->set<"csum">(0xDEAD);         // in place, nothing else changes
  return wire;                            // msg_is_valid(wire) == false
}

// Or keep a value you choose while the rest is computed: a wrong length with a correct checksum.
auto craft_bad_length() {
  return nc::to_vector(nc::put_lit("hello") | nc::framed_by(msg_hdr{0xCAFE, 999, 0}, nm::keep<"length">()));
}
```

## IPv4 and UDP

The network case in full. The headers are described from the RFC diagrams. Writing fills in both
lengths and both checksums (the UDP one through a context that carries the pseudo-header's
addresses). A broken copy is a good datagram with one field patched. Reading takes the fixed
struct, then the options and payload that its fields size.

<!-- snippet: tests/recipes.cpp#ipv4_udp -->
```cpp
// IPv4 (RFC 791) and UDP (RFC 768) headers, described once from the RFC diagrams
struct ipv4_header {
  nm::ubits<4> version, ihl;                    // ihl: header length in 32-bit words
  nm::ubits<6> dscp;
  nm::ubits<2> ecn;
  nm::be<std::uint16_t> total_length, ident;
  nm::ubits<3> flags;
  nm::ubits<13> frag_offset;
  std::uint8_t ttl, protocol;
  nm::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};
NANOM_DESCRIBE(ipv4_header, version, ihl, dscp, ecn, total_length, ident, flags, frag_offset, ttl,
               protocol, checksum, src, dst);
struct udp_header { nm::be<std::uint16_t> src_port, dst_port, length, checksum; };
NANOM_DESCRIBE(udp_header, src_port, dst_port, length, checksum);

// Writing: lengths and checksums are computed. The UDP checksum covers a pseudo-header with the IP
// addresses, which the UDP header does not carry, so UDP gets its own context (nanom fills payload).
struct udp_ctx {
  std::span<const std::byte> payload{};
  std::array<std::uint8_t, 4> src{}, dst{};
};
template <> struct nm::computed<ipv4_header> {
  static constexpr auto fields = std::tuple{
      nm::calc<"total_length">([](const ipv4_header& h, const nm::emit_ctx& c) { return h.ihl * 4 + c.payload.size(); }),
      nm::checksum<"checksum">([](std::span<const std::byte> hdr, const nm::emit_ctx&) { return nm::inet::checksum(hdr); })};
};
template <> struct nm::computed<udp_header> {
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const udp_header&, const udp_ctx& c) { return 8 + c.payload.size(); }),
      nm::checksum<"checksum">([](std::span<const std::byte> hdr, const udp_ctx& c) {
        const auto pseudo = nm::inet::pseudo_header_v4(c.src, c.dst, 17, std::uint16_t(8 + c.payload.size()));
        return nm::inet::udp_checksum({pseudo, hdr, c.payload});   // a computed 0 is sent as 0xFFFF
      })};
};

auto craft_udp_ipv4(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst, std::uint16_t sport,
                    std::uint16_t dport, std::uint16_t ident, std::span<const std::byte> payload) {
  const ipv4_header ip{4, 5, 0, 0, 0, ident, 0, 0, 64, 17, 0, src, dst};   // computed fields: 0
  const udp_header udp{sport, dport, 0, 0};
  // inside out: each framed_by writes its header in front of what is already there
  return nc::to_vector(nc::put_bytes(payload) | nc::framed_by(udp, udp_ctx{{}, src, dst}) | nc::framed_by(ip));
}

// Negative test: a datagram from craft_udp_ipv4 with its IPv4 checksum off by one, the rest intact.
std::vector<std::byte> with_bad_ip_checksum(std::vector<std::byte> wire) {
  auto ip = nm::overlay_mut<ipv4_header>(std::span(wire).first(20));
  (void)ip->set<"checksum">(std::uint16_t(ip->get<"checksum">() + 1));   // patched in place
  return wire;
}

// Reading, options included: a fixed struct, then the parts its fields size.
struct ipv4_packet {
  ipv4_header hdr;
  nm::bytes options, payload;
};
nm::result<ipv4_packet> parse_ipv4(nm::input in) {
  auto h = nm::strct<ipv4_header>()(in);
  if (!h) return nm::unexp(h.error());
  const std::size_t hlen = h->value.ihl * 4u, total = h->value.total_length;
  if (h->value.version != 4 || hlen < 20 || total < hlen) return nm::make_err(in, "IPv4: version 4, IHL >= 5");
  auto header = nm::take(hlen)(in);                       // the whole header, options included
  if (!header) return nm::unexp(header.error());
  if (!nm::inet::verify(std::span<const std::byte>(header->value.data(), hlen)))
    return nm::make_err(in.advance(10), "IPv4 header checksum");
  auto payload = nm::take(total - hlen)(header->rest);   // bytes after total_length stay in rest
  if (!payload) return nm::unexp(payload.error());
  return nm::done{ipv4_packet{h->value, header->value.subspan(20), payload->value}, payload->rest};
}
```

## Variable-length records

`record_rules<T>` declares magic values, optional parts and length/count fields once;
`parse_record<T>()` and `emit_record(v, sink)` both follow them, and writing fills in the
magic, length and count fields.

<!-- snippet: tests/recipes.cpp#record -->
```cpp
struct ext_info { nm::be<std::uint32_t> timestamp; };
NANOM_DESCRIBE(ext_info, timestamp);

struct sensor_pkt {                       // a variable-length record, described once
  std::array<std::uint8_t, 2>   sync;     // always AA 55
  std::uint8_t                  flags;    // bit 0: ext present
  nm::be<std::uint16_t>         payload_len;
  std::uint8_t                  count;
  std::optional<ext_info>       ext;
  std::vector<std::byte>        payload;
  std::vector<nm::be<std::uint16_t>> samples;
};
NANOM_DESCRIBE(sensor_pkt, sync, flags, payload_len, count, ext, payload, samples);

template <> struct nm::record_rules<sensor_pkt> {
  static constexpr auto rules = std::tuple{
      nm::magic<"sync">(std::array<std::uint8_t, 2>{0xAA, 0x55}),
      nm::present_if<"ext">([](const sensor_pkt& p) { return (p.flags & 1u) != 0; }),
      nm::sized_by<"payload", "payload_len">(),
      nm::counted_by<"samples", "count">()};
};

// both directions from the same description; magic, payload_len and count are filled in for you
auto sensor_parser = nm::parse_record<sensor_pkt>();
auto craft_sensor(const sensor_pkt& p) {
  std::vector<std::byte> out;
  nm::vector_sink sink{&out};
  return nm::emit_record(p, sink) ? std::optional(out) : std::nullopt;
}
```

Tagged unions, terminated strings and lists, nested records and offsets are rules too:
`variant_on<"body", "type">(tags...)` picks a `std::variant` alternative by a tag field (a last
byte-vector alternative takes unknown tags), `until<"f">("\0")` reads up to a terminator,
`until<"f">()` to the end of the input or of the field's `sized_by` window, and
`offset_of<"f", "off">()` starts a field where an offset field says. Elements and alternatives may be
records themselves. Writing fills every tag, length, count and offset in.

<!-- snippet: tests/recipes.cpp#record_union -->
```cpp
struct key_val {                              // "key\0value\0"
  std::string key, value;
};
NANOM_DESCRIBE(key_val, key, value);
template <> struct nm::record_rules<key_val> {
  static constexpr auto rules = std::tuple{nm::until<"key">("\0"), nm::until<"value">("\0")};
};

struct heartbeat { nm::be<std::uint32_t> uptime; };
NANOM_DESCRIBE(heartbeat, uptime);

struct framed_msg {                            // [type][len][body: len bytes, chosen by type]
  std::uint8_t type;
  nm::be<std::uint16_t> len;
  std::variant<heartbeat, std::vector<key_val>, std::vector<std::byte>> body;  // last: unknown types
};
NANOM_DESCRIBE(framed_msg, type, len, body);

template <> struct nm::record_rules<framed_msg> {
  static constexpr auto rules = std::tuple{
      nm::sized_by<"body", "len">(),          // a list in a sized window runs to its end
      nm::variant_on<"body", "type">(1, 2)};  // type 1: heartbeat, 2: key_vals, other: raw bytes
};
// emit_record fills in type and len; parse_record<framed_msg>() picks the alternative from type
```

## Record with a CRC trailer

A CRC over a record is not a record rule. Wrap the record parser in `consumed(p)`, which yields
the bytes `p` read along with its value, and check the CRC over those bytes with `verify`. To
write, emit the record, then append the CRC of what was emitted.

<!-- snippet: tests/recipes.cpp#record_crc -->
```cpp
// sync AA 55, then a record, then CRC-16/MODBUS over the record, little-endian
struct telemetry {
  std::uint8_t node;
  std::uint8_t flags;                               // bit 0: timestamp present (keep it in step)
  std::optional<nm::be<std::uint32_t>> timestamp;
  std::uint8_t count;
  std::vector<nm::be<std::int16_t>> samples;
};
NANOM_DESCRIBE(telemetry, node, flags, timestamp, count, samples);
template <> struct nm::record_rules<telemetry> {
  static constexpr auto rules = std::tuple{
      nm::present_if<"timestamp">([](const telemetry& r) { return (r.flags & 1u) != 0; }),
      nm::counted_by<"samples", "count">()};
};

// consumed(p) yields {the bytes p read, its value}: the CRC is checked over exactly those bytes
auto telemetry_frame = nm::map(
    nm::verify(nm::preceded(nm::tag("\xAA\x55"),
                            nm::pair(nm::consumed(nm::parse_record<telemetry>(std::endian::big)), nm::le_u16)),
               [](const auto& p) {
                 const nm::bytes covered = p.first.first;
                 return p.second == nm::crc16_modbus::compute(std::span<const std::byte>(covered.data(), covered.size()));
               }),
    [](const auto& p) { return p.first.second; });

std::optional<std::vector<std::byte>> craft_telemetry(const telemetry& r) {
  std::vector<std::byte> body;                      // count is filled in by emit_record
  nm::vector_sink sink{&body};
  if (!nm::emit_record(r, sink, std::endian::big)) return std::nullopt;
  auto out = nc::to_vector(nc::put_lit("\xAA\x55") + nc::put_bytes(body) +
                           nc::put_le16(nm::crc16_modbus::compute(body)));
  return out ? std::optional(*out) : std::nullopt;
}
```

## Varints

<!-- snippet: tests/recipes.cpp#varint -->
```cpp
// protobuf/LEB128-style varints: parse with uleb128, write with put_uleb128
auto varint_list = nm::length_count(nm::uleb128<std::uint32_t>(), nm::uleb128<std::uint64_t>());

auto craft_varints(const std::vector<std::uint64_t>& vs) {
  return nc::to_vector(nc::put_uleb128(vs.size())
                       + nc::each(vs, [](std::uint64_t v) { return nc::put_uleb128(v); }));
}
```

## Errors that point at the problem

<!-- snippet: tests/recipes.cpp#errors -->
```cpp
// context() names what was being parsed; cut() stops alt/many0 from trying alternatives
auto header = nm::context("header",
    nm::preceded(nm::tag("HDR"), nm::cut(nm::verify(nm::u8, [](std::uint8_t v) { return v <= 2; }))));

void print_error(std::string_view text) {
  nm::input in = nm::from(text);
  if (auto r = header(in); !r) std::puts(r.error().render(in).c_str());
  // parse failure at offset 3: expected verify: predicate
  //   in header (starting at offset 0)
  //   ... hex window with a ^^ caret under the bad byte ...
}
```

## Streaming

By default, the end of the input is an ordinary error (so `many0`/`alt` just stop). Wrap the input
with `nm::streaming(...)` when more data may follow.

<!-- snippet: tests/recipes.cpp#streaming -->
```cpp
// Data arrives in pieces: streaming inputs report how many more bytes they need.
auto length_prefixed = nm::length_data(nm::be_u16);

std::size_t bytes_needed(std::span<const std::byte> have) {
  auto r = length_prefixed(nm::streaming(nm::from(have)));
  if (!r && r.error().kind == nm::errk::incomplete) return r.error().needed;  // read more, retry
  return 0;                                                                   // done (or a real error)
}
```

## Text

<!-- snippet: tests/recipes.cpp#text -->
```cpp
// text formats work too: "key=value" pairs separated by commas
auto kv  = nm::separated_pair(nm::alpha1, nm::chr('='), nm::dec<int>());
auto kvs = nm::separated_list1(nm::chr(','), kv);
// kvs(nm::from("a=1,bc=-20")) -> [("a", 1), ("bc", -20)]
```

## CSV

Lists inside lists: rows separated by `'\n'`, values by `','`. `terminated(..., opt(chr('\n')))`
allows one final newline, and `all_consuming` rejects anything left over. `double_` follows
`std::from_chars`, so `verify` keeps out `inf` and `nan`.

<!-- snippet: tests/recipes.cpp#csv -->
```cpp
// rows of numbers: "1,-2.5\n3e2,0.25\n" (the last '\n' optional); nothing else is accepted
auto number   = nm::verify(nm::double_, [](double d) { return std::isfinite(d); });   // from_chars takes inf/nan
auto csv_rows = nm::all_consuming(nm::terminated(
    nm::separated_list1(nm::chr('\n'), nm::separated_list1(nm::chr(','), number)), nm::opt(nm::chr('\n'))));
// csv_rows(nm::from(text)) -> std::vector<std::vector<double>>
```

## Columns, schemas and dumps

<!-- snippet: tests/recipes.cpp#columns -->
```cpp
// many records -> columns (Arrow-ready buffers), plus schemas and debug dumps for free
void to_columns(std::span<const vlan_tag> tags) {
  nm::soa<vlan_tag> table;
  for (const auto& t : tags) table.push(t);
  for (auto& c : table.columns()) std::printf("%s: %s\n", c.name.c_str(), c.arrow.c_str());
  std::puts(nm::avro_schema<vlan_tag>().c_str());
  std::puts(nm::csv_header<vlan_tag>().c_str());
  if (!tags.empty()) std::puts(nm::to_json(tags[0]).c_str());
}
```

## Your own parser

A parser is any callable `nm::input -> nm::result<T>`, so when no combinator fits, write one; it then
works with every combinator. Return `nm::done{value, rest}`, `nm::make_err(in, "expected ...")`, or
pass an inner error on with `nm::unexp(r.error())`. More extension points: [Extending](EXTENDING.md).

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

## More

- Full programs that read **and** write, each checked against an independent tool:
  [Examples](https://github.com/yoavbendor/nanom/tree/main/examples) (PNG, WAV, MIDI, MQTT, INI,
  DNS with name compression, ZIP, an IPv4 fragmenter, SOME/IP-SD, bad packets for negative tests),
  plus Ethernet → UDP, ELF, FAT16, a crafted SOME/IP frame, AUTOSAR signals + E2E.
- Every nom name and its nanom and crafting counterparts: [Cheat sheet](CHEATSHEET.md).
- Writing in depth: [Crafting](CRAFTING.md).
