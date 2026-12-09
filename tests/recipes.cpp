// SPDX-License-Identifier: Apache-2.0
// tests/recipes.cpp: every code block in README.md and docs/RECIPES.md, compiled and run.
//
// Each block lives between `// [snippet:NAME]` and `// [/snippet:NAME]`. tools/check_snippets.py
// copies the blocks into the Markdown (`--write`) and CI fails if the two ever differ (`--check`),
// so the documentation can never show code that does not compile or does not work.
// Built and run by ctest as `recipes` (and `recipes_strict`).
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom/record.hpp>

#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string_view>
#include <variant>
#include <vector>

#include "check.hpp"

// [snippet:tour]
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
// [/snippet:tour]

// [snippet:roundtrip_test]
static void test_roundtrip() {
  SECTION("vlan_tag survives struct -> bytes -> struct and bytes -> struct -> bytes");
  auto crafter = [](const vlan_tag& t) { return nc::put_struct(t); };
  CHECK_ROUNDTRIP(nm::strct<vlan_tag>(), crafter, vlan_tag{5, 0, 100, 0x0800});
  const std::array<std::uint8_t, 4> wire = {0xA0, 0x64, 0x08, 0x00};
  CHECK_BYTES_ROUNDTRIP(nm::strct<vlan_tag>(), crafter, wire);
}
// [/snippet:roundtrip_test]

// [snippet:compose]
auto item = nm::pair(nm::u8, nm::length_data(nm::u8));          // type, len, value
auto msgs = nm::all_consuming(nm::many0(item));                  // ...to the end of the input
auto req  = nm::seq(nm::alt(nm::tag("GET"), nm::tag("POST")), nm::preceded(nm::space1, nm::take_until(" ")));
// [/snippet:compose]

static void test_compose() {
  const std::array<std::uint8_t, 5> wire = {1, 1, 'x', 2, 0};
  auto m = msgs(nm::from(wire));
  CHECK(m && m->value.size() == 2 && m->value[0].first == 1);
  auto r = req(nm::from(std::string_view("POST /index.html HTTP/1.1")));
  CHECK(r && nm::as_str(std::get<0>(r->value)) == "POST" && nm::as_str(std::get<1>(r->value)) == "/index.html");
}

// [snippet:tlv]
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
// [/snippet:tlv]

static void test_tlv() {
  const std::array<std::uint8_t, 6> wire = {1, 2, 'h', 'i', 7, 0};
  auto r = tlvs_parser(nm::from(wire));
  CHECK(r && r->value.size() == 2 && r->value[0].type == 1 && r->value[1].value.empty());
  auto out = nc::to_vector(craft_tlvs(r->value));
  CHECK(out && out->size() == sizeof wire &&
        std::equal(out->begin(), out->end(), reinterpret_cast<const std::byte*>(wire.data())));
}

// [snippet:dispatch]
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
// [/snippet:dispatch]

static void test_dispatch() {
  const std::array<std::uint8_t, 5> wire = {2, 0xFF, 0xFE, 0x00, 0x05};
  auto r = message_parser(nm::from(wire));
  CHECK(r && std::holds_alternative<move_to>(r->value));
  CHECK(r && std::get<move_to>(r->value).x == -2 && std::get<move_to>(r->value).y == 5);
  auto out = craft_message(r->value);
  CHECK(out && out->size() == 5 && (*out)[0] == std::byte{2} && (*out)[1] == std::byte{0xFF});
  const std::array<std::uint8_t, 2> bad = {9, 0};
  CHECK(!message_parser(nm::from(bad)));
}

// [snippet:crc_trailer]
// payload_len(be16) payload crc32(be32) — the CRC covers the length and the payload
auto checked_frame = nm::with_crc<nm::crc32>(nm::length_data(nm::be_u16), nm::be_u32);  // yields the payload

auto craft_checked(std::span<const std::byte> payload) {
  return nc::to_vector(nc::put_bytes(payload) | nc::prefixed_with(nc::put_be16) |
                       nc::with_crc<nm::crc32>(nc::put_be32));
}
// [/snippet:crc_trailer]

static std::vector<std::byte> hex_bytes(std::string_view h);
static void test_crc_trailer() {
  const std::byte payload[] = {std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
  auto frame = craft_checked(payload);
  CHECK(frame && frame->size() == 2 + 3 + 4);
  CHECK(checked_frame(nm::from(*frame)));
  CHECK(*frame == hex_bytes("00036162631ef2c023"));   // crc32("\x00\x03abc") as zlib computes it
  (*frame)[3] ^= std::byte{1};  // corrupt one payload byte
  CHECK(!checked_frame(nm::from(*frame)));
}

// [snippet:chunk_stream]
// PNG-style file: an 8-byte signature, then chunks of length(be32) type(4) data crc32(be32).
// The CRC covers type and data but not the length, so with_crc wraps exactly those, both ways.
constexpr std::string_view png_sig{"\x89PNG\r\n\x1a\n", 8};
struct png_chunk {
  std::string_view type;
  nm::bytes data;
};

auto chunk_parser = nm::flat_map(nm::be_u32, [](std::uint32_t n) {
  auto type_data = nm::with_crc<nm::crc32>(nm::pair(nm::take(4), nm::take(n)), nm::be_u32);
  return nm::map(type_data, [](const auto& p) { return png_chunk{nm::as_str(p.first), p.second}; });
});
auto png_parser = nm::all_consuming(nm::preceded(nm::tag(png_sig), nm::many0(chunk_parser)));

// writer: the same layout; with_crc appends the CRC of the bytes it wraps
auto craft_chunk(std::string_view type, std::span<const std::byte> data) {
  return nc::put_be32(std::uint32_t(data.size())) +
         ((nc::put_lit(type) + nc::put_bytes(data)) | nc::with_crc<nm::crc32>(nc::put_be32));
}
// a whole file from a list of chunks known only at run time
auto craft_png(std::span<const png_chunk> chunks) {
  return nc::to_vector(nc::put_lit(png_sig) +
                       nc::each(chunks, [](const png_chunk& c) { return craft_chunk(c.type, c.data); }));
}
// usage: craft_png(chunks), or nc::to_vector(nc::put_lit(png_sig) + craft_chunk("IHDR", ihdr) + ...)
// [/snippet:chunk_stream]

static void test_chunk_stream() {
  SECTION("chunk stream: PNG-style chunks with a CRC each, both ways");
  const std::array<std::byte, 3> ihdr{std::byte{1}, std::byte{2}, std::byte{3}};
  auto file = nc::to_vector(nc::put_lit(png_sig) + craft_chunk("IHDR", ihdr) + craft_chunk("IEND", {}));
  CHECK(file && file->size() == 8 + 15 + 12);
  if (!file) return;
  CHECK((*file)[8 + 15 + 8] == std::byte{0xAE});        // IEND's CRC is ae426082, as in every PNG
  auto r = png_parser(nm::from(*file));
  CHECK(r && r->value.size() == 2 && r->value[0].type == "IHDR" && r->value[0].data.size() == 3);
  CHECK(r && r->value[1].type == "IEND" && r->value[1].data.size() == 0);
  auto again = craft_png(r->value);                     // parse -> craft: the same bytes
  CHECK(again && *again == *file);
  (*file)[8 + 8] ^= std::byte{1};                       // corrupt one IHDR data byte
  CHECK(!png_parser(nm::from(*file)));
  auto golden = hex_bytes("89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
                          "0000000c49444154789c63f8cfc0000003010100c9fe92ef0000000049454e44ae426082");
  auto real = png_parser(nm::from(golden));             // a real 1x1 PNG (Python zlib + struct)
  CHECK(real && real->value.size() == 3 && real->value[1].type == "IDAT");
  auto real_again = craft_png(real->value);
  CHECK(real_again && *real_again == golden);
}

// [snippet:computed]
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
  return nm::verify_computed<msg_hdr>(wire, nm::emit_ctx{wire.subspan(nm::wire_size_v<msg_hdr>)});
}
// [/snippet:computed]

static void test_computed() {
  auto m = craft_msg("hello");
  CHECK(m && m->size() == 11);
  auto h = nm::strct<msg_hdr>()(nm::from(*m));
  CHECK(h && h->value.magic == 0xCAFE && h->value.length == 11);
  CHECK(m && msg_is_valid(*m));
}

// [snippet:bad_packet]
// Negative testing: craft a valid frame, then break one field on purpose.
std::vector<std::byte> craft_bad_checksum() {
  auto wire = *craft_msg("hello");
  auto hdr = nm::overlay_mut<msg_hdr>(std::span(wire));
  (void)hdr->set<"csum">(0xDEAD);         // in place, nothing else changes
  return wire;                            // msg_is_valid(wire) == false
}

// Or keep a value you choose while the rest is computed: a wrong length with a correct checksum.
auto craft_bad_length() {
  return nc::to_vector(nc::put_lit("hello") | nc::framed_by(msg_hdr{0xCAFE, 999, 0}, nm::keep<"length">()));
}
// [/snippet:bad_packet]

static void test_bad_packet() {
  auto bad = craft_bad_checksum();
  CHECK(bad.size() == 11 && !msg_is_valid(bad));
  CHECK(nm::strct<msg_hdr>()(nm::from(bad)));  // still parses: only the checksum is wrong
  auto bad_len = craft_bad_length();
  CHECK(bad_len && bad_len->size() == 11 && !msg_is_valid(*bad_len));
  auto h = nm::strct<msg_hdr>()(nm::from(*bad_len));
  std::array<std::byte, 6> zeroed{};       // the checksum covers the header with its own field zeroed
  std::copy_n(bad_len->begin(), 4, zeroed.begin());
  CHECK(h && h->value.length == 999 && h->value.csum == nm::crc16_ccitt_false::compute(zeroed));
}

// [snippet:record]
struct ext_info { nm::be<std::uint32_t> timestamp; };
NANOM_DESCRIBE(ext_info, timestamp);

struct sensor_pkt {                       // a variable-length record, described once
  std::array<std::uint8_t, 2>   sync;     // always AA 55
  std::uint8_t                  flags;    // bit 0: ext present (set for you)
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
      nm::present_if_flag<"ext", "flags">(0x01),
      nm::sized_by<"payload", "payload_len">(),
      nm::counted_by<"samples", "count">()};
};

// both directions from the same description; sync, flags, payload_len and count are filled in for you
auto sensor_parser = nm::parse_record<sensor_pkt>();
auto craft_sensor(const sensor_pkt& p) { return nc::to_vector(nc::put_record(p)); }
// [/snippet:record]

static void test_record() {
  sensor_pkt p{};
  p.ext = ext_info{1234};                 // flags bit 0 follows ext
  p.payload = {std::byte{9}, std::byte{8}};
  p.samples = {nm::be<std::uint16_t>{7}, nm::be<std::uint16_t>{300}};
  auto wire = craft_sensor(p);
  CHECK(wire && wire->size() == 2 + 1 + 2 + 1 + 4 + 2 + 4);
  auto r = sensor_parser(nm::from(*wire));
  CHECK(r && r->value.payload_len == 2 && r->value.count == 2 && r->value.ext &&
        r->value.ext->timestamp == 1234u && r->value.samples[1] == 300);
}

// [snippet:record_union]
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
// [/snippet:record_union]

static void test_record_union() {
  framed_msg m{0, 0, std::vector<key_val>{{"a", "1"}, {"bb", "22"}}};
  std::vector<std::byte> out;
  nm::vector_sink sink{&out};
  CHECK(nm::emit_record(m, sink) && out.size() == 3 + 4 + 6 && out[0] == std::byte{2});
  auto r = nm::parse_record<framed_msg>()(nm::from(out));
  CHECK(r && r->rest.empty() && std::get<1>(r->value.body)[1].value == "22");
}

// [snippet:varint]
// protobuf/LEB128-style varints: parse with uleb128, write with put_uleb128
auto varint_list = nm::length_count(nm::uleb128<std::uint32_t>(), nm::uleb128<std::uint64_t>());

auto craft_varints(const std::vector<std::uint64_t>& vs) {
  return nc::to_vector(nc::put_uleb128(vs.size())
                       + nc::each(vs, [](std::uint64_t v) { return nc::put_uleb128(v); }));
}
// [/snippet:varint]

static void test_varint() {
  auto wire = craft_varints({1, 300, 1ull << 40});
  CHECK(wire);
  auto r = varint_list(nm::from(*wire));
  CHECK(r && r->value.size() == 3 && r->value[1] == 300 && r->value[2] == (1ull << 40) &&
        r->rest.empty());
}

// [snippet:errors]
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
// [/snippet:errors]

static void test_errors() {
  nm::input in = nm::from(std::string_view("HDR\x07"));
  auto r = header(in);
  CHECK(!r && r.error().kind == nm::errk::fail && r.error().offset == 3);
  CHECK(!r && r.error().render(in).find("header") != std::string::npos);
}

// [snippet:streaming]
// Data arrives in pieces: streaming inputs report how many more bytes they need.
auto length_prefixed = nm::length_data(nm::be_u16);

std::size_t bytes_needed(std::span<const std::byte> have) {
  auto r = length_prefixed(nm::streaming(nm::from(have)));
  if (!r && r.error().kind == nm::errk::incomplete) return r.error().needed;  // read more, retry
  return 0;                                                                   // done (or a real error)
}
// [/snippet:streaming]

static void test_streaming() {
  const std::byte partial[] = {std::byte{0}, std::byte{5}, std::byte{'a'}, std::byte{'b'}};
  CHECK(bytes_needed(partial) == 3);
  const std::byte full[] = {std::byte{0}, std::byte{2}, std::byte{'a'}, std::byte{'b'}};
  CHECK(bytes_needed(full) == 0);
}

// [snippet:text]
// text formats work too: "key=value" pairs separated by commas
auto kv  = nm::separated_pair(nm::alpha1, nm::chr('='), nm::dec<int>());
auto kvs = nm::separated_list1(nm::chr(','), kv);
// kvs(nm::from("a=1,bc=-20")) -> [("a", 1), ("bc", -20)]
// [/snippet:text]

static void test_text() {
  auto r = kvs(nm::from(std::string_view("a=1,bc=-20")));
  CHECK(r && r->value.size() == 2 && r->value[1].first == "bc" && r->value[1].second == -20);
}

// [snippet:ipv4_udp]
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
  auto ip = nm::overlay_mut<ipv4_header>(std::span(wire));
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
  if (!nm::inet::verify(header->value))
    return nm::make_err(in.advance(10), "IPv4 header checksum");
  auto payload = nm::take(total - hlen)(header->rest);   // bytes after total_length stay in rest
  if (!payload) return nm::unexp(payload.error());
  return nm::done{ipv4_packet{h->value, header->value.subspan(20), payload->value}, payload->rest};
}
// [/snippet:ipv4_udp]

static std::vector<std::byte> hex_bytes(std::string_view h) {   // test helper: "0a0b" -> {0x0a, 0x0b}
  std::vector<std::byte> out;
  auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  for (std::size_t i = 0; i + 1 < h.size(); i += 2) out.push_back(std::byte(nib(h[i]) << 4 | nib(h[i + 1])));
  return out;
}

static void test_ipv4_udp() {
  SECTION("IPv4 + UDP: computed lengths and checksums, a bad copy, parsing with options");
  const std::array<std::byte, 2> hi{std::byte{'h'}, std::byte{'i'}};
  auto wire = craft_udp_ipv4({10, 0, 0, 1}, {10, 0, 0, 2}, 1000, 2000, 0x4242, hi);
  // scapy: IP(src="10.0.0.1", dst="10.0.0.2", id=0x4242)/UDP(sport=1000, dport=2000)/b"hi"
  CHECK(wire && *wire == hex_bytes("4500001e424200004011248b0a0000010a00000203e807d0000a77b66869"));
  auto p = parse_ipv4(nm::from(*wire));
  CHECK(p && p->value.hdr.ttl == 64 && p->value.options.size() == 0 && p->value.payload.size() == 10);
  if (!wire) return;
  auto bad = with_bad_ip_checksum(*wire);
  CHECK(bad[11] == std::byte{0x8c} && std::equal(bad.begin() + 12, bad.end(), wire->begin() + 12));
  CHECK(!parse_ipv4(nm::from(bad)));
  auto opts = hex_bytes("46000020424200004011000001020304050607080101010003e8");   // IHL 6: one option word
  opts.resize(32);
  auto sum = nm::inet::checksum(std::span<const std::byte>(opts).first(24));
  opts[10] = std::byte(sum >> 8), opts[11] = std::byte(sum & 0xff);
  auto o = parse_ipv4(nm::from(opts));
  CHECK(o && o->value.options.size() == 4 && o->value.payload.size() == 8 && o->rest.empty());
}

// [snippet:record_crc]
// sync AA 55, then a record, then CRC-16/MODBUS over the record, little-endian
struct telemetry {
  std::uint8_t node;
  std::uint8_t flags;                               // bit 0: timestamp present (set for you)
  std::optional<nm::be<std::uint32_t>> timestamp;
  std::uint8_t count;                               // set for you
  std::vector<nm::be<std::int16_t>> samples;
};
NANOM_DESCRIBE(telemetry, node, flags, timestamp, count, samples);
template <> struct nm::record_rules<telemetry> {
  static constexpr auto rules = std::tuple{
      nm::present_if_flag<"timestamp", "flags">(0x01),
      nm::counted_by<"samples", "count">()};
};

// with_crc: the record, then a CRC checked over exactly the bytes the record took
auto telemetry_frame = nm::preceded(
    nm::tag("\xAA\x55"),
    nm::with_crc<nm::crc16_modbus>(nm::parse_record<telemetry>(std::endian::big), nm::le_u16));

auto craft_telemetry(const telemetry& r) {          // the same shape on the write side
  return nc::to_vector(nc::put_lit("\xAA\x55") +
                       (nc::put_record(r, std::endian::big) | nc::with_crc<nm::crc16_modbus>(nc::put_le16)));
}
// [/snippet:record_crc]

static void test_record_crc() {
  SECTION("record + CRC trailer, both ways");
  const telemetry r{3, 1, 1700000000u, 0, {nm::be<std::int16_t>{-2}, nm::be<std::int16_t>{300}}};
  auto wire = craft_telemetry(r);
  CHECK(wire && wire->size() == 2 + 1 + 1 + 4 + 1 + 4 + 2);
  if (!wire) return;
  CHECK(*wire == hex_bytes("aa5503016553f10002fffe012c42b8"));   // the CRC as Python computes it
  auto back = nm::all_consuming(telemetry_frame)(nm::from(*wire));
  CHECK(back && back->value.node == 3 && back->value.timestamp && *back->value.timestamp == 1700000000u &&
        back->value.samples.size() == 2 && back->value.samples[0] == -2);
  (*wire)[3] = std::byte{0};                          // flags: the timestamp vanishes, the CRC no longer fits
  CHECK(!nm::all_consuming(telemetry_frame)(nm::from(*wire)));
  const telemetry no_ts{9, 1, std::nullopt, 0, {}};  // flags bit 0 is cleared for you
  auto small = craft_telemetry(no_ts);
  CHECK(small && small->size() == 2 + 3 + 2 && nm::all_consuming(telemetry_frame)(nm::from(*small)));
  CHECK(small && (*small)[3] == std::byte{0});
  std::vector<std::byte> flipped = *craft_telemetry(r);
  flipped[10] ^= std::byte{0x01};                     // one sample bit: only the CRC notices
  CHECK(!nm::parse(telemetry_frame, flipped));

  // parse(): the whole buffer, *r is the value; try_parse(): an optional
  auto whole = nm::parse(telemetry_frame, *small);
  CHECK(whole && whole->node == 9 && !whole->timestamp);
  CHECK(nm::try_parse(telemetry_frame, *small).has_value());
  std::vector<std::byte> trailing = *small;
  trailing.push_back(std::byte{0});
  CHECK(!nm::parse(telemetry_frame, trailing) && !nm::try_parse(telemetry_frame, trailing));
  // pipe forms, and the same bytes into a fixed buffer, a streaming sink and a size count
  auto piped = nm::preceded(nm::tag("\xAA\x55"),
                            nm::parse_record<telemetry>(std::endian::big) |
                                nm::with_crc<nm::crc16_modbus>(nm::le_u16));
  const auto fresh = *craft_telemetry(r);             // *wire was corrupted above
  CHECK(nm::parse(piped, fresh).has_value());
  auto c = nc::put_lit("\xAA\x55") +
           nc::with_crc(nc::put_record(r, std::endian::big), nc::put_le16,
                        [](std::span<const std::byte> b) { return nm::crc16_modbus::compute(b); });
  std::array<std::byte, 64> buf{};
  nm::span_sink ss{buf};
  CHECK(c.write(ss) && ss.used == fresh.size() && std::ranges::equal(ss.written(), fresh));
  CHECK(nc::size_of(c) && *nc::size_of(c) == fresh.size());
  std::array<std::byte, 8> tiny{};
  nm::span_sink full{tiny};
  CHECK(!c.write(full));                              // does not fit: an error, not a short frame
  struct collect_sink {                               // a sink that cannot be patched in place
    std::vector<std::byte> got;
    bool put(const std::byte* q, std::size_t n) { got.insert(got.end(), q, q + n); return true; }
  } cs;
  CHECK(c.write(cs) && cs.got == fresh);
}

// [snippet:csv]
// rows of numbers: "1,-2.5\n3e2,0.25\n" (the last '\n' optional); nothing else is accepted
auto number   = nm::finite_double;                       // double_ would also take inf / nan
auto csv_rows = nm::all_consuming(nm::terminated(
    nm::separated_list1(nm::chr('\n'), nm::separated_list1(nm::chr(','), number)), nm::opt(nm::chr('\n'))));
// csv_rows(nm::from(text)) -> std::vector<std::vector<double>>
// [/snippet:csv]

static void test_csv() {
  SECTION("CSV of numbers");
  auto ok = [](std::string_view t) { return bool(csv_rows(nm::from(t))); };
  auto r = csv_rows(nm::from(std::string_view("1,-2.5\n3e2,0.25\n")));
  CHECK(r && r->value.size() == 2 && r->value[0][1] == -2.5 && r->value[1][0] == 300.0);
  CHECK(ok("7") && ok("1,2\n3") && ok("1.\n"));
  for (std::string_view bad : {"", "\n", "1,,2", "1,2\n\n", "1, 2", "inf", "1,nan", "+1", "1\n,2", "1;2"})
    CHECK(!ok(bad));
}

// [snippet:columns]
// many records -> columns (Arrow-ready buffers), plus schemas and debug dumps for free
void to_columns(std::span<const vlan_tag> tags) {
  nm::soa<vlan_tag> table;
  for (const auto& t : tags) table.push(t);
  for (auto& c : table.columns()) std::printf("%s: %s\n", c.name.c_str(), c.arrow.c_str());
  std::puts(nm::avro_schema<vlan_tag>().c_str());
  std::puts(nm::csv_header<vlan_tag>().c_str());
  if (!tags.empty()) std::puts(nm::to_json(tags[0]).c_str());
}
// [/snippet:columns]

static void test_columns() {
  const vlan_tag tags[] = {{5, 0, 100, 0x0800}, {1, 1, 7, 0x86DD}};
  to_columns(tags);
  nm::soa<vlan_tag> t;
  for (auto& x : tags) t.push(x);
  CHECK(t.rows() == 2 && t.columns().size() == 4);
}

// [snippet:runtime_endian]
// One struct, either byte order: plain fields take the order passed at parse time (ELF-style).
struct file_hdr { std::uint16_t type; std::uint64_t entry; };
NANOM_DESCRIBE(file_hdr, type, entry);

auto parse_file_hdr(nm::input in, bool big_endian) {
  return nm::strct<file_hdr>(big_endian ? std::endian::big : std::endian::little)(in);
}
// [/snippet:runtime_endian]

static void test_runtime_endian() {
  const std::array<std::uint8_t, 10> be = {0, 2, 0, 0, 0, 0, 0, 0, 0x10, 0};
  auto r = parse_file_hdr(nm::from(be), true);
  CHECK(r && r->value.type == 2 && r->value.entry == 0x1000);
  auto l = parse_file_hdr(nm::from(be), false);
  CHECK(l && l->value.type == 0x200);
}

// ---- extension points (docs/EXTENDING.md) ------------------------------------------------------

// [snippet:ext_parser]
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
// [/snippet:ext_parser]

// [snippet:ext_crafter]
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
// [/snippet:ext_crafter]

static void test_ext_parser_crafter() {
  auto wire = craft_date(26, 12, 8);
  CHECK(wire && wire->size() == 3 && (*wire)[0] == std::byte{0x26});
  auto r = bcd_date(nm::from(*wire));
  CHECK(r && std::get<1>(r->value) == 12 && std::get<2>(r->value) == 8);
  const std::array<std::uint8_t, 1> bad = {0x1A};
  CHECK(!bcd_byte(nm::from(bad)));
  CHECK(!craft_date(100, 1, 1));
}

// [snippet:ext_wire_type]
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
// [/snippet:ext_wire_type]

static void test_ext_wire_type() {
  auto wire = nc::to_vector(nc::put_struct(reading{3, {21.5}}));
  CHECK(wire && wire->size() == 3);
  auto r = nm::strct<reading>()(nm::from(*wire));
  CHECK(r && r->value.sensor == 3 && r->value.celsius.value == 21.5);
}

// [snippet:ext_sink]
// A sink is anything with `bool put(const std::byte*, std::size_t)`; return false when full.
// This one computes a CRC of everything written, without storing it.
struct crc32_sink {
  nm::crc32 crc;
  bool put(const std::byte* p, std::size_t n) { crc.update(std::span(p, n)); return true; }
};
// crc32_sink s; nc::write(frame, s); s.crc.value();
// [/snippet:ext_sink]

static void test_ext_sink() {
  crc32_sink s;
  CHECK(nc::write(nc::put_lit("123456789"), s));
  CHECK(s.crc.value() == 0xCBF43926u);  // the CRC-32 check value
}

int main() {
  CHECK(tour());
  test_roundtrip();
  test_compose();
  test_tlv();
  test_dispatch();
  test_crc_trailer();
  test_chunk_stream();
  test_computed();
  test_bad_packet();
  test_record();
  test_record_union();
  test_varint();
  test_errors();
  test_streaming();
  test_text();
  test_ipv4_udp();
  test_record_crc();
  test_csv();
  test_columns();
  test_runtime_endian();
  test_ext_parser_crafter();
  test_ext_wire_type();
  test_ext_sink();
  print_error("HDR\x07");
  std::printf("%s (%d failure%s)\n", failures ? "recipes FAILED" : "recipes OK", failures,
              failures == 1 ? "" : "s");
  return failures ? 1 : 0;
}
