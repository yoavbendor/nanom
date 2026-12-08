// SPDX-License-Identifier: Apache-2.0
// record.hpp, the rules beyond length, count and presence: variant_on (tagged unions with a raw
// fallback), until (terminated payloads and lists, or lists to the end of a window), nested records
// in lists and alternatives, offset_of, and std::string payloads. Each one both ways: emit fills in
// the tag/length/offset fields and parse reads the bytes back; every error names what was wrong.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom/record.hpp>

#include <string>
#include <variant>
#include <vector>
#include "check.hpp"

namespace nm = nanom;
using u8 = std::uint8_t;

static std::vector<std::byte> hex(std::string_view s) {
  std::vector<std::byte> out;
  auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
    if (s[i] == ' ') { --i; continue; }
    out.push_back(std::byte(nib(s[i]) << 4 | nib(s[i + 1])));
  }
  return out;
}

template <class T>
static std::vector<std::byte> emit(const T& v) {
  std::vector<std::byte> buf;
  nm::vector_sink s{&buf};
  auto n = nm::emit_record(v, s, std::endian::big);
  CHECK(n && *n == buf.size());
  return buf;
}

// ---- a TLV whose body is chosen by its type: a fixed struct, a nested record, or raw bytes ----

struct ping { nm::be<std::uint32_t> seq; };
NANOM_DESCRIBE(ping, seq);

struct label {                    // a length-prefixed string, as in a DNS name
  u8 len;
  std::string text;
};
NANOM_DESCRIBE(label, len, text);
template <> struct nm::record_rules<label> {
  static constexpr auto rules = std::tuple{nm::sized_by<"text", "len">()};
};

struct name_rec {                 // labels up to a zero byte (the empty label)
  std::vector<label> labels;
};
NANOM_DESCRIBE(name_rec, labels);
template <> struct nm::record_rules<name_rec> {
  static constexpr auto rules = std::tuple{nm::until<"labels">("\0")};
};

struct tlv {
  u8 type;
  nm::be<std::uint16_t> len;
  std::variant<ping, name_rec, std::vector<std::byte>> body;   // the last one: any other type
};
NANOM_DESCRIBE(tlv, type, len, body);
template <> struct nm::record_rules<tlv> {
  static constexpr auto rules = std::tuple{
      nm::sized_by<"body", "len">(),
      nm::variant_on<"body", "type">(1, 2),
  };
};

struct tlv_stream {               // TLVs to the end of the input
  std::vector<tlv> items;
};
NANOM_DESCRIBE(tlv_stream, items);
template <> struct nm::record_rules<tlv_stream> {
  static constexpr auto rules = std::tuple{nm::until<"items">()};
};

static void test_variant_on() {
  SECTION("variant_on: emit sets the tag and length, parse picks the alternative");
  tlv_stream s{{
      tlv{0, 0, ping{7}},
      tlv{0, 0, name_rec{{label{0, "www"}, label{0, "example"}}}},
      tlv{9, 0, std::vector<std::byte>{std::byte{0xAB}}},   // raw: the tag stays as given
  }};
  auto wire = emit(s);
  CHECK(wire == hex("01 0004 00000007"
                    "02 000d 03777777 076578616d706c65 00"
                    "09 0001 ab"));
  auto r = nm::parse_record<tlv_stream>(std::endian::big)(nm::from(wire));
  CHECK(r && r->rest.empty() && r->value.items.size() == 3);
  CHECK(std::get<0>(r->value.items[0].body).seq == 7u);
  const auto& name = std::get<1>(r->value.items[1].body);
  CHECK(name.labels.size() == 2 && name.labels[1].text == "example" && name.labels[1].len == 7);
  CHECK(r->value.items[2].type == 9 && std::get<2>(r->value.items[2].body).size() == 1);
  CHECK(emit(r->value) == wire);

  SECTION("variant_on: errors");
  auto bad = wire;
  bad[2] = std::byte{3};              // ping length 3: the window is too short for the struct
  CHECK(!nm::parse_record<tlv_stream>(std::endian::big)(nm::from(bad)));
  auto unread = hex("01 0005 00000007 ff");      // ping in a 5-byte window: one byte unread
  auto u = nm::parse_record<tlv>(std::endian::big)(nm::from(unread));
  CHECK(!u);
  if (!u) CHECK_CONTAINS(u.error().render(nm::from(unread)), "sized field to end at its length");
}

// ---- a known-tags-only union: an unknown tag is an error -------------------------------------

struct strict_msg {
  u8 kind;
  std::variant<ping, label> body;
};
NANOM_DESCRIBE(strict_msg, kind, body);
template <> struct nm::record_rules<strict_msg> {
  static constexpr auto rules = std::tuple{nm::variant_on<"body", "kind">(0x10, 0x20)};
};

static void test_variant_unknown_tag() {
  SECTION("variant_on without a raw alternative: unknown tags are errors");
  strict_msg m{0, label{0, "hi"}};
  auto wire = emit(m);
  CHECK(wire == hex("20 02 6869"));
  auto r = nm::parse_record<strict_msg>(std::endian::big)(nm::from(wire));
  CHECK(r && r->value.body.index() == 1 && std::get<1>(r->value.body).text == "hi");
  wire[0] = std::byte{0x30};
  auto e = nm::parse_record<strict_msg>(std::endian::big)(nm::from(wire));
  CHECK(!e);
  if (!e) CHECK_CONTAINS(e.error().render(nm::from(wire)), "known variant_on tag");
}

// ---- until with a terminator, on a payload: a C string ----------------------------------------

struct cstr_pair {
  std::string key;
  std::string value;
};
NANOM_DESCRIBE(cstr_pair, key, value);
template <> struct nm::record_rules<cstr_pair> {
  static constexpr auto rules = std::tuple{nm::until<"key">("\0"), nm::until<"value">("\r\n")};
};

static void test_until() {
  SECTION("until: terminated payloads");
  auto wire = emit(cstr_pair{"host", "example.org"});
  CHECK(wire == hex("686f737400 6578616d706c652e6f7267 0d0a"));
  auto r = nm::parse_record<cstr_pair>()(nm::from(wire));
  CHECK(r && r->rest.empty() && r->value.key == "host" && r->value.value == "example.org");

  SECTION("until: a missing terminator is incomplete when streaming");
  auto cut = std::vector<std::byte>(wire.begin(), wire.end() - 1);
  auto c = nm::parse_record<cstr_pair>()(nm::streaming(nm::from(cut)));
  CHECK(!c && c.error().kind == nm::errk::incomplete);

  SECTION("until: a payload that contains its terminator cannot be written");
  std::vector<std::byte> buf;
  nm::vector_sink s{&buf};
  auto e = nm::emit_record(cstr_pair{std::string("a\0b", 3), "x"}, s);
  CHECK(!e);
  if (!e) CHECK_EQ(e.error().field, std::string_view("key"));
}

// ---- nested records in a counted list --------------------------------------------------------

struct dir {
  nm::be<std::uint16_t> n;
  std::vector<cstr_pair> entries;
};
NANOM_DESCRIBE(dir, n, entries);
template <> struct nm::record_rules<dir> {
  static constexpr auto rules = std::tuple{nm::counted_by<"entries", "n">()};
};

static void test_nested_list() {
  SECTION("counted_by over nested records");
  dir d{0, {cstr_pair{"a", "1"}, cstr_pair{"b", "2"}}};
  auto wire = emit(d);
  CHECK(wire == hex("0002 6100 310d0a 6200 320d0a"));
  auto r = nm::parse_record<dir>(std::endian::big)(nm::from(wire));
  CHECK(r && r->value.entries.size() == 2 && r->value.entries[1].value == "2");
  CHECK(nm::record_size(d, std::endian::big) == wire.size());
}

// ---- offset_of: the body starts where a header field says --------------------------------------

struct offset_msg {
  u8 data_off;        // from the start of the record
  u8 version;
  std::vector<std::byte> data;
};
NANOM_DESCRIBE(offset_msg, data_off, version, data);
template <> struct nm::record_rules<offset_msg> {
  static constexpr auto rules = std::tuple{nm::offset_of<"data", "data_off">(), nm::until<"data">()};
};

static void test_offset_of() {
  SECTION("offset_of: emit fills the offset in, parse skips to it");
  auto wire = emit(offset_msg{99, 1, {std::byte{5}, std::byte{6}}});
  CHECK(wire == hex("02 01 0506"));
  auto padded = hex("04 01 eeee 0506");                    // two bytes of options to skip
  auto r = nm::parse_record<offset_msg>()(nm::from(padded));
  CHECK(r && r->rest.empty() && r->value.data.size() == 2 && r->value.data[1] == std::byte{6});

  SECTION("offset_of: errors");
  auto back = hex("01 01 0506");                           // points into the header
  auto b = nm::parse_record<offset_msg>()(nm::from(back));
  CHECK(!b);
  if (!b) CHECK_CONTAINS(b.error().render(nm::from(back)), "offset field");
  auto past = hex("09 01 0506");
  auto p = nm::parse_record<offset_msg>()(nm::streaming(nm::from(past)));
  CHECK(!p && p.error().kind == nm::errk::incomplete);
}

int main() {
  test_variant_on();
  test_variant_unknown_tag();
  test_until();
  test_nested_list();
  test_offset_of();
  if (failures) {
    std::printf("test_record: %d failure(s)\n", failures);
    return 1;
  }
  std::printf("test_record: all checks passed\n");
  return 0;
}
