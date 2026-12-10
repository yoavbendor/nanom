// SPDX-License-Identifier: Apache-2.0
// Core unit tests for nanom.hpp: every combinator family (bytes, characters, sequences, branches,
// repetition, modifiers, numbers, bits), described structs (strct, overlay views, schemas, soa) and
// error reporting, each checked for its value, the remaining input and its error kind and offset.
// Expected values are written by hand from nom's documented behaviour.
#include <nanom/nanom.hpp>

#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>
#include <thread>

#include "check.hpp"

namespace nm = nanom;
using std::uint8_t; using std::uint16_t; using std::uint32_t; using std::uint64_t;

static nm::input in(std::string_view s) { return nm::from(s); }

// ---------------------------------------------------------------- structs
struct vlan_tag {
  nm::ubits<3>          pcp;
  nm::ubits<1>          dei;
  nm::ubits<12>         vid;
  nm::be<uint16_t>      ether;
};
NANOM_DESCRIBE(vlan_tag, pcp, dei, vid, ether);

struct mixed_endian {
  nm::be<uint16_t> big;
  nm::le<uint32_t> little;
  uint8_t          plain;
};
NANOM_DESCRIBE(mixed_endian, big, little, plain);

struct inner_pt { nm::le<uint16_t> x, y; };
NANOM_DESCRIBE(inner_pt, x, y);
struct outer_msg {
  uint8_t                     kind;
  inner_pt                    pt;
  std::array<uint8_t, 4>      raw;
  nm::be<float>               scale;
};
NANOM_DESCRIBE(outer_msg, kind, pt, raw, scale);

struct signed_bits {
  nm::ibits<4>  a;   // -8..7
  nm::ubits<4>  b;
  nm::ibits<6, nm::bit_order::lsb0> c;
  nm::ubits<2, nm::bit_order::lsb0> d;
};
NANOM_DESCRIBE(signed_bits, a, b, c, d);

// a described element type inside a std::array that sits at a non-zero byte offset
struct hop_rec {
  nm::be<uint16_t> port;
  uint8_t          ttl;
};
NANOM_DESCRIBE(hop_rec, port, ttl);
struct hop_msg {
  nm::be<uint16_t>            tag;   // array starts at byte 2
  std::array<hop_rec, 3>      hops;  // 3 x 3 bytes
  uint8_t                     end;
};
NANOM_DESCRIBE(hop_msg, tag, hops, end);

// ---------------------------------------------------------------- tests
static void test_primitives() {
  auto r = nm::tag("GET")(in("GET /"));
  CHECK(r && nm::as_str(r->value) == "GET" && r->rest.size() == 2);
  CHECK(!nm::tag("GET")(in("PUT /")));
  auto ri = nm::tag("GETX")(in("GET"));                 // complete mode: plain error
  CHECK(!ri && ri.error().kind == nm::errk::err && ri.error().needed == 1);
  auto rs = nm::tag("GETX")(nm::streaming(in("GET")));  // streaming: incomplete
  CHECK(!rs && rs.error().kind == nm::errk::incomplete);

  CHECK(nm::tag_no_case("http")(in("HTTP/1.1")));
  auto t = nm::take(4)(in("abcdef"));
  CHECK(t && nm::as_str(t->value) == "abcd");

  auto tw = nm::take_while([](uint8_t b) { return b == 'a'; })(in("aaab"));
  CHECK(tw && tw->value.size() == 3);
  CHECK(!nm::take_while1([](uint8_t b) { return b == 'z'; })(in("abc")));
  auto tmn = nm::take_while_m_n(2, 3, [](uint8_t b) { return b == 'x'; })(in("xxxxy"));
  CHECK(tmn && tmn->value.size() == 3);

  auto tt = nm::take_till([](uint8_t b) { return b == ':'; })(in("key:val"));
  CHECK(tt && nm::as_str(tt->value) == "key");
  auto tu = nm::take_until("\r\n")(in("line\r\nrest"));
  CHECK(tu && nm::as_str(tu->value) == "line" && nm::as_str(tu->rest.span()) == "\r\nrest");

  auto ia = nm::is_a("0123456789")(in("123abc"));
  CHECK(ia && ia->value.size() == 3);
  auto ino = nm::is_not(" \t")(in("word next"));
  CHECK(ino && nm::as_str(ino->value) == "word");
}

static void test_characters() {
  CHECK(nm::chr('=')(in("=x")));
  CHECK(!nm::chr('=')(in("x=")));
  auto oo = nm::one_of("+-")(in("-3"));
  CHECK(oo && oo->value == '-');
  CHECK(nm::none_of("\r\n")(in("a")));
  CHECK(nm::anychar(in("z")));
  CHECK(!nm::anychar(in("")));

  auto a1 = nm::alpha1(in("abc123"));
  CHECK(a1 && a1->value == "abc");
  auto d1 = nm::digit1(in("42x"));
  CHECK(d1 && d1->value == "42");
  CHECK(nm::hex_digit1(in("dEadBEef!"))->value == "dEadBEef");
  CHECK(nm::multispace0(in("  \r\n\tx"))->value.size() == 5);
  CHECK(nm::line_ending(in("\r\nx"))->value == "\r\n");
  CHECK(nm::line_ending(in("\nx"))->value == "\n");
  CHECK(nm::not_line_ending(in("ab\r\n"))->value == "ab");

  CHECK(nm::dec<int>()(in("-42;"))->value == -42);
  CHECK(nm::dec<unsigned>()(in("7"))->value == 7u);
  CHECK(!nm::dec<uint8_t>()(in("300")));  // overflow rejected
  CHECK(nm::hex<uint32_t>()(in("ff10"))->value == 0xff10u);
  CHECK(nm::double_(in("-2.5e2rest"))->value == -250.0);
}

static void test_sequences() {
  auto p = nm::seq(nm::tag("a"), nm::dec<int>(), nm::tag("b"));
  auto r = p(in("a17b!"));
  CHECK(r && std::get<1>(r->value) == 17 && r->rest.size() == 1);

  auto pr = nm::pair(nm::alpha1, nm::digit1)(in("ab12"));
  CHECK(pr && pr->value.first == "ab" && pr->value.second == "12");
  auto sp = nm::separated_pair(nm::alpha1, nm::chr('='), nm::digit1)(in("k=9"));
  CHECK(sp && sp->value.first == "k" && sp->value.second == "9");
  CHECK(nm::preceded(nm::tag("0x"), nm::hex<uint32_t>())(in("0xff"))->value == 0xffu);
  CHECK(nm::terminated(nm::digit1, nm::tag(";"))(in("12;"))->value == "12");
  CHECK(nm::delimited(nm::chr('('), nm::dec<int>(), nm::chr(')'))(in("(8)"))->value == 8);
}

static void test_branch() {
  auto p = nm::alt(nm::tag("GET"), nm::tag("POST"), nm::tag("PUT"));
  CHECK(nm::as_str(p(in("POST"))->value) == "POST");
  CHECK(!p(in("HEAD")));

  // alt reports the error that got FURTHEST (better than nom)
  auto deep = nm::alt(nm::preceded(nm::tag("ab"), nm::tag("XY")), nm::tag("zz"));
  auto e = deep(in("abQQ"));
  CHECK(!e && e.error().offset == 2);

  // cut inside alt aborts remaining alternatives
  auto c = nm::alt(nm::preceded(nm::tag("a"), nm::cut(nm::tag("1"))), nm::tag("ab"));
  auto ce = c(in("ab"));
  CHECK(!ce && ce.error().kind == nm::errk::fail);

  auto perm = nm::permutation(nm::alpha1, nm::digit1, nm::chr('#'));
  auto pv = perm(in("42#xy"));
  CHECK(pv && std::get<0>(pv->value) == "xy" && std::get<1>(pv->value) == "42");
}

static void test_multi() {
  auto m0 = nm::many0(nm::tag("ab"))(in("ababX"));
  CHECK(m0 && m0->value.size() == 2 && nm::as_str(m0->rest.span()) == "X");
  CHECK(nm::many0(nm::tag("q"))(in("x"))->value.empty());
  CHECK(!nm::many1(nm::tag("q"))(in("x")));
  // zero-consumption guard
  CHECK(!nm::many0(nm::take_while([](uint8_t) { return false; }))(in("abc")));

  auto mn = nm::many_m_n(1, 2, nm::tag("a"))(in("aaa"));
  CHECK(mn && mn->value.size() == 2);
  auto mt = nm::many_till(nm::anychar, nm::tag("end"))(in("xyend."));
  CHECK(mt && mt->value.first.size() == 2 && nm::as_str(mt->rest.span()) == ".");
  CHECK(nm::count(nm::be_u16, 2)(nm::from("\x00\x01\x00\x02\xff", 5))->value[1] == 2);

  auto sl = nm::separated_list1(nm::chr(','), nm::dec<int>())(in("1,2,3;"));
  CHECK(sl && sl->value.size() == 3 && sl->value[2] == 3);
  CHECK(nm::separated_list0(nm::chr(','), nm::dec<int>())(in(";"))->value.empty());

  auto fm = nm::fold_many1(nm::dec<int>(), [] { return 0; },
                           [](int& acc, int v) { acc += v; })(in("5"));
  CHECK(fm && fm->value == 5);

  const uint8_t lv[] = {3, 'a', 'b', 'c', 'Z'};
  auto ld = nm::length_data(nm::u8)(nm::from(lv, sizeof lv));
  CHECK(ld && nm::as_str(ld->value) == "abc");
  auto lval = nm::length_value(nm::u8, nm::alpha1)(nm::from(lv, sizeof lv));
  CHECK(lval && lval->value == "abc" && nm::as_str(lval->rest.span()) == "Z");
  const uint8_t lc[] = {2, 5, 0, 6, 0};   // n=2, then 5 and 6 (LE)
  auto lcr = nm::length_count(nm::u8, nm::le_u16)(nm::from(lc, sizeof lc));
  CHECK(lcr && lcr->value.size() == 2 && lcr->value[1] == 6);
}

static void test_modifiers() {
  CHECK(nm::map(nm::dec<int>(), [](int v) { return v * 2; })(in("21"))->value == 42);
  auto mo = nm::map_opt(nm::dec<int>(), [](int v) {
    return v < 100 ? std::optional<int>(v) : std::nullopt;
  });
  CHECK(mo(in("42")) && !mo(in("101")));

  auto mp = nm::map_parser(nm::take(2), nm::dec<int>())(in("12x"));
  CHECK(mp && mp->value == 12 && nm::as_str(mp->rest.span()) == "x");

  auto fmp = nm::flat_map(nm::u8, [](uint8_t n) { return nm::take(n); })(
      nm::from("\x02" "abz", 4));
  CHECK(fmp && nm::as_str(fmp->value) == "ab");

  auto o = nm::opt(nm::tag("-"))(in("x"));
  CHECK(o && !o->value && o->rest.size() == 1);
  CHECK(nm::opt(nm::tag("-"))(in("-x"))->value.has_value());
  CHECK(!nm::cond(true, nm::tag("a"))(in("b")));
  CHECK(nm::cond(false, nm::tag("a"))(in("b")));

  auto pk = nm::peek(nm::tag("ab"))(in("abc"));
  CHECK(pk && pk->rest.size() == 3);
  CHECK(nm::not_(nm::tag("x"))(in("ab")));
  CHECK(!nm::not_(nm::tag("a"))(in("ab")));

  auto rec = nm::recognize(nm::seq(nm::alpha1, nm::digit1))(in("ab12."));
  CHECK(rec && nm::as_str(rec->value) == "ab12");
  auto con = nm::consumed(nm::dec<int>())(in("42x"));
  CHECK(con && nm::as_str(con->value.first) == "42" && con->value.second == 42);

  CHECK(nm::value(7, nm::tag("ok"))(in("ok"))->value == 7);
  CHECK(nm::verify(nm::dec<int>(), [](int v) { return v > 0; })(in("5")));
  CHECK(!nm::verify(nm::dec<int>(), [](int v) { return v > 0; })(in("-5")));
  CHECK(nm::success(1)(in(""))->value == 1);
  CHECK(!nm::fail()(in("x")));

  auto cm = nm::complete(nm::tag("abc"))(nm::streaming(in("ab")));
  CHECK(!cm && cm.error().kind == nm::errk::err);  // incomplete downgraded
  CHECK(nm::all_consuming(nm::tag("ab"))(in("ab")));
  CHECK(!nm::all_consuming(nm::tag("ab"))(in("abc")));
  CHECK(nm::eof(in("")) && !nm::eof(in("x")));
  CHECK(nm::rest_len(in("abc"))->value == 3);
  CHECK(nm::into<std::string>(nm::alpha1)(in("hi!"))->value == "hi");
}

static void test_numbers() {
  const uint8_t b[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
  nm::input i = nm::from(b, sizeof b);
  CHECK(nm::be_u16(i)->value == 0x0102);
  CHECK(nm::le_u16(i)->value == 0x0201);
  CHECK(nm::be_u24(i)->value == 0x010203u);
  CHECK(nm::be_u32(i)->value == 0x01020304u);
  CHECK(nm::le_u32(i)->value == 0x04030201u);
  CHECK(nm::be_u64(i)->value == 0x0102030405060708ull);
  CHECK(nm::le_u64(i)->value == 0x0807060504030201ull);

  const uint8_t neg[] = {0xff, 0xfe};
  CHECK(nm::be_i16(nm::from(neg, 2))->value == -2);
  CHECK(nm::le_i16(nm::from(neg, 2))->value == -257);

  const uint8_t f32be[] = {0x40, 0x49, 0x0f, 0xdb};  // pi
  auto pi = nm::be_f32(nm::from(f32be, 4));
  CHECK(pi && pi->value > 3.14f && pi->value < 3.15f);

  // runtime-selected endianness (the ELF trick)
  CHECK(nm::uint_<uint32_t>(std::endian::big)(i)->value == 0x01020304u);
  CHECK(nm::uint_<uint32_t>(std::endian::little)(i)->value == 0x04030201u);

  auto short_ = nm::be_u32(nm::streaming(nm::from(b, 2)));
  CHECK(!short_ && short_.error().kind == nm::errk::incomplete && short_.error().needed == 2);
  CHECK(nm::be_u32(nm::from(b, 2)).error().kind == nm::errk::err);
}

// finite_double / finite_float: double_ and float_ with inf and nan rejected.
static void test_finite_numbers() {
  CHECK(nm::finite_double(in("1.5"))->value == 1.5);
  CHECK(nm::finite_double(in("-2.5e2rest"))->value == -250.0);
  CHECK(nm::finite_float(in("0.25"))->value == 0.25f);
  for (const char* s : {"inf", "-inf", "nan", "infinity"}) {
    CHECK(!nm::finite_double(in(s)));
    CHECK(!nm::finite_float(in(s)));
    if (nm::double_(in(s)))  // libstdc++ parses inf/nan, finite_double then rejects them; libc++'s
                             // fallback parser already rejects them in double_ itself
      CHECK(nm::finite_double(in(s)).error().expected == std::string_view("a finite number"));
  }
  // exact on every stdlib: libc++ has no floating from_chars, and its fallback must still round
  // correctly (these two came out a few ulp off before)
  CHECK(nm::double_(in("1.7976931348623157e308"))->value == std::numeric_limits<double>::max());
  CHECK(nm::double_(in("1e300"))->value == 1e300);
  CHECK(nm::double_(in("0.0000000000000000001234"))->value == 1.234e-19);  // zeros eat no digits
  // out of range: double_ already fails; float_ would round 1e39 to inf, finite_float fails
  CHECK(!nm::double_(in("1e999")) && !nm::finite_double(in("1e999")));
  CHECK(nm::float_(in("1e39"))->value == std::numeric_limits<float>::infinity());
  CHECK(!nm::finite_float(in("1e39")));
}

// std::uint8_t buffers (a std::vector or std::array of bytes) parse like std::byte ones.
static void test_uint8_buffers() {
  std::vector<uint8_t> v{0x12, 0x34, 0x56, 0x78};
  nm::input iv = nm::from(v);
  CHECK(nm::be_u16(iv)->value == 0x1234);
  CHECK(nm::be_u32(nm::from(v))->value == 0x12345678u);
  std::array<uint8_t, 4> a{0x00, 0x01, 0x00, 0x02};
  CHECK(nm::be_u16(nm::from(a))->value == 0x0001);
  std::vector<std::byte> vb{std::byte{0x12}, std::byte{0x34}};
  CHECK(nm::be_u16(nm::from(vb))->value == 0x1234);
}

static void test_bits() {
  // 0b1010'1100, 0b0101'0011
  const uint8_t bb[] = {0xac, 0x53};
  // MSB0: 3 bits = 101, 5 bits = 01100, 8 bits = 01010011
  auto p = nm::bits(nm::bseq(nm::take_bits<uint8_t>(3), nm::take_bits<uint8_t>(5),
                             nm::take_bits<uint8_t>(8)));
  auto r = p(nm::from(bb, 2));
  CHECK(r && std::get<0>(r->value) == 0b101 && std::get<1>(r->value) == 0b01100 &&
        std::get<2>(r->value) == 0x53);

  // LSB0: 3 bits = 100 (low bits first), 5 bits = 10101
  auto pl = nm::bits(nm::bseq(nm::take_bits<uint8_t>(3, nm::bit_order::lsb0),
                              nm::take_bits<uint8_t>(5, nm::bit_order::lsb0)));
  auto rl = pl(nm::from(bb, 2));
  CHECK(rl && std::get<0>(rl->value) == 0b100 && std::get<1>(rl->value) == 0b10101);

  CHECK(nm::bits(nm::tag_bits(0b101, 3))(nm::from(bb, 2)));
  CHECK(!nm::bits(nm::tag_bits(0b111, 3))(nm::from(bb, 2)));
  CHECK(nm::bits(nm::bool_bit())(nm::from(bb, 2))->value == true);

  // partial byte rounds up on exit from bits()
  auto pr = nm::bits(nm::take_bits<uint8_t>(3))(nm::from(bb, 2));
  CHECK(pr && pr->rest.size() == 1);

  // bytes_() drops back to byte mode when aligned
  auto mix = nm::bits(nm::bseq(nm::take_bits<uint8_t>(8), nm::bytes_(nm::u8)));
  auto mr = mix(nm::from(bb, 2));
  CHECK(mr && std::get<1>(mr->value) == 0x53);
}

static void test_strct() {
  static_assert(nm::wire_size_v<vlan_tag> == 4);
  static_assert(nm::wire_size_v<mixed_endian> == 7);
  static_assert(nm::wire_size_v<outer_msg> == 13);

  const uint8_t vt[] = {0x60, 0x2a, 0x08, 0x00};  // pcp=3 dei=0 vid=42 ether=0x800
  auto r = nm::strct<vlan_tag>()(nm::from(vt, 4));
  CHECK(r && r->value.pcp == 3 && r->value.dei == 0 && r->value.vid == 42 &&
        uint16_t(r->value.ether) == 0x0800);

  const uint8_t me[] = {0x12, 0x34, 0x78, 0x56, 0x34, 0x12, 0x99};
  auto m = nm::strct<mixed_endian>()(nm::from(me, 7));
  CHECK(m && uint16_t(m->value.big) == 0x1234 && uint32_t(m->value.little) == 0x12345678u &&
        m->value.plain == 0x99);

  const uint8_t om[] = {7, 0x0a, 0x00, 0x14, 0x00, 0xde, 0xad, 0xbe, 0xef,
                        0x40, 0x00, 0x00, 0x00};  // scale = 2.0f BE
  auto o = nm::strct<outer_msg>()(nm::from(om, sizeof om));
  CHECK(o && o->value.kind == 7 && uint16_t(o->value.pt.x) == 10 &&
        uint16_t(o->value.pt.y) == 20 && o->value.raw[3] == 0xef &&
        float(o->value.scale) == 2.0f);

  // ibits sign extension: a = 0b1111 -> -1;  lsb0 pair in third byte
  const uint8_t sb[] = {0xf5, 0b11'100001, 0x00};
  static_assert(nm::wire_size_v<signed_bits> == 2);
  auto s = nm::strct<signed_bits>()(nm::from(sb, 3));
  CHECK(s && s->value.a == -1 && s->value.b == 5);
  CHECK(s && s->value.c == -31 && s->value.d == 3);  // lsb0: c=0b100001(-31), d=0b11

  // composes with combinators
  auto two = nm::count(nm::strct<vlan_tag>(), 2)(
      nm::from("\x60\x2a\x08\x00\x20\x01\x86\xdd", 8));
  CHECK(two && two->value[1].vid == 1 && uint16_t(two->value[1].ether) == 0x86dd);

  auto inc = nm::strct<vlan_tag>()(nm::streaming(nm::from(vt, 2)));
  CHECK(!inc && inc.error().kind == nm::errk::incomplete && inc.error().needed == 2);
}

// std::array<described, N> at a non-zero byte offset: every element must decode from its own
// 3 bytes (guards the offset arithmetic of the array branch, strct and overlay alike)
static void test_array_of_described_at_offset() {
  static_assert(nm::wire_size_v<hop_msg> == 12);
  const uint8_t hm[] = {0xBE, 0xEF,                          // tag
                        0x01, 0xBB, 0x11,                    // hops[0]: port 0x01bb, ttl 0x11
                        0x02, 0x00, 0x22,                    // hops[1]: port 0x0200, ttl 0x22
                        0x03, 0xCC, 0x33,                    // hops[2]: port 0x03cc, ttl 0x33
                        0x7A};                               // end
  const uint16_t want_port[3] = {0x01bb, 0x0200, 0x03cc};
  const uint8_t want_ttl[3] = {0x11, 0x22, 0x33};

  auto r = nm::strct<hop_msg>()(nm::from(hm, sizeof hm));
  CHECK(r && r->rest.size() == 0);
  if (r) {
    CHECK(uint16_t(r->value.tag) == 0xBEEF && r->value.end == 0x7A);
    for (std::size_t i = 0; i < 3; ++i) {
      CHECK(uint16_t(r->value.hops[i].port) == want_port[i]);
      CHECK(r->value.hops[i].ttl == want_ttl[i]);
    }
  }

  auto ov = nm::overlay<hop_msg>()(nm::from(hm, sizeof hm));
  CHECK(ov && ov->value.raw().size() == 12);
  if (ov) {
    const hop_msg m = ov->value.to_struct();
    for (std::size_t i = 0; i < 3; ++i) {
      CHECK(uint16_t(m.hops[i].port) == want_port[i]);
      CHECK(m.hops[i].ttl == want_ttl[i]);
    }
    CHECK(m.end == 0x7A);
  }
}

static void test_view() {
  const uint8_t vt[] = {0x60, 0x2a, 0x08, 0x00, 0xff};
  auto r = nm::overlay<vlan_tag>()(nm::from(vt, 5));
  CHECK(r && r->rest.size() == 1);
  auto v = r->value;
  CHECK(v.get<"pcp">() == 3);
  CHECK(v.get<"vid">() == 42);
  CHECK(v.get<"ether">() == 0x0800);
  CHECK(v.raw().size() == 4);
  vlan_tag t = v.to_struct();
  CHECK(t.vid == 42);

  const uint8_t om[] = {7, 0x0a, 0x00, 0x14, 0x00, 0xde, 0xad, 0xbe, 0xef,
                        0x40, 0x00, 0x00, 0x00};
  auto ov = nm::overlay<outer_msg>()(nm::from(om, sizeof om));
  CHECK(ov->value.get<"kind">() == 7);
  CHECK(ov->value.get<"pt">().get<"y">() == 20);  // nested views
  auto raw = ov->value.get<"raw">();
  CHECK(raw[0] == 0xde && raw.size() == 4);
  CHECK(ov->value.get<"scale">() == 2.0f);
}

static void test_schema() {
  const auto& s = nm::schema_of<outer_msg>();
  CHECK(s.name == "outer_msg" && s.fields.size() == 4);
  CHECK(s.fields[0].kind == nm::dkind::u8);
  CHECK(s.fields[1].kind == nm::dkind::record && s.fields[1].nested->fields.size() == 2);
  CHECK(s.fields[2].kind == nm::dkind::fixed_bin && s.fields[2].size == 4);
  CHECK(s.fields[3].kind == nm::dkind::f32);

  CHECK(nm::arrow_format(s.fields[0]) == "C");
  CHECK(nm::arrow_format(s.fields[1]) == "+s");
  CHECK(nm::arrow_format(s.fields[2]) == "w:4");
  CHECK(nm::arrow_format(s.fields[3]) == "f");

  auto avro = nm::avro_schema<outer_msg>();
  CHECK(avro.find("\"type\":\"record\"") != std::string::npos);
  CHECK(avro.find("\"name\":\"pt\"") != std::string::npos);
  CHECK(avro.find("\"float\"") != std::string::npos);

  outer_msg om{};
  om.kind = 3; om.pt.x = 1; om.pt.y = 2; om.raw = {0xde, 0xad, 0xbe, 0xef};
  om.scale = 1.5f;
  CHECK(nm::to_json(om) ==
        R"({"kind":3,"pt":{"x":1,"y":2},"raw":"deadbeef","scale":1.5})");
  CHECK(nm::csv_header<outer_msg>() == "kind,pt.x,pt.y,raw,scale");
  CHECK(nm::csv_row(om) == "3,1,2,\"deadbeef\",1.5");
}

static void test_soa() {
  nm::soa<outer_msg> cols(2);
  CHECK(cols.columns().size() == 5);  // kind, pt.x, pt.y, raw, scale
  CHECK(cols.columns()[1].name == "pt.x");
  CHECK(cols.columns()[3].kind == nm::dkind::fixed_bin && cols.columns()[3].elem_bytes == 4);
  CHECK(cols.columns()[4].arrow == "f");

  outer_msg om{};
  for (int i = 0; i < 5; ++i) {
    om.kind = uint8_t(i);
    om.pt.x = uint16_t(i * 10);
    om.scale = float(i);
    cols.push(om);
  }
  CHECK(cols.rows() == 5);
  std::size_t chunks = 0, seen = 0;
  cols.for_each_chunk([&](const auto& ch) {
    ++chunks;
    auto kinds = ch.template as<uint8_t>(0);
    auto xs    = ch.template as<uint16_t>(1);
    for (std::size_t r = 0; r < ch.rows; ++r, ++seen) {
      CHECK(kinds[r] == seen);
      CHECK(xs[r] == seen * 10);
    }
    CHECK(ch.col(3).size() == ch.rows * 4);
  });
  CHECK(chunks == 3 && seen == 5);  // 2 + 2 + 1

  // chunk_count()/chunk_at() must expose the SAME sequence for_each_chunk visits, in the same
  // order -- they exist so callers can build a std::views pipeline over the chunks, which is only
  // sound if the indexed view and the visitor cannot disagree.
  CHECK(cols.chunk_count() == chunks);
  std::size_t indexed_seen = 0;
  for (std::size_t c = 0; c < cols.chunk_count(); ++c) {
    const auto& ch = cols.chunk_at(c);
    auto kinds = ch.template as<uint8_t>(0);
    for (std::size_t r = 0; r < ch.rows; ++r, ++indexed_seen) CHECK(kinds[r] == indexed_seen);
  }
  CHECK(indexed_seen == seen);
  // the open remainder is the last index (5 rows at chunk_rows=2 -> 2 + 2 + 1)
  CHECK(cols.chunk_at(cols.chunk_count() - 1).rows == 1);

  // sealing folds the open chunk in without changing the sequence's length or contents
  cols.seal();
  CHECK(cols.chunk_count() == chunks);
  CHECK(cols.chunk_at(cols.chunk_count() - 1).rows == 1);

  // an empty table has no chunks at all (the open remainder is not counted while it is empty)
  nm::soa<outer_msg> empty(2);
  CHECK(empty.chunk_count() == 0);
}

static void test_errors() {
  auto p = nm::context("frame", nm::preceded(nm::tag("\xaa"), nm::context("body",
              nm::cut(nm::tag("\xbb")))));
  nm::input i = nm::from("\xaa\xcc\xdd", 3);
  auto r = p(i);
  CHECK(!r && r.error().kind == nm::errk::fail && r.error().offset == 1);
  std::string msg = r.error().render(i);
  CHECK(msg.find("offset 1") != std::string::npos);
  CHECK(msg.find("in body") != std::string::npos);
  CHECK(msg.find("in frame") != std::string::npos);
  CHECK(msg.find("^^") != std::string::npos);
  CHECK(msg.find("cc") != std::string::npos);  // hex window shows the bad byte

  auto inc = nm::be_u32(nm::from("\x01", 1));
  std::string m2 = inc.error().render(nm::from("\x01", 1));
  CHECK(m2.find("need 3 more") != std::string::npos);

  // context frames live in a per-thread ring; frames() copies them out
  const auto ch = r.error().frames();
  CHECK(ch.size == 2 && !ch.expired);
  CHECK(std::string(ch[0].label) == "body" && ch[0].offset == 1);
  CHECK(std::string(ch[1].label) == "frame" && ch[1].offset == 0);

  // two errors whose chains interleave in the ring each keep their own chain
  nm::error a = nm::make_err(i, "a").error(), b = nm::make_err(i, "b").error();
  a.push_context("a1", 1);
  b.push_context("b1", 2);
  a.push_context("a2", 3);  // not contiguous any more: a's chain is re-appended
  b.push_context("b2", 4);
  const auto ca = a.frames(), cb = b.frames();
  CHECK(ca.size == 2 && std::string(ca[0].label) == "a1" && std::string(ca[1].label) == "a2");
  CHECK(cb.size == 2 && std::string(cb[0].label) == "b1" && std::string(cb[1].label) == "b2");
  CHECK(ca[1].offset == 3 && cb[1].offset == 4);

  // frames beyond max_context are dropped (innermost kept)
  nm::error deep = nm::make_err(i, "deep").error();
  for (int k = 0; k < 10; ++k) deep.push_context("lvl", std::size_t(k));
  CHECK(deep.frames().size == nm::max_context && deep.frames()[0].offset == 0);

  // a chain overwritten by later frames reports `expired` instead of wrong labels
  nm::error old = nm::make_err(i, "old").error();
  old.push_context("old", 0);
  for (int k = 0; k < 300; ++k) { nm::error t = nm::make_err(i, "t").error(); t.push_context("t", 0); }
  CHECK(old.frames().expired && old.frames().size == 0);
  CHECK(old.render(i).find("no longer available") != std::string::npos);

  // the chain belongs to the producing thread
  nm::error mine = nm::make_err(i, "x").error();
  mine.push_context("here", 0);
  bool other_expired = false;
  std::thread([&] { other_expired = mine.frames().expired; }).join();
  CHECK(other_expired && mine.frames().size == 1);

  // compact layout pledges (docs/HOT_PATH_LAYOUT.md)
  static_assert(sizeof(nm::error) <= 24 && (sizeof(void*) != 8 || sizeof(nm::error) == 24));
  static_assert(sizeof(nm::input) == nm::input_pledge_bytes);
  static_assert(sizeof(void*) != 8 || sizeof(nm::input) == (NANOM_GENERATION ? 40 : 24));
  static_assert(sizeof(nm::result<std::uint64_t>) <= sizeof(std::uint64_t) + sizeof(nm::input) + 8);
  static_assert(std::is_trivially_copyable_v<nm::result<std::uint64_t>> == false);  // input copies field-wise

  // input: offset/base/live are packed into one word and survive advance/with_range
  const char buf[] = "0123456789";
  nm::input w = nm::from(buf, 10);
  nm::input s = nm::streaming(w.advance(3));
  CHECK(s.offset() == 3 && s.live() && s.base() == w.first && s.size() == 7);
  nm::input sub = s.with_range(w.first + 5, w.first + 8);
  CHECK(sub.offset() == 5 && sub.live() && sub.base() == w.first && sub.size() == 3);
  nm::input back = sub.with_range(w.first + 1, w.first + 2);  // moving backwards stays exact
  CHECK(back.offset() == 1 && back.live() && back.base() == w.first);
  back.set_live(false);
  CHECK(!back.live() && back.offset() == 1);
  nm::input explicit_base{w.first + 4, w.first + 6, w.first, true};
  CHECK(explicit_base.offset() == 4 && explicit_base.live() && explicit_base.base() == w.first);
}

// Device-purity guard: the zero-copy decode path (be/le, bit fields, plain
// scalars) must be fully constexpr — i.e. free of allocation, I/O, exceptions
// and other host-only runtime dependencies. If it evaluates at compile time it
// is eligible to run in a GPU kernel (see docs/GPU.md). Checked at compile time.
namespace cx_proof {
constexpr std::array<std::byte, 8> vlan_bytes = [] {
  std::array<std::byte, 8> a{};
  const unsigned char b[8] = {0x60, 0x2a, 0x08, 0x00, /*mixed*/ 0x12, 0x34, 0x56, 0x78};
  for (int i = 0; i < 8; ++i) a[i] = std::byte(b[i]);
  return a;
}();
constexpr vlan_tag decode_vlan() {
  nm::input in{nm::bytes(vlan_bytes.data(), 4)};
  return nm::overlay<vlan_tag>()(in)->value.to_struct();
}
static_assert(decode_vlan().pcp == 3, "constexpr bit-field decode (msb0)");
static_assert(decode_vlan().vid == 42, "constexpr multi-byte bit-field decode");
static_assert(std::uint16_t(decode_vlan().ether) == 0x0800, "constexpr be<> decode");
static_assert(nm::strct<vlan_tag>()(nm::input{nm::bytes(vlan_bytes.data(), 4)})->value.dei == 0,
              "constexpr strct<> decode");
}  // namespace cx_proof

static void test_phase0_fixes() {
  // Streaming incomplete propagation in opt, not_, separated_list0/1
  {
    auto r1 = nm::opt(nm::tag("GET"))(nm::streaming(in("GE")));
    CHECK(!r1 && r1.error().kind == nm::errk::incomplete && r1.error().needed == 1);

    auto r2 = nm::opt(nm::tag("GET"))(nm::streaming(in("PU")));
    CHECK(r2 && !r2->value.has_value() && r2->rest.size() == 2);

    auto r3 = nm::not_(nm::tag("GET"))(nm::streaming(in("GE")));
    CHECK(!r3 && r3.error().kind == nm::errk::incomplete);

    auto r4 = nm::not_(nm::tag("GET"))(nm::streaming(in("PU")));
    CHECK(r4 && r4->rest.size() == 2);

    auto r5 = nm::separated_list0(nm::tag(", "), nm::tag("ab"))(nm::streaming(in("ab, a")));
    CHECK(!r5 && r5.error().kind == nm::errk::incomplete);

    auto r6 = nm::separated_list0(nm::tag(", "), nm::tag("ab"))(nm::streaming(in("ab,")));
    CHECK(!r6 && r6.error().kind == nm::errk::incomplete);

    auto r7 = nm::separated_list1(nm::tag(", "), nm::tag("ab"))(nm::streaming(in("a")));
    CHECK(!r7 && r7.error().kind == nm::errk::incomplete);
  }

  // line_ending provenance: returned string_view must point inside input buffer
  {
    const std::string lf_buf = "\nrest";
    auto r_lf = nm::line_ending(nm::from(std::string_view(lf_buf)));
    CHECK(r_lf && r_lf->value == "\n" && r_lf->value.data() == lf_buf.data());

    const std::string crlf_buf = "\r\nrest";
    auto r_crlf = nm::line_ending(nm::from(std::string_view(crlf_buf)));
    CHECK(r_crlf && r_crlf->value == "\r\n" && r_crlf->value.data() == crlf_buf.data());
  }

  // Phase 1: stateless constexpr tag<"LIT">(), compact owned_pattern, soa::push(view<T>)
  {
    constexpr auto p_get = nm::tag<"GET">();
    static_assert(sizeof(p_get) == 1, "tag<Lit>() must be stateless");
    static_assert(sizeof(nm::detail::owned_pattern) <= 32, "owned_pattern must stay <= 32 B");
    auto r = p_get(in("GET /"));
    CHECK(r && nm::as_str(r->value) == "GET" && nm::as_str(r->rest.span()) == " /");
    auto rs = p_get(nm::streaming(in("GE")));
    CHECK(!rs && rs.error().kind == nm::errk::incomplete && rs.error().needed == 1);
    auto rm = p_get(nm::streaming(in("PU")));
    CHECK(!rm && rm.error().kind == nm::errk::err);

    // constexpr evaluation of tag<"GET">()
    constexpr bool cx_tag = [] {
      std::array<std::byte, 4> s{std::byte('G'), std::byte('E'), std::byte('T'), std::byte('/')};
      auto res = nm::tag<"GET">()(nm::input{nm::bytes(s.data(), s.size())});
      return res.has_value() && res->value.size() == 3 && res->rest.size() == 1;
    }();
    static_assert(cx_tag, "tag<Lit>() must work in constant expressions");

    // soa::push(view<T>) matches soa::push(T)
    const unsigned char raw_vlan[4] = {0x60, 0x2a, 0x08, 0x00};
    auto ov = nm::overlay<vlan_tag>()(nm::from(raw_vlan, 4));
    auto st = nm::strct<vlan_tag>()(nm::from(raw_vlan, 4));
    CHECK(ov && st);
    nm::soa<vlan_tag> t_view(8), t_val(8);
    t_view.push(ov->value);
    t_val.push(st->value);
    CHECK(t_view.rows() == 1 && t_val.rows() == 1);
    CHECK(t_view.chunk_at(0).as<uint8_t>(0)[0] == t_val.chunk_at(0).as<uint8_t>(0)[0]);
    CHECK(t_view.chunk_at(0).as<uint16_t>(2)[0] == 42u);
    CHECK(t_view.chunk_at(0).as<uint16_t>(3)[0] == 0x0800u);
  }
}

struct ptp_ts_hdr {
  nm::be_u48_t seconds;
  nm::be<uint32_t> nanos;
  nm::be_u24_t ttl24;
  nm::le_u24_t le24;
  bool operator==(const ptp_ts_hdr&) const = default;
};
NANOM_DESCRIBE(ptp_ts_hdr, seconds, nanos, ttl24, le24);

struct wide_40_fields {
  uint8_t f01, f02, f03, f04, f05, f06, f07, f08, f09, f10;
  uint8_t f11, f12, f13, f14, f15, f16, f17, f18, f19, f20;
  uint8_t f21, f22, f23, f24, f25, f26, f27, f28, f29, f30;
  uint8_t f31, f32, f33, f34, f35, f36, f37, f38, f39, f40;
};
NANOM_DESCRIBE(wide_40_fields,
               f01, f02, f03, f04, f05, f06, f07, f08, f09, f10,
               f11, f12, f13, f14, f15, f16, f17, f18, f19, f20,
               f21, f22, f23, f24, f25, f26, f27, f28, f29, f30,
               f31, f32, f33, f34, f35, f36, f37, f38, f39, f40);

static void test_phase2_ergonomics() {
  // WP-2.1: wire-type converting ctors, ==/<=>, = default struct equality, be_u24_t / be_u48_t
  {
    static_assert(std::is_trivially_copyable_v<nm::ubits<12>>);
    static_assert(std::is_trivially_copyable_v<nm::ibits<12>>);
    static_assert(std::is_trivially_copyable_v<nm::be<uint16_t>>);
    static_assert(std::is_trivially_copyable_v<nm::be_u24_t>);
    static_assert(std::is_trivially_copyable_v<nm::be_u48_t>);
    static_assert(nm::wire_size_v<ptp_ts_hdr> == 16);

    vlan_tag v{.pcp = 5, .dei = 1, .vid = 42, .ether = 0x0800};
    CHECK(v.pcp == 5 && 5 == v.pcp && v.pcp < 6);
    CHECK(v.vid == 42 && v.ether == 0x0800 && 0x0800 == v.ether && v.ether != 0x86dd);
    v.vid = 100;
    CHECK(v.vid == 100);

    const uint8_t raw[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,  // be_u48: 0x000102030405
        0x00, 0x00, 0x00, 0x2a,              // be_u32: 42
        0xab, 0xcd, 0xef,                    // be_u24: 0xabcdef
        0x34, 0x12, 0x00                     // le_u24: 0x001234
    };
    auto r = nm::strct<ptp_ts_hdr>()(nm::from(raw, sizeof raw));
    CHECK(r && r->value.seconds == 0x000102030405ULL && r->value.nanos == 42u &&
          r->value.ttl24 == 0xabcdefu && r->value.le24 == 0x1234u);
    ptp_ts_hdr expected{.seconds = 0x000102030405ULL, .nanos = 42u, .ttl24 = 0xabcdefu, .le24 = 0x1234u};
    CHECK(r->value == expected);
    auto ov = nm::overlay<ptp_ts_hdr>()(nm::from(raw, sizeof raw));
    CHECK(ov && ov->value.get<"seconds">() == 0x000102030405ULL &&
          ov->value.get<"ttl24">() == 0xabcdefu && ov->value.get<"le24">() == 0x1234u);
  }

  // WP-2.2: fold_many0/1/m_n with both void mutating and Rust-style returning lambdas
  {
    const uint8_t b[4] = {1, 2, 3, 4};
    auto r_mut = nm::fold_many0(nm::u8, [] { return 0; }, [](int& acc, uint8_t v) { acc += v; })(nm::from(b, 4));
    auto r_ret = nm::fold_many0(nm::u8, [] { return 0; }, [](int acc, uint8_t v) { return acc + v; })(nm::from(b, 4));
    CHECK(r_mut && r_mut->value == 10 && r_ret && r_ret->value == 10);

    auto r1 = nm::fold_many1(nm::u8, [] { return 1; }, [](int acc, uint8_t v) { return acc * v; })(nm::from(b, 4));
    CHECK(r1 && r1->value == 24);

    auto rmn = nm::fold_many_m_n(2, 3, nm::u8, [] { return 0; }, [](int acc, uint8_t v) { return acc + v; })(nm::from(b, 4));
    CHECK(rmn && rmn->value == 6 && rmn->rest.size() == 1);
  }

  // WP-2.3: 10-element seq & expected-aware map_res
  {
    const uint8_t ten[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    auto p10 = nm::seq(nm::u8, nm::u8, nm::u8, nm::u8, nm::u8,
                       nm::u8, nm::u8, nm::u8, nm::u8, nm::u8);
    auto r10 = p10(nm::from(ten, 10));
    CHECK(r10 && std::get<0>(r10->value) == 0 && std::get<9>(r10->value) == 9);

    auto mr_ok = nm::map_res(nm::dec<int>(), [](int v) -> nm::expected<int, const char*> {
      if (v < 0) return nm::unexpected<const char*>{"must be non-negative"};
      return v * 2;
    });
    CHECK(mr_ok(in("21")) && mr_ok(in("21"))->value == 42);
    auto mr_bad = mr_ok(in("-3"));
    CHECK(!mr_bad && std::string_view(mr_bad.error().expected) == "must be non-negative");

    auto mr_err = nm::map_res(nm::u8, [](uint8_t) -> nm::expected<int, nm::error> {
      nm::error e{};
      e.kind = nm::errk::fail;
      e.expected = "custom fatal";
      return nm::unexpected<nm::error>{e};
    })(in("x"));
    CHECK(!mr_err && mr_err.error().kind == nm::errk::fail &&
          std::string_view(mr_err.error().expected) == "custom fatal");
  }

  // WP-2.4: scoped parser pipes (`|`) & latching nm::cursor
  {
    auto p_pipe = nm::dec<int>()
                | nm::map([](int x) { return x + 1; })
                | nm::verify([](int x) { return x > 10; })
                | nm::context("big_num");
    auto ok = p_pipe(in("41"));
    CHECK(ok && ok->value == 42);
    auto bad = p_pipe(in("5"));
    CHECK(!bad && bad.error().frames().size == 1);

    // Pre-composed reusable adaptor chain
    auto stage = nm::map([](uint8_t b) { return int(b) * 2; })
               | nm::verify([](int x) { return x >= 10; })
               | nm::into<long>();
    auto p2 = nm::u8 | stage | nm::opt() | nm::all_consuming();
    const uint8_t one[1] = {7};
    auto r2 = p2(nm::from(one, 1));
    CHECK(r2 && r2->value.has_value() && *r2->value == 14L);

    auto p_many = nm::chr('a') | nm::many1() | nm::recognize();
    auto rm = p_many(in("aaab"));
    CHECK(rm && nm::as_str(rm->value) == "aaa" && rm->rest.size() == 1);

    // constexpr pipe evaluation
    constexpr bool cx_pipe = [] {
      std::array<std::byte, 2> raw{std::byte{3}, std::byte{4}};
      auto p = nm::u8 | nm::map([](uint8_t b) { return int(b) + 10; }) | nm::verify([](int x) { return x == 13; });
      auto r = p(nm::input{nm::bytes(raw.data(), raw.size())});
      return r.has_value() && r->value == 13 && r->rest.size() == 1;
    }();
    static_assert(cx_pipe, "parser pipes must work in constant expressions");

    // Latching nm::cursor
    const uint8_t pkt[6] = {0x00, 0x2a, 0x01, 0x02, 0x03, 0x04};
    nm::cursor c{nm::from(pkt, sizeof pkt)};
    auto a = c.next(nm::be_u16);
    c.skip(2);
    auto b = c.next(nm::be_u16);
    auto res = c.finish(a + b);
    CHECK(res && res->value == (0x002a + 0x0304) && res->rest.empty());

    // Cursor latches first error (including streaming incomplete)
    nm::cursor cs{nm::streaming(nm::from(pkt, 1))};
    (void)cs.next(nm::be_u16);  // incomplete(1)
    (void)cs.next(nm::be_u32);  // ignored because first error already latched
    CHECK(!cs && cs.failure().kind == nm::errk::incomplete && cs.failure().needed == 1);
    auto res_fail = cs.finish(0);
    CHECK(!res_fail && res_fail.error().kind == nm::errk::incomplete);
  }

  // WP-2.5: soa::chunk::column<Name>() / span<Name>() and 40-field NANOM_DESCRIBE
  {
    nm::soa<outer_msg> tbl(8);
    outer_msg bx{0xaa, inner_pt{nm::le<uint16_t>(11), nm::le<uint16_t>(22)}, {1, 2, 3, 4}, 2.5f};
    tbl.push(bx);
    const auto& ch = tbl.chunk_at(0);
    CHECK(ch.column<"kind">().size() == 1);
    CHECK(ch.span<"kind">().size() == 1 && ch.span<"kind">()[0] == 0xaa);
    CHECK(ch.span<"pt.x">()[0] == 11u && ch.span<"pt.y">()[0] == 22u);
    CHECK(ch.span<"raw">()[0][3] == 4u && ch.span<"scale">()[0] == 2.5f);

    std::array<uint8_t, 40> raw40{};
    for (uint8_t i = 0; i < 40; ++i) raw40[i] = uint8_t(i + 1);
    auto r40 = nm::strct<wide_40_fields>()(nm::from(raw40));
    CHECK(r40 && r40->value.f01 == 1 && r40->value.f40 == 40);
  }
}

int main() {
  test_primitives();
  test_characters();
  test_sequences();
  test_branch();
  test_multi();
  test_modifiers();
  test_numbers();
  test_uint8_buffers();
  test_finite_numbers();
  test_bits();
  test_strct();
  test_array_of_described_at_offset();
  test_view();
  test_schema();
  test_soa();
  test_errors();
  test_phase0_fixes();
  test_phase2_ergonomics();
  if (failures) {
    std::printf("%d FAILURE(S)\n", failures);
    return 1;
  }
  std::printf("all tests passed\n");
  return 0;
}
