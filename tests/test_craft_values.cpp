// SPDX-License-Identifier: Apache-2.0
// Tests for nanom/craft_values.hpp and the range check of the put_* integer writers.
// Every writer is round-tripped against the parser it mirrors (value -> bytes -> value -> bytes),
// pinned to golden bytes from the format's own documentation (MIDI, DWARF/LEB128, protobuf), and
// checked to report an encode_error instead of writing a truncated or wrong value.
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

#include "check.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;

template <class... F>
struct overloaded : F... { using F::operator()...; };
template <class... F>
overloaded(F...) -> overloaded<F...>;

template <class C>
static std::vector<std::byte> bytes_of(const C& c) {
  auto v = nc::to_vector(c);
  return v ? *v : std::vector<std::byte>{};
}
template <class C>
static bool refused(const C& c) { return !nc::to_vector(c).has_value(); }

static std::vector<std::byte> B(std::initializer_list<int> xs) {
  std::vector<std::byte> v;
  for (int x : xs) v.push_back(std::byte(x));
  return v;
}

static void test_integer_range_check() {
  SECTION("put_* integers: in range is written, out of range is an error, never truncated");
  CHECK(bytes_of(nc::put_u8(std::size_t(255))) == B({0xFF}));
  CHECK(refused(nc::put_u8(std::size_t(300))));            // was a silent 0x2C before
  CHECK(refused(nc::put_be16(70000)));
  CHECK(bytes_of(nc::put_be16(-2)) == B({0xFF, 0xFE}));     // signed range: two's complement
  CHECK(bytes_of(nc::put_be16(-32768)) == B({0x80, 0x00}));
  CHECK(refused(nc::put_be16(-32769)));
  CHECK(bytes_of(nc::put_le24(std::int64_t(-1))) == B({0xFF, 0xFF, 0xFF}));
  CHECK(bytes_of(nc::put_be64(std::int64_t(-1))) == B({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}));
  CHECK(bytes_of(nc::put_u8(std::uint8_t(7))) == B({7}));   // the exact-width call is unchanged
  const std::vector<int> many(300);
  CHECK(refused(nc::put_u8(many.size()) + nc::put_bytes(std::span<const std::byte>{})));
}

static void test_floats() {
  SECTION("floats: put_be_f32 / put_le_f32 / put_be_f64 / put_le_f64 mirror be_f32 ... le_f64");
  CHECK(bytes_of(nc::put_be_f32(1.0f)) == B({0x3F, 0x80, 0x00, 0x00}));
  CHECK(bytes_of(nc::put_le_f64(1.0)) == B({0, 0, 0, 0, 0, 0, 0xF0, 0x3F}));
  for (float f : {0.0f, -0.0f, 1.5f, -3.25e-7f, std::numeric_limits<float>::max(), std::numeric_limits<float>::infinity()}) {
    CHECK_ROUNDTRIP(nm::be_f32, nc::put_be_f32, f);
    CHECK_ROUNDTRIP(nm::le_f32, nc::put_le_f32, f);
  }
  for (double d : {0.0, 2.5, -1e300, std::numeric_limits<double>::denorm_min()}) {
    CHECK_ROUNDTRIP(nm::be_f64, nc::put_be_f64, d);
    CHECK_ROUNDTRIP(nm::le_f64, nc::put_le_f64, d);
  }
  const auto nan_bits = B({0x7F, 0xC0, 0x00, 0x01});      // a NaN payload survives bytes -> float -> bytes
  CHECK_BYTES_ROUNDTRIP(nm::be_f32, nc::put_be_f32, nan_bits);
}

static void test_varints() {
  SECTION("sleb128 (DWARF examples), zigzag (protobuf examples), vlq (MIDI examples)");
  CHECK(bytes_of(nc::put_sleb128(2)) == B({0x02}));
  CHECK(bytes_of(nc::put_sleb128(-2)) == B({0x7E}));
  CHECK(bytes_of(nc::put_sleb128(127)) == B({0xFF, 0x00}));
  CHECK(bytes_of(nc::put_sleb128(-128)) == B({0x80, 0x7F}));
  CHECK(bytes_of(nc::put_zigzag(-1)) == B({0x01}));
  CHECK(bytes_of(nc::put_zigzag(2147483647)) == B({0xFE, 0xFF, 0xFF, 0xFF, 0x0F}));
  CHECK(bytes_of(nc::put_vlq(0)) == B({0x00}));
  CHECK(bytes_of(nc::put_vlq(128)) == B({0x81, 0x00}));
  CHECK(bytes_of(nc::put_vlq(0x0FFFFFFF)) == B({0xFF, 0xFF, 0xFF, 0x7F}));
  constexpr std::int64_t lo = std::numeric_limits<std::int64_t>::min(), hi = std::numeric_limits<std::int64_t>::max();
  for (std::int64_t v : {std::int64_t(0), std::int64_t(1), std::int64_t(-1), std::int64_t(63), std::int64_t(-64),
                         std::int64_t(64), std::int64_t(-65), std::int64_t(1) << 40, lo, hi}) {
    CHECK_ROUNDTRIP(nm::sleb128<std::int64_t>(), nc::put_sleb128, v);
    CHECK_ROUNDTRIP(nm::zigzag_varint<std::int64_t>(), nc::put_zigzag, v);
  }
  for (std::uint64_t v : {std::uint64_t(0), std::uint64_t(127), std::uint64_t(128), std::uint64_t(1) << 35,
                          std::numeric_limits<std::uint64_t>::max()}) {
    CHECK_ROUNDTRIP(nm::vlq<std::uint64_t>(), nc::put_vlq, v);
    CHECK_ROUNDTRIP(nm::uleb128<std::uint64_t>(), nc::put_uleb128, v);
  }
  CHECK_ROUNDTRIP(nm::vlq<std::uint32_t>(4), nc::put_vlq, std::uint32_t(0x0FFFFFFF));
  const auto five = B({0x81, 0x80, 0x80, 0x80, 0x00});
  CHECK(!nm::vlq<std::uint32_t>(4)(nm::from(std::span<const std::byte>(five))));   // MIDI: at most 4 bytes
  const auto wide = B({0x90, 0x80, 0x80, 0x80, 0x00});
  CHECK(!nm::vlq<std::uint32_t>()(nm::from(std::span<const std::byte>(wide))));    // 2^32 does not fit
}

static void test_bits() {
  SECTION("put_bits mirrors bits(bseq(take_bits ...)) in msb0 and lsb0 order");
  CHECK(bytes_of(nc::put_bits<3, 1, 12>(5, 0, 100)) == B({0xA0, 0x64}));   // an 802.1Q TCI
  auto msb = nm::bits(nm::bseq(nm::take_bits<std::uint8_t>(3), nm::take_bits<std::uint8_t>(1),
                               nm::take_bits<std::uint16_t>(12)));
  auto put_msb = [](const auto& t) { return nc::put_bits<3, 1, 12>(std::get<0>(t), std::get<1>(t), std::get<2>(t)); };
  CHECK_ROUNDTRIP(msb, put_msb, std::tuple<std::uint8_t, std::uint8_t, std::uint16_t>{7, 1, 4095});
  CHECK_ROUNDTRIP(msb, put_msb, std::tuple<std::uint8_t, std::uint8_t, std::uint16_t>{2, 0, 0x123});

  constexpr auto L = nm::bit_order::lsb0;
  auto lsb = nm::bits(nm::bseq(nm::take_bits<std::uint8_t>(3, L), nm::take_bits<std::uint16_t>(10, L),
                               nm::take_bits<std::uint8_t>(3, L)));
  auto put_lsb = [](const auto& t) { return nc::put_bits_lsb0<3, 10, 3>(std::get<0>(t), std::get<1>(t), std::get<2>(t)); };
  CHECK_ROUNDTRIP(lsb, put_lsb, std::tuple<std::uint8_t, std::uint16_t, std::uint8_t>{5, 0x2AB, 6});
  for (int b0 = 0; b0 < 256; b0 += 37)
    for (int b1 = 0; b1 < 256; b1 += 41) {
      const std::array<std::uint8_t, 2> wire{std::uint8_t(b0), std::uint8_t(b1)};
      CHECK_BYTES_ROUNDTRIP(lsb, put_lsb, wire);
      CHECK_BYTES_ROUNDTRIP(msb, put_msb, wire);
    }
  CHECK(refused(nc::put_bits<3, 5>(8, 0)));               // 8 does not fit in 3 bits
  CHECK(bytes_of(nc::put_bits<4, 4>(-1, 1)) == B({0xF1}));
}

static void test_text() {
  SECTION("put_dec / put_hex / put_float mirror dec<T>(), hex<T>(), double_");
  CHECK(bytes_of(nc::put_dec(-42)) == B({'-', '4', '2'}));
  CHECK(bytes_of(nc::put_hex(255u, 4)) == B({'0', '0', 'f', 'f'}));
  for (std::int64_t v : {std::int64_t(0), std::int64_t(-1), std::numeric_limits<std::int64_t>::min()})
    CHECK_ROUNDTRIP(nm::dec<std::int64_t>(), nc::put_dec<std::int64_t>, v);
  for (std::uint32_t v : {0u, 9u, 0xDEADBEEFu}) {
    auto put = [](std::uint32_t x) { return nc::put_hex(x); };
    CHECK_ROUNDTRIP(nm::hex<std::uint32_t>(), put, v);
  }
  for (double d : {0.0, 0.1, -2.5, 1e300, 5e-324, 123456789.125}) CHECK_ROUNDTRIP(nm::double_, nc::put_float, d);
  CHECK(refused(nc::put_hex(1u, 33)));
}

static void test_cstr_and_counted() {
  SECTION("put_cstr mirrors terminated(take_until NUL, NUL); each_counted mirrors length_count");
  const std::string_view nul("\0", 1);
  auto cstr = nm::terminated(nm::take_until(nul), nm::tag(nul));
  auto put_cstr = [](const nm::bytes& b) { return nc::put_cstr(nm::as_str(b)); };
  CHECK(bytes_of(nc::put_cstr("hi")) == B({'h', 'i', 0}));
  CHECK_BYTES_ROUNDTRIP(cstr, put_cstr, B({'e', 't', 'h', '0', 0}));
  CHECK(refused(nc::put_cstr(std::string_view("a\0b", 3))));

  auto list = nm::length_count(nm::u8, nm::be_u16);
  auto put_list = [](const std::vector<std::uint16_t>& v) { return nc::each_counted(nc::put_u8, v, nc::put_be16); };
  CHECK_ROUNDTRIP(list, put_list, std::vector<std::uint16_t>{1, 0x0203, 0xFFFF});
  CHECK_ROUNDTRIP(list, put_list, std::vector<std::uint16_t>{});
  CHECK(bytes_of(nc::each_counted(nc::put_u8, std::vector<std::uint16_t>{7}, nc::put_be16)) == B({1, 0, 7}));
  const std::vector<std::uint8_t> too_many(256);
  CHECK(refused(nc::each_counted(nc::put_u8, too_many, nc::put_u8)));
  auto list_uleb = nm::length_count(nm::uleb128<std::uint32_t>(), nm::u8);
  auto put_uleb = [](const std::vector<std::uint8_t>& v) { return nc::each_counted(nc::put_uleb128, v, nc::put_u8); };
  CHECK_ROUNDTRIP(list_uleb, put_uleb, std::vector<std::uint8_t>(200, 9));
}

// A header with a computed length and an Internet checksum, to write wrong on purpose.
struct frame_hdr {
  nm::be<std::uint16_t> length;
  nm::be<std::uint16_t> checksum;
  std::uint8_t          kind;
};
NANOM_DESCRIBE(frame_hdr, length, checksum, kind);
template <>
struct nm::computed<frame_hdr> {
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const frame_hdr&, const nm::emit_ctx& c) { return 5 + c.payload.size(); }),
      nm::checksum<"checksum">([](std::span<const std::byte> h, const nm::emit_ctx&) { return nm::inet::checksum(h); })};
};
// a custom context, as UDP uses for its pseudo-header
struct tagged_ctx { std::span<const std::byte> payload{}; std::uint8_t salt = 0; };
struct salted_hdr { nm::be<std::uint16_t> length; std::uint8_t sum; };
NANOM_DESCRIBE(salted_hdr, length, sum);
template <>
struct nm::computed<salted_hdr> {
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const salted_hdr&, const tagged_ctx& c) { return 3 + c.payload.size(); }),
      nm::checksum<"sum">([](std::span<const std::byte> h, const tagged_ctx& c) {
        std::uint8_t x = c.salt;
        for (auto b : h) x = std::uint8_t(x ^ std::to_integer<std::uint8_t>(b));
        return x;
      })};
};

static void test_keep_computed() {
  SECTION("nm::keep<\"field\">() writes the given value instead of computing it");
  const std::array<std::byte, 2> body{std::byte{0xAB}, std::byte{0xCD}};
  const frame_hdr h{0, 0x1234, 7};
  const auto good = bytes_of(nc::put_bytes(body) | nc::framed_by(h));
  CHECK(good.size() == 7 && good[0] == std::byte{0} && good[1] == std::byte{7});      // length 7
  CHECK(nm::inet::checksum(std::span(good).first(5)) == 0);                           // valid checksum

  const auto bad_sum = bytes_of(nc::put_bytes(body) | nc::framed_by(h, nm::keep<"checksum">()));
  CHECK(bad_sum[2] == std::byte{0x12} && bad_sum[3] == std::byte{0x34});              // as given
  CHECK(bad_sum[1] == std::byte{7});                                                  // length still computed

  const frame_hdr wrong_len{99, 0, 7};
  const auto bad_len = bytes_of(nc::put_bytes(body) | nc::framed_by(wrong_len, nm::keep<"length">()));
  CHECK(bad_len[1] == std::byte{99});
  CHECK(nm::inet::checksum(std::span(bad_len).first(5)) == 0);                        // checksum covers the 99

  const auto neither = bytes_of(nc::put_bytes(body) | nc::framed_by(wrong_len, nm::keep<"length", "checksum">()));
  CHECK(neither[1] == std::byte{99} && neither[2] == std::byte{0} && neither[3] == std::byte{0});

  const salted_hdr s{0, 0x5A};
  const auto salted = bytes_of(nc::put_bytes(body) | nc::framed_by(s, nm::keep<"sum">(tagged_ctx{{}, 3})));
  CHECK(salted.size() == 5 && salted[1] == std::byte{5} && salted[2] == std::byte{0x5A});
  const auto computed = bytes_of(nc::put_bytes(body) | nc::framed_by(s, tagged_ctx{{}, 3}));
  CHECK(computed[2] == std::byte{std::uint8_t(3 ^ 0 ^ 5)});                           // salt ^ length bytes
}

// A user sink with pos / reserve_at / span_at (nm::patchable_sink): framed_by and prefixed_with
// fill their lengths and checksums in place in it, with the same bytes as a vector.
struct patch_sink {
  std::array<std::byte, 64> buf{};
  std::size_t used = 0;
  int spans = 0;                                   // span_at calls: how often a crafter patched in place
  bool put(const std::byte* p, std::size_t n) {
    if (n > buf.size() - used) return false;
    if (n) std::memcpy(buf.data() + used, p, n);
    used += n;
    return true;
  }
  std::size_t pos() const { return used; }
  std::optional<std::size_t> reserve_at(std::size_t n) {
    if (n > buf.size() - used) return std::nullopt;
    used += n;
    return used - n;
  }
  std::span<std::byte> span_at(std::size_t off, std::size_t n) {
    ++spans;
    return std::span(buf).subspan(off, n);
  }
};

static void test_patchable_user_sink() {
  SECTION("a user sink with pos / reserve_at / span_at gets lengths and checksums in place");
  const frame_hdr h{0, 0, 9};
  const auto framed = nc::put_lit("abc") | nc::framed_by(h);
  patch_sink s;
  auto n = nc::write(framed, s);
  const auto want = bytes_of(framed);
  CHECK(n && *n == want.size() && want.size() == 8);
  CHECK(s.spans > 0);
  CHECK(std::equal(want.begin(), want.end(), s.buf.begin()));
  CHECK(s.buf[1] == std::byte{8});                                     // length computed

  const auto pre = nc::put_lit("abc") | nc::prefixed_with(nc::put_be16);
  patch_sink t;
  auto m = nc::write(pre, t);
  const auto pre_want = bytes_of(pre);
  CHECK(m && *m == pre_want.size() && pre_want.size() == 5);
  CHECK(t.spans > 0);
  CHECK(std::equal(pre_want.begin(), pre_want.end(), t.buf.begin()));
  CHECK(t.buf[1] == std::byte{3});                                     // prefix holds the body length
}

using message = std::variant<std::uint16_t, std::string>;

static void test_variant() {
  SECTION("put_variant is the write side of alt over a type byte");
  auto parse = nm::alt(
      nm::map(nm::preceded(nm::tag("\x01"), nm::be_u16), [](std::uint16_t v) { return message{v}; }),
      nm::map(nm::preceded(nm::tag("\x02"), nm::length_data(nm::u8)),
              [](nm::bytes b) { return message{std::string(nm::as_str(b))}; }));
  auto craft = [](const message& m) {
    return nc::put_variant(m, overloaded{
        [](std::uint16_t v) { return nc::put_u8(1) + nc::put_be16(v); },
        [](const std::string& s) { return nc::put_u8(2) + (nc::put_lit(s) | nc::prefixed_with(nc::put_u8)); }});
  };
  CHECK_ROUNDTRIP(parse, craft, message{std::uint16_t(0xBEEF)});
  CHECK_ROUNDTRIP(parse, craft, message{std::string("hello")});
  CHECK(bytes_of(craft(message{std::uint16_t(5)})) == B({1, 0, 5}));
}

int main() {
  test_integer_range_check();
  test_floats();
  test_varints();
  test_bits();
  test_text();
  test_cstr_and_counted();
  test_variant();
  test_keep_computed();
  test_patchable_user_sink();
  if (failures) {
    std::printf("%d failure(s)\n", failures);
    return 1;
  }
  std::puts("craft_values OK");
  return 0;
}
