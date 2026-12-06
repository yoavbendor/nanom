// SPDX-License-Identifier: Apache-2.0
// Tests for nanom's extension headers and core enhancements:
//   - nanom/arrow.hpp (soa<T> -> Arrow C Data Interface & Stream, zero-copy)
//   - nanom/record.hpp (declarative variable-length & conditional structs)
//   - nanom::wire_codec<T> (custom fixed-point & enum wire codecs across parse/emit/soa/schema/arrow)
//   - nanom/testing.hpp (reflection-driven round-trip & boundary property testing)
//   - nanom/checksum.hpp (crc_custom + crc8_maxim / crc16_modbus / crc16_xmodem / crc32c)
//   - nanom/framing.hpp (COBS, SLIP, HDLC encode/decode + streaming frame parsers)
//   - soa<T>::push_wire / push_wire_batch + LSB0 array bitfield fast path
//   - nanom/debug.hpp (nm::explain<T> + nm::traced / nm::trace)
#include <nanom/arrow.hpp>
#include <nanom/checksum.hpp>
#include <nanom/debug.hpp>
#include <nanom/framing.hpp>
#include <nanom/nanom.hpp>
#include <nanom/record.hpp>
#include <nanom/testing.hpp>

#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace nm = nanom;
using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using i16 = std::int16_t;

static int failures = 0;
#define CHECK(c)                                                   \
  do {                                                             \
    if (!(c)) {                                                    \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);     \
      ++failures;                                                  \
    }                                                              \
  } while (0)

// ===========================================================================
// 1. Custom wire_codec<T> types (Q8.8 fixed-point + 4-bit enum)
// ===========================================================================

struct q8_8 {
  double value = 0.0;
  constexpr bool operator==(const q8_8& o) const { return value == o.value; }
};

template <>
struct nm::wire_codec<q8_8> {
  using wire_type = nm::be<std::int16_t>;
  static constexpr q8_8 decode(std::int16_t raw) { return q8_8{double(raw) / 256.0}; }
  static constexpr nm::expected<std::int16_t, const char*> encode(const q8_8& v) {
    const double scaled = v.value * 256.0;
    if (scaled < -32768.0 || scaled > 32767.0) {
      return nm::unexpected<const char*>{"q8_8 value out of range [-128, 127.996]"};
    }
    return static_cast<std::int16_t>(scaled >= 0 ? scaled + 0.5 : scaled - 0.5);
  }
  static constexpr double to_arrow(const q8_8& v) { return v.value; }
};

enum class sensor_mode : u8 { idle = 0, active = 1, fault = 2, cal = 3 };

template <>
struct nm::wire_codec<sensor_mode> {
  using wire_type = nm::ubits<4>;
  static constexpr sensor_mode decode(std::uint8_t raw) { return static_cast<sensor_mode>(raw); }
  static constexpr std::uint8_t encode(sensor_mode m) { return static_cast<std::uint8_t>(m); }
};

struct custom_sensor_hdr {
  sensor_mode mode;
  nm::ubits<4> rev;
  q8_8 temp_c;
  nm::le<u16> seq;
};
NANOM_DESCRIBE(custom_sensor_hdr, mode, rev, temp_c, seq);

// ===========================================================================
// 2. LSB0 bit-field array struct + nested Arrow/SoA struct
// ===========================================================================

struct lsb_cell {
  nm::ubits<3, nm::bit_order::lsb0> tag;
  nm::ibits<5, nm::bit_order::lsb0> delta;
};
NANOM_DESCRIBE(lsb_cell, tag, delta);

struct lsb_packet {
  nm::be<u16> id;
  std::array<lsb_cell, 4> cells;
};
NANOM_DESCRIBE(lsb_packet, id, cells);

struct nested_inner {
  nm::be<u16> port;
  u8 proto;
};
NANOM_DESCRIBE(nested_inner, port, proto);

struct arrow_pkt {
  nm::be<u32> ts;
  nested_inner l4;
  std::array<u8, 4> ip;
};
NANOM_DESCRIBE(arrow_pkt, ts, l4, ip);

// ===========================================================================
// 3. Computed header for nanom::test::check_roundtrip
// ===========================================================================

struct checked_hdr {
  nm::be<u16> magic;
  nm::ubits<4> ver;
  nm::ubits<12> vid;
  nm::be_u24_t ts24;
  u8 flags;
  nm::be<u16> csum;
};
NANOM_DESCRIBE(checked_hdr, magic, ver, vid, ts24, flags, csum);

template <>
struct nm::computed<checked_hdr> {
  static constexpr auto fields = std::tuple{
      nm::checksum<"csum">([](std::span<const std::byte> h, const nm::emit_ctx&) {
        return nm::crc16_ccitt_false::compute(h);
      }),
  };
};

// ===========================================================================
// 4. Declarative variable-length & conditional record (nanom/record.hpp)
// ===========================================================================

struct ext_block {
  nm::be<u32> timestamp;
  u8 quality;
};
NANOM_DESCRIBE(ext_block, timestamp, quality);

struct var_sensor_pkt {
  std::array<u8, 2> sync;
  u8 flags;
  nm::be<u16> payload_len;
  u8 item_count;
  std::optional<ext_block> ext;
  std::vector<std::byte> payload;
  std::vector<nm::be<u16>> items;
};
NANOM_DESCRIBE(var_sensor_pkt, sync, flags, payload_len, item_count, ext, payload, items);

template <>
struct nm::record_rules<var_sensor_pkt> {
  static constexpr auto rules = std::tuple{
      nm::magic<"sync">(std::array<std::uint8_t, 2>{0xAA, 0x55}),
      nm::present_if<"ext">([](const var_sensor_pkt& p) { return (p.flags & 1u) != 0; }),
      nm::sized_by<"payload", "payload_len">(),
      nm::counted_by<"items", "item_count">(),
  };
};

struct word_sized_pkt {
  u8 words;  // payload is words * 4 bytes
  std::vector<std::byte> body;
};
NANOM_DESCRIBE(word_sized_pkt, words, body);

template <>
struct nm::record_rules<word_sized_pkt> {
  static constexpr auto rules = std::tuple{
      nm::sized_by<"body", "words">([](std::size_t w) { return w * 4; },
                                    [](std::size_t bytes) { return bytes / 4; }),
  };
};

// ===========================================================================
// Static checks for new CRC presets & custom CRC
// ===========================================================================

static_assert(nm::crc8_maxim::compute("123456789") == nm::crc8_maxim::params::check);
static_assert(nm::crc16_modbus::compute("123456789") == nm::crc16_modbus::params::check);
static_assert(nm::crc16_xmodem::compute("123456789") == nm::crc16_xmodem::params::check);
static_assert(nm::crc32c::compute("123456789") == nm::crc32c::params::check);
using crc16_kermit = nm::crc_custom<std::uint16_t, 0x1021, 0x0000, true, 0x0000>;
static_assert(crc16_kermit::compute("123456789") == 0x2189);

// ===========================================================================
// Tests
// ===========================================================================

static void test_wire_codec() {
  custom_sensor_hdr h{sensor_mode::active, 7, q8_8{-12.5}, 42};
  std::array<std::byte, nm::wire_size_v<custom_sensor_hdr>> wire{};
  static_assert(nm::wire_size_v<custom_sensor_hdr> == 5);

  auto en = nm::emit(h, wire);
  CHECK(en && *en == 5);

  auto pr = nm::strct<custom_sensor_hdr>()(nm::from(wire));
  CHECK(pr && pr->rest.empty());
  CHECK(pr->value.mode == sensor_mode::active);
  CHECK(pr->value.rev == 7);
  CHECK(std::abs(pr->value.temp_c.value - (-12.5)) < 1e-9);
  CHECK(pr->value.seq == 42);

  auto ov = nm::overlay<custom_sensor_hdr>()(nm::from(wire));
  CHECK(ov && ov->value.get<"mode">() == sensor_mode::active);
  CHECK(std::abs(ov->value.get<"temp_c">().value - (-12.5)) < 1e-9);

  // Fallible encode check: out-of-range q8_8 fails naming the field
  custom_sensor_hdr bad{sensor_mode::fault, 1, q8_8{500.0}, 1};
  auto bad_en = nm::emit(bad, wire);
  CHECK(!bad_en && bad_en.error().field == "temp_c");

  // Schema, JSON, CSV, and SoA work seamlessly with CustomWireCodec
  const std::string js = nm::to_json(h);
  CHECK(js.find("\"temp_c\":-12.5") != std::string::npos);
  CHECK(js.find("\"mode\":1") != std::string::npos);

  nm::soa<custom_sensor_hdr> tbl(4);
  tbl.push(h);
  auto wr = tbl.push_wire(nm::from(wire));
  CHECK(wr && wr->rest.empty() && tbl.rows() == 2);
  CHECK(tbl.columns()[0].arrow == "C");  // sensor_mode -> u8
  CHECK(tbl.columns()[2].arrow == "g");  // q8_8 -> double via to_arrow
  auto temps = tbl.chunk_at(0).span<"temp_c">();
  CHECK(temps.size() == 2 && temps[0] == -12.5 && temps[1] == -12.5);
}

static void test_lsb0_and_soa_wire_batch() {
  lsb_packet lp{0x1234, {lsb_cell{5, -7}, lsb_cell{2, 11}, lsb_cell{7, -16}, lsb_cell{0, 15}}};
  std::array<std::byte, nm::wire_size_v<lsb_packet>> wire{};
  auto en = nm::emit(lp, wire);
  CHECK(en && *en == 6);
  auto pr = nm::strct<lsb_packet>()(nm::from(wire));
  CHECK(pr && pr->value.id == 0x1234);
  CHECK(pr->value.cells[0].tag == 5 && pr->value.cells[0].delta == -7);
  CHECK(pr->value.cells[1].tag == 2 && pr->value.cells[1].delta == 11);
  CHECK(pr->value.cells[2].tag == 7 && pr->value.cells[2].delta == -16);
  CHECK(pr->value.cells[3].tag == 0 && pr->value.cells[3].delta == 15);

  // Batch wire-to-SoA scatter across chunk boundaries with 3 trailing bytes
  std::vector<std::byte> stream;
  nm::vector_sink vs{&stream};
  for (u32 i = 0; i < 10; ++i) {
    arrow_pkt p{1000 + i, {u16(5000 + i), u8(17)}, {10, 0, 0, u8(i)}};
    CHECK(nm::emit_to(p, vs).has_value());
  }
  stream.push_back(std::byte{0xDE});
  stream.push_back(std::byte{0xAD});
  stream.push_back(std::byte{0xBE});

  nm::soa<arrow_pkt> tbl(4);  // 4 rows/chunk -> 2 sealed chunks (4+4) + 1 open (2)
  auto rem = tbl.push_wire_batch(nm::from(stream));
  CHECK(rem.size() == 3);
  CHECK(tbl.rows() == 10);
  CHECK(tbl.chunk_count() == 3);
  CHECK(tbl.chunk_at(0).span<"ts">()[0] == 1000);
  CHECK(tbl.chunk_at(2).span<"l4.port">()[1] == 5009);

  // push_wire on short streaming input -> incomplete with exact needed bytes
  auto short_r = tbl.push_wire(nm::streaming(nm::from(std::span<const std::byte>(stream).first(3))));
  CHECK(!short_r && short_r.error().kind == nm::errk::incomplete &&
        short_r.error().needed == nm::wire_size_v<arrow_pkt> - 3);
}

static void test_arrow_export() {
  // 0. Schema-only export (zero rows required)
  ArrowSchema empty_schema{};
  nm::arrow::export_schema<arrow_pkt>(&empty_schema, {.name_separator = "/"});
  CHECK(empty_schema.n_children == 4 && std::string_view(empty_schema.children[1]->name) == "l4/port");
  empty_schema.release(&empty_schema);

  auto tbl = std::make_shared<nm::soa<arrow_pkt>>(3);
  for (u32 i = 0; i < 7; ++i) {
    tbl->push(arrow_pkt{100 + i, {u16(8000 + i), u8(6)}, {192, 168, 1, u8(i)}});
  }

  // 1. Export full multi-chunk stream with Lance "/" separator
  ArrowArrayStream stream{};
  nm::arrow::export_stream(tbl, &stream, {.name_separator = "/"});
  ArrowSchema schema{};
  CHECK(stream.get_schema(&stream, &schema) == 0);
  CHECK(std::string_view(schema.format) == "+s" && schema.n_children == 4);
  CHECK(std::string_view(schema.children[1]->name) == "l4/port");
  CHECK(std::string_view(schema.children[1]->format) == "S");
  CHECK(std::string_view(schema.children[3]->format) == "w:4");
  CHECK(stream.get_last_error(&stream) == nullptr);

  std::size_t total_rows = 0;
  std::size_t batches = 0;
  while (true) {
    ArrowArray batch{};
    CHECK(stream.get_next(&stream, &batch) == 0);
    if (!batch.release) break;
    total_rows += std::size_t(batch.length);
    const auto* ts = static_cast<const u32*>(batch.children[0]->buffers[1]);
    CHECK(ts[0] == 100 + batches * 3);
    batch.release(&batch);
    ++batches;
  }
  CHECK(batches == 3 && total_rows == 7);
  schema.release(&schema);
  stream.release(&stream);

  // 1b. Rvalue ownership transfer overload export_stream(soa<T>&&, ...)
  nm::soa<arrow_pkt> owned_tbl(2);
  owned_tbl.push(arrow_pkt{777, {u16(443), u8(6)}, {1, 2, 3, 4}});
  ArrowArrayStream moved_stream{};
  nm::arrow::export_stream(std::move(owned_tbl), &moved_stream);
  ArrowArray mb{};
  CHECK(moved_stream.get_next(&moved_stream, &mb) == 0 && mb.release && mb.length == 1);
  CHECK(static_cast<const u32*>(mb.children[0]->buffers[1])[0] == 777);
  mb.release(&mb);
  moved_stream.release(&moved_stream);

  // 2. Out-of-bounds chunk index refused cleanly
  ArrowArray oob_arr{};
  CHECK(!nm::arrow::export_chunk(tbl, 99, nullptr, &oob_arr));

  // 3. Child-outlives-parent safety: move child out, release parent + drop local shared_ptr
  ArrowArray chunk_arr{};
  CHECK(nm::arrow::export_chunk(tbl, 0, nullptr, &chunk_arr));
  ArrowArray moved_child = *chunk_arr.children[0];
  chunk_arr.children[0]->release = nullptr;  // mark moved-out per Arrow C Data spec
  chunk_arr.release(&chunk_arr);
  tbl.reset();  // drop our reference — moved_child's keepalive must keep buffer valid!
  const auto* ts_moved = static_cast<const u32*>(moved_child.buffers[1]);
  CHECK(ts_moved[0] == 100 && ts_moved[2] == 102);
  moved_child.release(&moved_child);
}

static void test_declarative_record() {
  // With optional extension present
  var_sensor_pkt pkt{};
  pkt.flags = 1;
  pkt.ext = ext_block{0x12345678u, 99};
  pkt.payload = {std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF}};
  pkt.items = {nm::be<u16>{100}, nm::be<u16>{200}, nm::be<u16>{300}};

  std::vector<std::byte> buf;
  nm::vector_sink vs{&buf};
  auto sz = nm::record_size(pkt);
  auto wn = nm::emit_record(pkt, vs);
  CHECK(sz && wn && *sz == *wn && *wn == 2 + 1 + 2 + 1 + 5 + 4 + 6);

  auto pr = nm::parse_record<var_sensor_pkt>()(nm::from(buf));
  CHECK(pr && pr->rest.empty());
  CHECK(pr->value.sync[0] == 0xAA && pr->value.sync[1] == 0x55);
  CHECK(pr->value.payload_len == 4 && pr->value.item_count == 3);
  CHECK(pr->value.ext.has_value() && pr->value.ext->timestamp == 0x12345678u && pr->value.ext->quality == 99);
  CHECK(pr->value.payload == pkt.payload);
  CHECK(pr->value.items.size() == 3 && pr->value.items[2] == 300);

  // Without optional extension
  var_sensor_pkt pkt2{};
  pkt2.flags = 0;
  pkt2.payload = {std::byte{0x42}};
  std::vector<std::byte> buf2;
  nm::vector_sink vs2{&buf2};
  CHECK(nm::emit_record(pkt2, vs2).has_value());
  auto pr2 = nm::parse_record<var_sensor_pkt>()(nm::from(buf2));
  CHECK(pr2 && !pr2->value.ext.has_value() && pr2->value.payload.size() == 1 && pr2->value.items.empty());

  // Error cases: bad magic, inconsistent present_if, hostile count on streaming, count overflow on emit
  std::vector<std::byte> bad_magic = buf;
  bad_magic[0] = std::byte{0x00};
  CHECK(!nm::parse_record<var_sensor_pkt>()(nm::from(bad_magic)));

  // Hostile count (item_count = 250 with 0 item bytes left) -> incomplete, no OOM
  std::vector<std::byte> hostile = buf2;
  hostile[5] = std::byte{250};
  auto hr = nm::parse_record<var_sensor_pkt>()(nm::streaming(nm::from(hostile)));
  CHECK(!hr && hr.error().kind == nm::errk::incomplete);

  pkt2.ext = ext_block{1, 2};  // flags=0 but ext set -> emit must refuse
  std::vector<std::byte> bad_buf;
  nm::vector_sink bvs{&bad_buf};
  CHECK(!nm::emit_record(pkt2, bvs));

  // Count overflow (300 items into u8 item_count) -> emit_record refuses naming item_count
  var_sensor_pkt overflow_pkt{};
  overflow_pkt.items.resize(300);
  auto ov_err = nm::emit_record(overflow_pkt, bvs);
  CHECK(!ov_err && ov_err.error().field == "item_count");

  // Streaming truncation -> incomplete
  auto trunc = nm::parse_record<var_sensor_pkt>()(
      nm::streaming(nm::from(std::span<const std::byte>(buf2).first(4))));
  CHECK(!trunc && trunc.error().kind == nm::errk::incomplete);

  // Custom sized_by transform (4-byte words)
  word_sized_pkt wp{0, {std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4},
                        std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}}};
  std::vector<std::byte> wbuf;
  nm::vector_sink wvs{&wbuf};
  CHECK(nm::emit_record(wp, wvs).has_value() && wbuf.size() == 9 && wbuf[0] == std::byte{2});
  auto wpr = nm::parse_record<word_sized_pkt>()(nm::from(wbuf));
  CHECK(wpr && wpr->value.words == 2 && wpr->value.body == wp.body);
}

static void test_property_roundtrip() {
  auto r1 = nm::test::check_roundtrip<checked_hdr>({.trials = 128});
  if (!r1) std::printf("check_roundtrip<checked_hdr>: %s\n", r1.failure.c_str());
  CHECK(r1 && r1.trials_passed == 128);

  auto r2 = nm::test::check_roundtrip<custom_sensor_hdr>({.trials = 128});
  if (!r2) std::printf("check_roundtrip<custom_sensor_hdr>: %s\n", r2.failure.c_str());
  CHECK(r2 && r2.trials_passed == 128);

  auto r3 = nm::test::check_roundtrip<lsb_packet>({.trials = 128});
  if (!r3) std::printf("check_roundtrip<lsb_packet>: %s\n", r3.failure.c_str());
  CHECK(r3 && r3.trials_passed == 128);
}

static void test_framing() {
  auto roundtrip_all = [&](std::span<const std::byte> payload) {
    // COBS
    std::vector<std::byte> cobs_wire;
    nm::vector_sink cvs{&cobs_wire};
    CHECK(nm::cobs_encode(payload, cvs).has_value());
    CHECK(!cobs_wire.empty() && cobs_wire.back() == std::byte{0});
    auto cf = nm::cobs_frame()(nm::from(cobs_wire));
    CHECK(cf && cf->rest.empty() && std::ranges::equal(cf->value, payload));
    // Streaming partial COBS -> incomplete
    auto cpart = nm::cobs_frame()(
        nm::streaming(nm::from(std::span<const std::byte>(cobs_wire).first(cobs_wire.size() - 1))));
    CHECK(!cpart && cpart.error().kind == nm::errk::incomplete);

    // SLIP
    std::vector<std::byte> slip_wire;
    nm::vector_sink svs{&slip_wire};
    CHECK(nm::slip_encode(payload, svs, /*leading_end=*/true).has_value());
    if (!payload.empty()) {
      auto sf = nm::slip_frame()(nm::from(slip_wire));
      CHECK(sf && sf->rest.empty() && std::ranges::equal(sf->value, payload));
      auto spart = nm::slip_frame()(
          nm::streaming(nm::from(std::span<const std::byte>(slip_wire).first(slip_wire.size() - 1))));
      CHECK(!spart && spart.error().kind == nm::errk::incomplete);
    }

    // HDLC
    std::vector<std::byte> hdlc_wire;
    nm::vector_sink hvs{&hdlc_wire};
    CHECK(nm::hdlc_encode(payload, hvs).has_value());
    if (!payload.empty()) {
      auto hf = nm::hdlc_frame()(nm::from(hdlc_wire));
      CHECK(hf && hf->rest.empty() && std::ranges::equal(hf->value, payload));
      auto hpart = nm::hdlc_frame()(
          nm::streaming(nm::from(std::span<const std::byte>(hdlc_wire).first(hdlc_wire.size() - 1))));
      CHECK(!hpart && hpart.error().kind == nm::errk::incomplete);
    }
  };

  // Edge cases: empty, all zeros, special delimiter bytes, 254/255/300 non-zero bytes
  roundtrip_all({});
  const std::array<std::byte, 4> zeros{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}};
  roundtrip_all(zeros);
  const std::array<std::byte, 6> specials{std::byte{0x00}, std::byte{0xC0}, std::byte{0xDB},
                                          std::byte{0x7E}, std::byte{0x7D}, std::byte{0xFF}};
  roundtrip_all(specials);
  std::vector<std::byte> long_nz(300, std::byte{0x42});
  roundtrip_all(long_nz);
  long_nz[254] = std::byte{0x00};
  roundtrip_all(long_nz);

  // Sink overflow refusals (1-byte fixed span_sink cannot hold 6-byte encoded payload)
  std::array<std::byte, 16> backing{};
  nm::span_sink ts1{std::span<std::byte>(backing).first(1)};
  CHECK(!nm::cobs_encode(specials, ts1));
  nm::span_sink ts2{std::span<std::byte>(backing).first(1)};
  CHECK(!nm::slip_encode(specials, ts2));
  nm::span_sink ts3{std::span<std::byte>(backing).first(1)};
  CHECK(!nm::hdlc_encode(specials, ts3));

  // Corrupt framing rejections
  const std::array<std::byte, 2> bad_cobs{std::byte{0x05}, std::byte{0x01}};
  CHECK(!nm::cobs_decode(bad_cobs));
  const std::array<std::byte, 2> bad_cobs_zero{std::byte{0x02}, std::byte{0x00}};
  CHECK(!nm::cobs_decode(bad_cobs_zero));
  const std::array<std::byte, 2> bad_slip{std::byte{0xDB}, std::byte{0x99}};
  CHECK(!nm::slip_decode(bad_slip));
  const std::array<std::byte, 1> bad_hdlc{std::byte{0x7D}};
  CHECK(!nm::hdlc_decode(bad_hdlc));
  const std::array<std::byte, 2> no_flag{std::byte{0x01}, std::byte{0x7E}};
  CHECK(!nm::hdlc_frame()(nm::from(no_flag)));
}

static void test_debug_tools() {
  checked_hdr h{0xBEEF, 4, 100, 0x010203u, 0x0F, 0};
  std::array<std::byte, nm::wire_size_v<checked_hdr>> wire{};
  CHECK(nm::emit(h, wire).has_value());

  const std::string exp = nm::explain<checked_hdr>(wire);
  CHECK(exp.find("checked_hdr") != std::string::npos);
  CHECK(exp.find("vid = 100") != std::string::npos);
  CHECK(exp.find("0xbeef") != std::string::npos);

  // Truncated explain() reports truncated cleanly
  const std::string trunc_exp = nm::explain<checked_hdr>(std::span<const std::byte>(wire).first(2));
  CHECK(trunc_exp.find("<truncated:") != std::string::npos);

  // Nested struct + byte array explain()
  arrow_pkt ap{42, {u16(8080), u8(17)}, {10, 0, 0, 1}};
  std::array<std::byte, nm::wire_size_v<arrow_pkt>> awire{};
  CHECK(nm::emit(ap, awire).has_value());
  const std::string aexp = nm::explain<arrow_pkt>(awire);
  CHECK(aexp.find("l4 (nested_inner)") != std::string::npos);
  CHECK(aexp.find("port = 8080") != std::string::npos);
  CHECK(aexp.find("0a 00 00 01") != std::string::npos);

  // Dynamic tracer
  std::string log;
  auto p = nm::traced("outer",
                      nm::alt(nm::traced("branch_a", nm::preceded(nm::tag("NO"), nm::strct<checked_hdr>()), log),
                              nm::traced("branch_b", nm::strct<checked_hdr>(), log)),
                      log);
  auto r = p(nm::from(wire));
  CHECK(r && r->value.vid == 100);
  CHECK(log.find("-> outer") != std::string::npos);
  CHECK(log.find("<- branch_a ERROR") != std::string::npos);
  CHECK(log.find("<- branch_b OK") != std::string::npos);

  // Zero-overhead nm::trace compiles cleanly when NANOM_TRACE == 0
  auto zp = nm::trace("hdr", nm::strct<checked_hdr>());
  auto zr = zp(nm::from(wire));
  CHECK(zr && zr->value.vid == 100);
}

int main() {
  test_wire_codec();
  test_lsb0_and_soa_wire_batch();
  test_arrow_export();
  test_declarative_record();
  test_property_roundtrip();
  test_framing();
  test_debug_tools();
  if (failures) {
    std::printf("test_extensions: %d failure(s)\n", failures);
    return 1;
  }
  std::printf("test_extensions: all checks passed\n");
  return 0;
}
