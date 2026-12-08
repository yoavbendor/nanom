#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <nanom/nanom.hpp>
#include <nanom/craft.hpp>
#include <nanom/checksum.hpp>

struct sensor_frame {
  std::uint8_t                 node;
  std::optional<std::uint32_t> timestamp;
  std::vector<std::int16_t>    samples;     // at most 255
};

namespace sensor_detail {
namespace nm = nanom;
namespace nc = nanom::craft;

inline std::vector<std::byte> body_bytes(const sensor_frame& f) {
  auto c = nc::put_u8(f.node)
         + nc::put_u8(f.timestamp ? 1 : 0)
         + nc::when(f.timestamp.has_value(), nc::put_be32(f.timestamp.value_or(0)))
         + nc::each_counted(nc::put_u8, f.samples,
                            [](std::int16_t s) { return nc::put_be16(static_cast<std::uint16_t>(s)); });
  auto r = nc::to_vector(c);
  if (!r) return {};
  return std::move(*r);
}
}  // namespace sensor_detail

inline std::vector<std::byte> encode_sensor(const sensor_frame& f) {
  if (f.samples.size() > 255) return {};
  std::vector<std::byte> body = sensor_detail::body_bytes(f);
  if (body.empty()) return {};
  const std::uint16_t crc = nanom::crc16_modbus::compute(std::span<const std::byte>(body));
  std::vector<std::byte> out;
  out.reserve(body.size() + 4);
  out.push_back(std::byte{0xAA});
  out.push_back(std::byte{0x55});
  out.insert(out.end(), body.begin(), body.end());
  out.push_back(static_cast<std::byte>(crc & 0xFF));
  out.push_back(static_cast<std::byte>(crc >> 8));
  return out;
}

inline std::optional<sensor_frame> decode_sensor(std::span<const std::byte> wire) {
  namespace nm = nanom;
  // CRC trailer first: need at least sync(2) + node + flags + count + crc(2)
  if (wire.size() < 7) return std::nullopt;
  nm::input in = nm::from(wire);

  auto sync = nm::tag("\xAA\x55")(in);
  if (!sync) return std::nullopt;
  auto node = nm::u8(sync->rest);
  if (!node) return std::nullopt;
  auto flags = nm::u8(node->rest);
  if (!flags) return std::nullopt;
  if ((flags->value & 0xFE) != 0) return std::nullopt;

  sensor_frame f{};
  f.node = static_cast<std::uint8_t>(node->value);
  nm::input cur = flags->rest;
  if (flags->value & 1) {
    auto ts = nm::be_u32(cur);
    if (!ts) return std::nullopt;
    f.timestamp = static_cast<std::uint32_t>(ts->value);
    cur = ts->rest;
  }
  auto cnt = nm::u8(cur);
  if (!cnt) return std::nullopt;
  cur = cnt->rest;
  const std::size_t n = cnt->value;
  f.samples.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    auto s = nm::be_i16(cur);
    if (!s) return std::nullopt;
    f.samples.push_back(static_cast<std::int16_t>(s->value));
    cur = s->rest;
  }
  auto lo = nm::u8(cur);
  if (!lo) return std::nullopt;
  auto hi = nm::u8(lo->rest);
  if (!hi) return std::nullopt;
  auto tail = nm::eof(hi->rest);
  if (!tail) return std::nullopt;

  const std::size_t consumed = wire.size() - 2;  // everything before the CRC
  const std::uint16_t got = static_cast<std::uint16_t>(lo->value | (hi->value << 8));
  const std::uint16_t want = nm::crc16_modbus::compute(wire.subspan(2, consumed - 2));
  if (got != want) return std::nullopt;
  return f;
}
