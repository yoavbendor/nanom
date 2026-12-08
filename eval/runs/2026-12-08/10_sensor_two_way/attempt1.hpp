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

inline std::vector<std::byte> encode_sensor(const sensor_frame& f) {
  namespace nc = nanom::craft;
  if (f.samples.size() > 255) return {};
  auto head = f.timestamp
      ? nc::to_vector(nc::put_u8(f.node) + nc::put_u8(std::uint8_t{1}) + nc::put_be32(*f.timestamp))
      : nc::to_vector(nc::put_u8(f.node) + nc::put_u8(std::uint8_t{0}));
  auto tail = nc::to_vector(
      nc::put_u8(static_cast<std::uint8_t>(f.samples.size())) +
      nc::each(f.samples, [](std::int16_t s) { return nc::put_be16(static_cast<std::uint16_t>(s)); }));
  if (!head || !tail) return {};
  std::vector<std::byte> body = *head;
  body.insert(body.end(), tail->begin(), tail->end());
  const std::uint16_t crc = nanom::crc16_modbus::compute(std::span<const std::byte>(body));
  auto out = nc::to_vector(nc::put_lit("\xAA\x55") + nc::put_bytes(std::span<const std::byte>(body)) +
                           nc::put_le16(crc));
  if (!out) return {};
  return *out;
}

inline std::optional<sensor_frame> decode_sensor(std::span<const std::byte> wire) {
  namespace nm = nanom;
  nm::input in = nm::from(wire);
  auto sync = nm::tag("\xAA\x55")(in);
  if (!sync) return std::nullopt;
  auto node = nm::u8(sync->rest);
  if (!node) return std::nullopt;
  auto flags = nm::u8(node->rest);
  if (!flags) return std::nullopt;
  sensor_frame f{};
  f.node = static_cast<std::uint8_t>(node->value);
  std::size_t covered = 2;
  auto cur = flags->rest;
  if ((static_cast<unsigned>(flags->value) & 1u) != 0) {
    auto ts = nm::be_u32(cur);
    if (!ts) return std::nullopt;
    f.timestamp = static_cast<std::uint32_t>(ts->value);
    cur = ts->rest;
    covered += 4;
  }
  auto cnt = nm::u8(cur);
  if (!cnt) return std::nullopt;
  cur = cnt->rest;
  covered += 1;
  const unsigned n = static_cast<unsigned>(cnt->value);
  for (unsigned i = 0; i < n; ++i) {
    auto s = nm::be_i16(cur);
    if (!s) return std::nullopt;
    f.samples.push_back(static_cast<std::int16_t>(s->value));
    cur = s->rest;
    covered += 2;
  }
  auto crc = nm::le_u16(cur);
  if (!crc) return std::nullopt;
  if (!nm::eof(crc->rest)) return std::nullopt;
  const std::uint16_t want = nanom::crc16_modbus::compute(wire.subspan(2, covered));
  if (static_cast<std::uint16_t>(crc->value) != want) return std::nullopt;
  return f;
}
