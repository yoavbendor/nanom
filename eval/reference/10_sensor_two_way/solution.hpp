#pragma once
#include <nanom/nanom.hpp>
#include <nanom/craft.hpp>
#include <nanom/checksum.hpp>
#include <optional>
#include <vector>
namespace nm = nanom;
namespace nc = nanom::craft;

struct sensor_frame {
  std::uint8_t                 node;
  std::optional<std::uint32_t> timestamp;
  std::vector<std::int16_t>    samples;
};

inline std::vector<std::byte> encode_sensor(const sensor_frame& f) {
  auto covered = nc::put_u8(f.node) + nc::put_u8(f.timestamp ? 1 : 0)
               + nc::when(f.timestamp.has_value(), nc::put_be32(f.timestamp.value_or(0)))
               + nc::put_u8(std::uint8_t(f.samples.size()))
               + nc::each(f.samples, [](std::int16_t s) { return nc::put_be16(std::uint16_t(s)); });
  auto body = *nc::to_vector(covered);
  return *nc::to_vector(nc::put_lit("\xAA\x55") + nc::put_bytes(body)
                        + nc::put_le16(nm::crc16_modbus::compute(body)));
}

inline std::optional<sensor_frame> decode_sensor(std::span<const std::byte> wire) {
  // CRC-covered part: node, flags, [timestamp], count, samples
  auto covered = nm::flat_map(nm::pair(nm::u8, nm::verify(nm::u8, [](std::uint8_t f) { return f <= 1; })),
                              [](auto nf) {
    return nm::map(nm::pair(nm::cond(nf.second == 1, nm::be_u32), nm::length_count(nm::u8, nm::be_i16)),
                   [nf](auto p) { return sensor_frame{nf.first, p.first, std::move(p.second)}; });
  });
  auto frame = nm::preceded(nm::tag("\xAA\x55"),
      nm::verify(nm::pair(nm::consumed(covered), nm::le_u16), [](const auto& p) {
        auto& bytes = p.first.first;
        return nm::crc16_modbus::compute(std::span<const std::byte>(bytes.data(), bytes.size())) == p.second;
      }));
  auto r = nm::all_consuming(frame)(nm::from(wire));
  if (!r) return std::nullopt;
  return std::move(r->value.first.second);
}
