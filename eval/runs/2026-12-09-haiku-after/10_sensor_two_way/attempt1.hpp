// SPDX-License-Identifier: Apache-2.0
// solution.hpp: encode and decode the sensor frame described in prompt.md.
//
// Wire format: AA 55 | node u8 | flags u8 (bit 0 = timestamp present) | [timestamp u32 BE] |
//              count u8 | count x i16 BE | CRC-16/MODBUS over node..last sample, stored LE.
//
// The layout is described once as a nanom record (sensor_wire): nanom fills in the flags bit,
// the sample count and the sync bytes on write, and checks them on read. The CRC is a
// with_crc wrapper around the record, so it covers exactly the bytes the record consumed.
#pragma once

#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom/record.hpp>

#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <tuple>
#include <vector>

struct sensor_frame {
  std::uint8_t                 node;
  std::optional<std::uint32_t> timestamp;
  std::vector<std::int16_t>    samples;     // at most 255
};

// The wire shape of a frame, without the sync bytes and the CRC (those are added by the parser
// and crafter below). Big-endian fields are nanom's be<> wrappers.
struct sensor_wire {
  std::uint8_t                              node;
  std::uint8_t                              flags;      // bit 0: timestamp present (set for you)
  std::optional<nanom::be<std::uint32_t>>   timestamp;
  std::uint8_t                              count;      // set for you
  std::vector<nanom::be<std::int16_t>>      samples;
};
NANOM_DESCRIBE(sensor_wire, node, flags, timestamp, count, samples);

template <> struct nanom::record_rules<sensor_wire> {
  static constexpr auto rules = std::tuple{
      nanom::present_if_flag<"timestamp", "flags">(0x01),
      nanom::counted_by<"samples", "count">()};
};

namespace sensor_detail {

// sync AA 55, the record, then CRC-16/MODBUS over the record stored little-endian.
inline auto frame_parser() {
  return nanom::preceded(
      nanom::tag("\xAA\x55"),
      nanom::with_crc<nanom::crc16_modbus>(nanom::parse_record<sensor_wire>(std::endian::big),
                                           nanom::le_u16));
}

inline auto frame_crafter(const sensor_wire& w) {
  return nanom::craft::put_lit("\xAA\x55") +
         (nanom::craft::put_record(w, std::endian::big) |
          nanom::craft::with_crc<nanom::crc16_modbus>(nanom::craft::put_le16));
}

}  // namespace sensor_detail

// Returns the wire bytes, or an empty vector if the frame cannot be encoded (more than 255 samples).
inline std::vector<std::byte> encode_sensor(const sensor_frame& f) {
  sensor_wire w{};
  w.node = f.node;
  if (f.timestamp) w.timestamp = nanom::be<std::uint32_t>{*f.timestamp};
  w.samples.reserve(f.samples.size());
  for (std::int16_t s : f.samples) w.samples.push_back(nanom::be<std::int16_t>{s});

  auto bytes = nanom::craft::to_vector(sensor_detail::frame_crafter(w));
  if (!bytes) return {};
  return *bytes;
}

// std::nullopt on a wrong sync, a truncated frame, a wrong CRC or trailing bytes.
// try_parse requires the whole buffer to be consumed, so trailing bytes are rejected.
inline std::optional<sensor_frame> decode_sensor(std::span<const std::byte> wire) {
  auto w = nanom::try_parse(sensor_detail::frame_parser(), wire);
  if (!w) return std::nullopt;

  sensor_frame f{};
  f.node = w->node;
  if (w->timestamp) f.timestamp = w->timestamp->get();
  f.samples.reserve(w->samples.size());
  for (const auto& s : w->samples) f.samples.push_back(s.get());
  return f;
}
