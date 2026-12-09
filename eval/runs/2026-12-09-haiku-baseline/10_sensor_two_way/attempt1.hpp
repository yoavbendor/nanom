#pragma once

// Sensor frame codec built on nanom: the wire layout is a reflected record (node, flags,
// optional timestamp, counted samples), wrapped in a sync word and a CRC-16/MODBUS trailer.
// Encoding uses nanom::craft and emit_record; decoding uses the nom combinators with consumed()
// so the CRC is checked over exactly the bytes the record read.

#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom/record.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <tuple>
#include <vector>

namespace nm = nanom;
namespace nc = nanom::craft;

struct sensor_frame {
  std::uint8_t                 node;
  std::optional<std::uint32_t> timestamp;
  std::vector<std::int16_t>    samples;     // at most 255
};

// Wire view of the record: big-endian scalars, with the flags byte kept so the decoder can
// reject reserved bits.
struct sensor_wire {
  std::uint8_t                              node;
  std::uint8_t                              flags;      // bit 0: timestamp present; other bits 0
  std::optional<nm::be<std::uint32_t>>      timestamp;
  std::uint8_t                              count;
  std::vector<nm::be<std::int16_t>>         samples;
};
NANOM_DESCRIBE(sensor_wire, node, flags, timestamp, count, samples);

template <> struct nm::record_rules<sensor_wire> {
  static constexpr auto rules = std::tuple{
      nm::present_if<"timestamp">([](const sensor_wire& r) { return (r.flags & 1u) != 0; }),
      nm::counted_by<"samples", "count">()};
};

namespace sensor_detail {

inline constexpr std::byte sync_bytes[] = {std::byte{0xAA}, std::byte{0x55}};

inline sensor_wire to_wire(const sensor_frame& f) {
  sensor_wire w{};
  w.node  = f.node;
  w.flags = f.timestamp ? std::uint8_t{1} : std::uint8_t{0};
  if (f.timestamp) w.timestamp = nm::be<std::uint32_t>{*f.timestamp};
  w.count = static_cast<std::uint8_t>(f.samples.size());   // filled in again by emit_record
  w.samples.reserve(f.samples.size());
  for (std::int16_t s : f.samples) w.samples.push_back(nm::be<std::int16_t>{s});
  return w;
}

inline sensor_frame from_wire(const sensor_wire& w) {
  sensor_frame f{};
  f.node = w.node;
  if (w.timestamp) f.timestamp = w.timestamp->get();
  f.samples.reserve(w.samples.size());
  for (const auto& s : w.samples) f.samples.push_back(s.get());
  return f;
}

// The record from node through the last sample, the frame's CRC check, and the reserved-flag
// check, as one parser. The predicate sees the bytes the record read.
inline auto frame_parser() {
  return nm::map(
      nm::verify(
          nm::preceded(nm::tag(std::string_view("\xAA\x55", 2)),
                       nm::pair(nm::consumed(nm::parse_record<sensor_wire>(std::endian::big)), nm::le_u16)),
          [](const auto& p) {
            const auto& wire = p.first.second;
            if ((wire.flags & 0xFEu) != 0) return false;
            const nm::bytes covered = p.first.first;
            return p.second == nm::crc16_modbus::compute(std::span<const std::byte>(covered.data(), covered.size()));
          }),
      [](const auto& p) { return from_wire(p.first.second); });
}

}  // namespace sensor_detail

// Wire format: AA 55, node, flags, [timestamp u32 BE], count u8, count x i16 BE, then
// CRC-16/MODBUS (little-endian) over node..last sample.
inline std::vector<std::byte> encode_sensor(const sensor_frame& f) {
  sensor_wire wire = sensor_detail::to_wire(f);
  std::vector<std::byte> body;                     // node .. last sample
  nm::vector_sink sink{&body};
  if (!nm::emit_record(wire, sink, std::endian::big)) return {};
  auto out = nc::to_vector(nc::put_bytes(sensor_detail::sync_bytes) + nc::put_bytes(body) +
                           nc::put_le16(nm::crc16_modbus::compute(std::span<const std::byte>(body.data(), body.size()))));
  return out ? *out : std::vector<std::byte>{};
}

// std::nullopt on a wrong sync, a truncated frame, a wrong CRC, reserved flag bits or trailing bytes.
inline std::optional<sensor_frame> decode_sensor(std::span<const std::byte> wire) {
  auto r = nm::all_consuming(sensor_detail::frame_parser())(nm::from(wire));
  if (!r) return std::nullopt;
  return r->value;
}
