#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
#include <nanom/checksum.hpp>

struct sensor_frame {
  std::uint8_t                 node;
  std::optional<std::uint32_t> timestamp;
  std::vector<std::int16_t>    samples;     // at most 255
};

inline std::vector<std::byte> encode_sensor(const sensor_frame& f) {
  std::vector<std::byte> out;
  auto put = [&](unsigned v) { out.push_back(static_cast<std::byte>(v & 0xFF)); };
  put(0xAA);
  put(0x55);
  put(f.node);
  put(f.timestamp ? 1u : 0u);
  if (f.timestamp) {
    std::uint32_t t = *f.timestamp;
    put(t >> 24); put(t >> 16); put(t >> 8); put(t);
  }
  put(static_cast<unsigned>(f.samples.size()));
  for (std::int16_t s : f.samples) {
    auto u = static_cast<std::uint16_t>(s);
    put(u >> 8); put(u);
  }
  std::uint16_t crc = nanom::crc16_modbus::compute(
      std::span<const std::byte>(out.data() + 2, out.size() - 2));
  put(crc);       // little-endian
  put(crc >> 8);
  return out;
}

inline std::optional<sensor_frame> decode_sensor(std::span<const std::byte> w) {
  auto u8 = [&](std::size_t i) { return static_cast<unsigned>(std::to_integer<std::uint8_t>(w[i])); };
  if (w.size() < 2 + 1 + 1 + 1 + 2) return std::nullopt;
  if (u8(0) != 0xAA || u8(1) != 0x55) return std::nullopt;
  sensor_frame f{};
  std::size_t p = 2;
  f.node = static_cast<std::uint8_t>(u8(p++));
  unsigned flags = u8(p++);
  if (flags & ~1u) return std::nullopt;
  if (flags & 1u) {
    if (w.size() < p + 4) return std::nullopt;
    f.timestamp = (u8(p) << 24) | (u8(p + 1) << 16) | (u8(p + 2) << 8) | u8(p + 3);
    p += 4;
  }
  if (w.size() < p + 1) return std::nullopt;
  std::size_t n = u8(p++);
  if (w.size() != p + 2 * n + 2) return std::nullopt;
  f.samples.reserve(n);
  for (std::size_t i = 0; i < n; ++i, p += 2)
    f.samples.push_back(static_cast<std::int16_t>(static_cast<std::uint16_t>((u8(p) << 8) | u8(p + 1))));
  std::uint16_t want = nanom::crc16_modbus::compute(std::span<const std::byte>(w.data() + 2, p - 2));
  std::uint16_t got = static_cast<std::uint16_t>(u8(p) | (u8(p + 1) << 8));
  if (want != got) return std::nullopt;
  return f;
}
