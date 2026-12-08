#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <nanom/checksum.hpp>

struct ipv4_packet {
  std::uint8_t ttl, protocol;
  std::array<std::uint8_t, 4> src, dst;
  std::vector<std::byte> options;
  std::vector<std::byte> payload;
};

inline std::optional<ipv4_packet> parse_ipv4(std::span<const std::byte> pkt) {
  if (pkt.size() < 20) return std::nullopt;
  auto u8 = [&](std::size_t i) { return std::uint8_t(pkt[i]); };
  const unsigned version = u8(0) >> 4;
  const std::size_t hlen = std::size_t(u8(0) & 0x0f) * 4;
  const std::size_t total = std::size_t(u8(2)) << 8 | u8(3);
  if (version != 4 || hlen < 20) return std::nullopt;
  if (hlen > total || total > pkt.size()) return std::nullopt;
  if (!nanom::inet::verify(pkt.first(hlen))) return std::nullopt;

  ipv4_packet p{};
  p.ttl = u8(8);
  p.protocol = u8(9);
  for (std::size_t i = 0; i < 4; ++i) {
    p.src[i] = u8(12 + i);
    p.dst[i] = u8(16 + i);
  }
  p.options.assign(pkt.begin() + 20, pkt.begin() + std::ptrdiff_t(hlen));
  p.payload.assign(pkt.begin() + std::ptrdiff_t(hlen), pkt.begin() + std::ptrdiff_t(total));
  return p;
}
