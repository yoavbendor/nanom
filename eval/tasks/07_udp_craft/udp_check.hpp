// Independent validation of an IPv4 + UDP datagram (shared by tasks 07 and 09).
#pragma once
#include "../../check.hpp"
#include <array>

namespace ref {
inline std::uint16_t udp_sum(std::span<const std::byte> pkt) {   // 0 when the UDP checksum is right
  std::vector<std::byte> ph(pkt.begin() + 12, pkt.begin() + 20);  // src + dst
  std::uint16_t ulen = be16(pkt, 24);
  ph.push_back(std::byte{0}); ph.push_back(std::byte{17});
  ph.push_back(std::byte(ulen >> 8)); ph.push_back(std::byte(ulen));
  ph.insert(ph.end(), pkt.begin() + 20, pkt.end());
  return inet(ph);
}
inline void check_udp_part(std::span<const std::byte> p, std::size_t payload_size) {
  CHECK(p.size() == 28 + payload_size);
  if (p.size() != 28 + payload_size) return;
  CHECK(be16(p, 20) == 5000 && be16(p, 22) == 53);
  CHECK(be16(p, 24) == 8 + payload_size);
  CHECK(be16(p, 26) != 0 && udp_sum(p) == 0);
}
inline void check_ip_fields(std::span<const std::byte> p, std::size_t payload_size) {
  if (p.size() < 20) { CHECK(p.size() >= 20); return; }
  CHECK(p[0] == std::byte{0x45} && p[1] == std::byte{0});
  CHECK(be16(p, 2) == 28 + payload_size && be16(p, 4) == 0xABCD && be16(p, 6) == 0);
  CHECK(p[8] == std::byte{64} && p[9] == std::byte{17});
  CHECK(p[12] == std::byte{10} && p[15] == std::byte{1} && p[16] == std::byte{192} && p[19] == std::byte{2});
}
}  // namespace ref
