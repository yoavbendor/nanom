#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>
#include <nanom/craft.hpp>
#include <nanom/checksum.hpp>

namespace udp_detail {
namespace nc = nanom::craft;

inline std::vector<std::byte> ip_header(const std::array<std::uint8_t, 4>& src,
                                        const std::array<std::uint8_t, 4>& dst, std::uint16_t total,
                                        std::uint16_t ident, std::uint16_t csum) {
  auto c = nc::put_u8(0x45) + nc::put_u8(0) + nc::put_be16(total) + nc::put_be16(ident) +
           nc::put_be16(0) + nc::put_u8(64) + nc::put_u8(17) + nc::put_be16(csum) +
           nc::put_bytes(std::span<const std::uint8_t>(src)) +
           nc::put_bytes(std::span<const std::uint8_t>(dst));
  return *nc::to_vector(c);
}
}  // namespace udp_detail

inline std::vector<std::byte> udp_ipv4(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                                       std::uint16_t sport, std::uint16_t dport, std::uint16_t ident,
                                       std::span<const std::byte> payload) {
  namespace nc = nanom::craft;
  const auto udp_len = static_cast<std::uint16_t>(8 + payload.size());
  const auto total = static_cast<std::uint16_t>(20 + udp_len);

  auto ip0 = udp_detail::ip_header(src, dst, total, ident, 0);
  const std::uint16_t ip_csum = nanom::inet::checksum(std::span<const std::byte>(ip0));
  auto ip = udp_detail::ip_header(src, dst, total, ident, ip_csum);

  auto udp_hdr = [&](std::uint16_t csum) {
    return *nc::to_vector(nc::put_be16(sport) + nc::put_be16(dport) + nc::put_be16(udp_len) +
                          nc::put_be16(csum));
  };
  auto udp0 = udp_hdr(0);
  auto pseudo = nanom::inet::pseudo_header_v4(src, dst, 17, udp_len);
  nanom::inet::sum s;
  s.add(std::span<const std::byte>(pseudo)).add(std::span<const std::byte>(udp0)).add(payload);
  std::uint16_t ucsum = s.checksum();
  if (ucsum == 0) ucsum = 0xFFFF;
  auto udp = udp_hdr(ucsum);

  std::vector<std::byte> out;
  out.reserve(total);
  out.insert(out.end(), ip.begin(), ip.end());
  out.insert(out.end(), udp.begin(), udp.end());
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}
