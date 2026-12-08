#pragma once
#include <nanom/checksum.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

inline std::vector<std::byte> udp_ipv4_bad_ip_checksum(std::array<std::uint8_t, 4> src,
                                                       std::array<std::uint8_t, 4> dst,
                                                       std::uint16_t sport, std::uint16_t dport,
                                                       std::uint16_t ident,
                                                       std::span<const std::byte> payload) {
  const std::uint16_t udp_len = std::uint16_t(8 + payload.size());
  const std::uint16_t total = std::uint16_t(20 + udp_len);
  std::vector<std::byte> out(total);
  auto put16 = [&](std::size_t o, std::uint16_t v) {
    out[o] = std::byte(v >> 8);
    out[o + 1] = std::byte(v & 0xff);
  };
  out[0] = std::byte(0x45);
  put16(2, total);
  put16(4, ident);
  out[8] = std::byte(64);
  out[9] = std::byte(17);
  for (std::size_t i = 0; i < 4; ++i) {
    out[12 + i] = std::byte(src[i]);
    out[16 + i] = std::byte(dst[i]);
  }
  const std::uint16_t ipc = nanom::inet::checksum(std::span<const std::byte>(out.data(), 20));
  put16(10, std::uint16_t(ipc + 1));

  put16(20, sport);
  put16(22, dport);
  put16(24, udp_len);
  std::copy(payload.begin(), payload.end(), out.begin() + 28);
  const auto ph = nanom::inet::pseudo_header_v4(src, dst, 17, udp_len);
  const std::uint16_t uc = nanom::inet::udp_checksum(
      {std::span<const std::byte>(ph), std::span<const std::byte>(out.data() + 20, udp_len)});
  put16(26, uc);
  return out;
}
