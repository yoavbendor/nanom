#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <nanom/checksum.hpp>

inline std::vector<std::byte> udp_ipv4_bad_ip_checksum(std::array<std::uint8_t, 4> src,
                                                       std::array<std::uint8_t, 4> dst,
                                                       std::uint16_t sport, std::uint16_t dport,
                                                       std::uint16_t ident,
                                                       std::span<const std::byte> payload) {
  const std::uint16_t udp_len = std::uint16_t(8 + payload.size());
  const std::uint16_t total = std::uint16_t(20 + udp_len);
  std::vector<std::byte> out(20 + std::size_t(udp_len));
  auto put16 = [&](std::size_t at, std::uint16_t v) {
    out[at] = std::byte(v >> 8);
    out[at + 1] = std::byte(v & 0xff);
  };
  out[0] = std::byte{0x45};
  out[1] = std::byte{0};
  put16(2, total);
  put16(4, ident);
  put16(6, 0);
  out[8] = std::byte{64};
  out[9] = std::byte{17};
  put16(10, 0);
  for (std::size_t i = 0; i < 4; ++i) {
    out[12 + i] = std::byte(src[i]);
    out[16 + i] = std::byte(dst[i]);
  }
  put16(20, sport);
  put16(22, dport);
  put16(24, udp_len);
  put16(26, 0);
  for (std::size_t i = 0; i < payload.size(); ++i) out[28 + i] = payload[i];

  const std::span<const std::byte> all(out);
  const auto pseudo = nanom::inet::pseudo_header_v4(src, dst, 17, udp_len);
  const std::uint16_t ucs = nanom::inet::udp_checksum(
      {std::span<const std::byte>(pseudo), all.subspan(20)});
  put16(26, ucs);

  const std::uint16_t good = nanom::inet::checksum(all.subspan(0, 20));
  put16(10, std::uint16_t(good + 1));
  return out;
}
