#pragma once
#include <nanom/nanom.hpp>
#include <nanom/checksum.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

struct ipv4_packet {
  std::uint8_t ttl, protocol;
  std::array<std::uint8_t, 4> src, dst;
  std::vector<std::byte> options;
  std::vector<std::byte> payload;
};

namespace ipv4_detail {
namespace nm = nanom;
struct hdr {
  nm::ubits<4> version;
  nm::ubits<4> ihl;
  nm::ubits<6> dscp;
  nm::ubits<2> ecn;
  nm::be<std::uint16_t> total_len;
  nm::be<std::uint16_t> ident;
  nm::ubits<3> flags;
  nm::ubits<13> frag_off;
  std::uint8_t ttl;
  std::uint8_t proto;
  nm::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};
}  // namespace ipv4_detail
NANOM_DESCRIBE(ipv4_detail::hdr, version, ihl, dscp, ecn, total_len, ident, flags, frag_off, ttl, proto,
               checksum, src, dst);

inline std::optional<ipv4_packet> parse_ipv4(std::span<const std::byte> pkt) {
  namespace nm = nanom;
  auto r = nm::strct<ipv4_detail::hdr>()(nm::from(pkt));
  if (!r) return std::nullopt;
  const auto& h = r->value;
  if (std::uint32_t(h.version) != 4 || std::uint32_t(h.ihl) < 5) return std::nullopt;
  const std::size_t hlen = std::size_t(std::uint32_t(h.ihl)) * 4;
  const std::size_t total = std::uint16_t(h.total_len);
  if (hlen > total || total > pkt.size()) return std::nullopt;
  if (nm::inet::checksum(pkt.first(hlen)) != 0) return std::nullopt;
  ipv4_packet out{};
  out.ttl = h.ttl;
  out.protocol = h.proto;
  out.src = h.src;
  out.dst = h.dst;
  out.options.assign(pkt.begin() + 20, pkt.begin() + hlen);
  out.payload.assign(pkt.begin() + hlen, pkt.begin() + total);
  return out;
}
