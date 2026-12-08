#pragma once
#include <nanom/nanom.hpp>
#include <nanom/checksum.hpp>
#include <array>
#include <optional>
#include <vector>
namespace nm = nanom;

struct ipv4_packet {
  std::uint8_t ttl, protocol;
  std::array<std::uint8_t, 4> src, dst;
  std::vector<std::byte> options;
  std::vector<std::byte> payload;
};

struct ipv4_hdr {
  nm::ubits<4> version; nm::ubits<4> ihl; std::uint8_t tos;
  nm::be<std::uint16_t> total_len, ident;
  nm::ubits<3> flags; nm::ubits<13> frag_off;
  std::uint8_t ttl, proto;
  nm::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};
NANOM_DESCRIBE(ipv4_hdr, version, ihl, tos, total_len, ident, flags, frag_off, ttl, proto, checksum, src, dst);

inline std::optional<ipv4_packet> parse_ipv4(std::span<const std::byte> pkt) {
  nm::input in = nm::from(pkt);
  auto h = nm::verify(nm::strct<ipv4_hdr>(), [&](const ipv4_hdr& h) {
    const std::size_t hl = h.ihl * 4u;
    return h.version == 4 && h.ihl >= 5 && h.total_len >= hl && h.total_len <= pkt.size() &&
           nm::inet::checksum(pkt.first(hl)) == 0;
  })(in);
  if (!h) return std::nullopt;
  const std::size_t hl = h->value.ihl * 4u, total = h->value.total_len;
  auto to_vec = [](std::span<const std::byte> s) { return std::vector<std::byte>(s.begin(), s.end()); };
  return ipv4_packet{h->value.ttl, h->value.proto, h->value.src, h->value.dst,
                     to_vec(pkt.subspan(20, hl - 20)), to_vec(pkt.subspan(hl, total - hl))};
}
