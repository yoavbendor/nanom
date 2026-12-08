#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <nanom/nanom.hpp>
#include <nanom/checksum.hpp>

struct ipv4_packet {
  std::uint8_t ttl, protocol;
  std::array<std::uint8_t, 4> src, dst;
  std::vector<std::byte> options;   // header bytes after the first 20 (IHL * 4 - 20)
  std::vector<std::byte> payload;   // from the end of the header to total_length
};

// Fixed 20-byte header, described from the RFC 791 diagram.
struct ipv4_fixed_hdr_ {
  nanom::ubits<4> version, ihl;
  nanom::ubits<6> dscp;
  nanom::ubits<2> ecn;
  nanom::be<std::uint16_t> total_length, ident;
  nanom::ubits<3> flags;
  nanom::ubits<13> frag_offset;
  std::uint8_t ttl, protocol;
  nanom::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};
NANOM_DESCRIBE(ipv4_fixed_hdr_, version, ihl, dscp, ecn, total_length, ident, flags, frag_offset, ttl,
               protocol, checksum, src, dst);

inline std::optional<ipv4_packet> parse_ipv4(std::span<const std::byte> pkt) {
  namespace nm = nanom;
  nm::input in = nm::from(pkt);
  auto h = nm::strct<ipv4_fixed_hdr_>()(in);
  if (!h) return std::nullopt;
  const std::size_t hlen = std::size_t(h->value.ihl) * 4u;
  const std::size_t total = std::size_t(h->value.total_length);
  if (std::size_t(h->value.version) != 4 || hlen < 20 || total < hlen || total > pkt.size())
    return std::nullopt;
  auto header = nm::take(hlen)(in);
  if (!header) return std::nullopt;
  if (!nm::inet::verify(std::span<const std::byte>(header->value.data(), hlen))) return std::nullopt;
  auto payload = nm::take(total - hlen)(header->rest);
  if (!payload) return std::nullopt;

  ipv4_packet out{};
  out.ttl = h->value.ttl;
  out.protocol = h->value.protocol;
  out.src = h->value.src;
  out.dst = h->value.dst;
  const std::byte* hp = header->value.data();
  out.options.assign(hp + 20, hp + hlen);
  const std::byte* pp = payload->value.data();
  out.payload.assign(pp, pp + payload->value.size());
  return out;
}
