// solution.hpp: an IPv4 + UDP datagram whose IPv4 header checksum is deliberately wrong (+1 mod 2^16).
#pragma once

#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

namespace nm = nanom;
namespace nc = nanom::craft;

// IPv4 (RFC 791) and UDP (RFC 768) headers, described from the RFC diagrams.
struct bad_ck_ipv4_header {
  nm::ubits<4> version, ihl;                    // ihl: header length in 32-bit words
  nm::ubits<6> dscp;
  nm::ubits<2> ecn;
  nm::be<std::uint16_t> total_length, ident;
  nm::ubits<3> flags;
  nm::ubits<13> frag_offset;
  std::uint8_t ttl, protocol;
  nm::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};
NANOM_DESCRIBE(bad_ck_ipv4_header, version, ihl, dscp, ecn, total_length, ident, flags, frag_offset, ttl,
               protocol, checksum, src, dst);

struct bad_ck_udp_header {
  nm::be<std::uint16_t> src_port, dst_port, length, checksum;
};
NANOM_DESCRIBE(bad_ck_udp_header, src_port, dst_port, length, checksum);

// The UDP checksum covers a pseudo-header with the IP addresses, which the UDP header does not carry,
// so UDP gets its own emit context carrying the payload and the addresses.
struct bad_ck_udp_ctx {
  std::span<const std::byte> payload{};
  std::array<std::uint8_t, 4> src{}, dst{};
};

template <>
struct nm::computed<bad_ck_ipv4_header> {
  static constexpr auto fields = std::tuple{
      nm::calc<"total_length">([](const bad_ck_ipv4_header& h, const nm::emit_ctx& c) {
        return h.ihl * 4 + c.payload.size();
      }),
      nm::checksum<"checksum">([](std::span<const std::byte> hdr, const nm::emit_ctx&) {
        return nm::inet::checksum(hdr);
      })};
};

template <>
struct nm::computed<bad_ck_udp_header> {
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const bad_ck_udp_header&, const bad_ck_udp_ctx& c) { return 8 + c.payload.size(); }),
      nm::checksum<"checksum">([](std::span<const std::byte> hdr, const bad_ck_udp_ctx& c) {
        const auto pseudo = nm::inet::pseudo_header_v4(c.src, c.dst, 17, std::uint16_t(8 + c.payload.size()));
        return nm::inet::udp_checksum({pseudo, hdr, c.payload});   // a computed 0 is sent as 0xFFFF
      })};
};

// Build the correct datagram first (lengths and both checksums computed by nanom), then patch only
// the IPv4 checksum field in place to the correct value plus one, modulo 2^16.
std::vector<std::byte> udp_ipv4_bad_ip_checksum(std::array<std::uint8_t, 4> src,
                                                std::array<std::uint8_t, 4> dst,
                                                std::uint16_t sport, std::uint16_t dport,
                                                std::uint16_t ident,
                                                std::span<const std::byte> payload) {
  const bad_ck_ipv4_header ip{4, 5, 0, 0, 0, ident, 0, 0, 64, 17, 0, src, dst};   // computed fields: 0
  const bad_ck_udp_header udp{sport, dport, 0, 0};
  // inside out: each framed_by writes its header in front of what is already there
  auto wire = nc::to_vector(nc::put_bytes(payload) | nc::framed_by(udp, bad_ck_udp_ctx{{}, src, dst})
                            | nc::framed_by(ip));
  if (!wire) return {};   // only fails for a buffer size problem that cannot occur with these fixed headers

  auto view = nm::overlay_mut<bad_ck_ipv4_header>(std::span<std::byte>(*wire));
  if (!view) return {};
  (void)view->set<"checksum">(std::uint16_t(view->get<"checksum">() + 1));   // in place, nothing else changes
  return std::move(*wire);
}
