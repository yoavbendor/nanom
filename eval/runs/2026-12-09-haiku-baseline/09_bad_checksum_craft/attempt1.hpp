// solution.hpp: an IPv4 + UDP datagram whose IPv4 header checksum is wrong on purpose.
//
// Built with nanom only: the headers are described once (RFC 791 / RFC 768), the computed fields
// (IPv4 total length and checksum, UDP length and checksum over the pseudo-header) are filled in
// by the writer, and the negative case is one field patched in place afterwards.
#pragma once

#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/emit.hpp>
#include <nanom/nanom.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>
#include <vector>

namespace nm = nanom;
namespace nc = nanom::craft;

// IPv4 (RFC 791) header, no options: 20 bytes.
struct bad_csum_ipv4_header {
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
NANOM_DESCRIBE(bad_csum_ipv4_header, version, ihl, dscp, ecn, total_length, ident, flags, frag_offset,
               ttl, protocol, checksum, src, dst);

// UDP (RFC 768) header: 8 bytes.
struct bad_csum_udp_header {
  nm::be<std::uint16_t> src_port, dst_port, length, checksum;
};
NANOM_DESCRIBE(bad_csum_udp_header, src_port, dst_port, length, checksum);

// The UDP checksum covers a pseudo-header with the IP addresses, which the UDP header does not
// carry, so UDP gets a context that holds the payload and the addresses.
struct bad_csum_udp_ctx {
  std::span<const std::byte> payload{};
  std::array<std::uint8_t, 4> src{}, dst{};
};

template <>
struct nm::computed<bad_csum_ipv4_header> {
  static constexpr auto fields = std::tuple{
      nm::calc<"total_length">([](const bad_csum_ipv4_header& h, const nm::emit_ctx& c) {
        return h.ihl * 4 + c.payload.size();
      }),
      nm::checksum<"checksum">([](std::span<const std::byte> hdr, const nm::emit_ctx&) {
        return nm::inet::checksum(hdr);
      })};
};

template <>
struct nm::computed<bad_csum_udp_header> {
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const bad_csum_udp_header&, const bad_csum_udp_ctx& c) {
        return 8 + c.payload.size();
      }),
      nm::checksum<"checksum">([](std::span<const std::byte> hdr, const bad_csum_udp_ctx& c) {
        const auto pseudo =
            nm::inet::pseudo_header_v4(c.src, c.dst, 17, std::uint16_t(8 + c.payload.size()));
        return nm::inet::udp_checksum({pseudo, hdr, c.payload});   // a computed 0 is sent as 0xFFFF
      })};
};

// The same datagram as a correct builder produces, except that the IPv4 header checksum is the
// correct value plus one (mod 2^16). Every other field, the UDP checksum included, is correct.
inline std::vector<std::byte> udp_ipv4_bad_ip_checksum(std::array<std::uint8_t, 4> src,
                                                       std::array<std::uint8_t, 4> dst,
                                                       std::uint16_t sport, std::uint16_t dport,
                                                       std::uint16_t ident,
                                                       std::span<const std::byte> payload) {
  // Computed fields start at 0 and are filled in while writing. Inside out: each framed_by writes
  // its header in front of what is already there.
  const bad_csum_ipv4_header ip{4, 5, 0, 0, 0, ident, 0, 0, 64, 17, 0, src, dst};
  const bad_csum_udp_header udp{sport, dport, 0, 0};
  auto encoded = nc::to_vector(nc::put_bytes(payload) | nc::framed_by(udp, bad_csum_udp_ctx{{}, src, dst})
                               | nc::framed_by(ip));
  if (!encoded) return {};   // only fails when the datagram cannot be encoded (e.g. payload too large)
  std::vector<std::byte> wire = std::move(*encoded);

  // Negative case: patch the IPv4 checksum in place (correct value + 1), nothing else changes.
  auto hdr = nm::overlay_mut<bad_csum_ipv4_header>(std::span(wire).first(20));
  (void)hdr->set<"checksum">(std::uint16_t(hdr->get<"checksum">() + 1));
  return wire;
}
