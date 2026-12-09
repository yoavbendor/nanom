// SPDX-License-Identifier: Apache-2.0
// solution.hpp: craft an IPv4 + UDP datagram with nanom's write side (nanom::craft).
//
// The IPv4 and UDP headers are described once from the RFC diagrams (NANOM_DESCRIBE). Writing fills in
// the lengths and both checksums: the IPv4 header checksum over the header, and the UDP checksum over
// the RFC 768 pseudo-header (carried by a custom context, since the UDP header has no addresses).
// The datagram is composed inside out: the payload, then the UDP header in front of it, then the
// IPv4 header in front of that.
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

namespace udp_ipv4_wire {

// IPv4 header (RFC 791), without options: 20 bytes.
struct ipv4_header {
  nanom::ubits<4> version, ihl;  // ihl: header length in 32-bit words
  nanom::ubits<6> dscp;
  nanom::ubits<2> ecn;
  nanom::be<std::uint16_t> total_length, ident;
  nanom::ubits<3> flags;
  nanom::ubits<13> frag_offset;
  std::uint8_t ttl, protocol;
  nanom::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};

// UDP header (RFC 768): 8 bytes.
struct udp_header {
  nanom::be<std::uint16_t> src_port, dst_port, length, checksum;
};

// Context for the UDP fields: the payload nanom is writing after the header, plus the IPv4 addresses
// that the pseudo-header needs.
struct udp_ctx {
  std::span<const std::byte> payload{};
  std::array<std::uint8_t, 4> src{}, dst{};
};

// NANOM_DESCRIBE must sit in the namespace of the type (it defines ADL hooks there).
NANOM_DESCRIBE(ipv4_header, version, ihl, dscp, ecn, total_length, ident, flags, frag_offset, ttl, protocol,
               checksum, src, dst);
NANOM_DESCRIBE(udp_header, src_port, dst_port, length, checksum);

}  // namespace udp_ipv4_wire

// Computed fields. nanom fills them in when writing; the checksum runs over the encoded header with
// its checksum field zeroed.
template <>
struct nanom::computed<udp_ipv4_wire::ipv4_header> {
  static constexpr auto fields = std::tuple{
      nanom::calc<"total_length">([](const udp_ipv4_wire::ipv4_header& h, const nanom::emit_ctx& c) {
        return h.ihl * 4 + c.payload.size();
      }),
      nanom::checksum<"checksum">([](std::span<const std::byte> hdr, const nanom::emit_ctx&) {
        return nanom::inet::checksum(hdr);
      })};
};

template <>
struct nanom::computed<udp_ipv4_wire::udp_header> {
  static constexpr auto fields = std::tuple{
      nanom::calc<"length">([](const udp_ipv4_wire::udp_header&, const udp_ipv4_wire::udp_ctx& c) {
        return 8 + c.payload.size();
      }),
      nanom::checksum<"checksum">([](std::span<const std::byte> hdr, const udp_ipv4_wire::udp_ctx& c) {
        const auto pseudo =
            nanom::inet::pseudo_header_v4(c.src, c.dst, 17, std::uint16_t(8 + c.payload.size()));
        return nanom::inet::udp_checksum({pseudo, hdr, c.payload});  // a computed 0 is sent as 0xFFFF
      })};
};

// Build the datagram: IPv4 header (version 4, IHL 5, TTL 64, protocol 17, DF clear, no fragment offset),
// then the UDP header, then the payload. Lengths and checksums are computed by the writer.
// If the datagram does not fit the 16-bit length fields, the writer reports an error; that case
// returns an empty vector.
inline std::vector<std::byte> udp_ipv4(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                                       std::uint16_t sport, std::uint16_t dport, std::uint16_t ident,
                                       std::span<const std::byte> payload) {
  namespace nc = nanom::craft;
  using udp_ipv4_wire::ipv4_header;
  using udp_ipv4_wire::udp_ctx;
  using udp_ipv4_wire::udp_header;

  // Computed fields (total_length, checksum, length) are left at 0 here.
  const ipv4_header ip{4, 5, 0, 0, 0, ident, 0, 0, 64, 17, 0, src, dst};
  const udp_header udp{sport, dport, 0, 0};

  auto frame = nc::to_vector(nc::put_bytes(payload) | nc::framed_by(udp, udp_ctx{{}, src, dst}) |
                             nc::framed_by(ip));
  if (!frame) return {};
  return std::move(*frame);
}
