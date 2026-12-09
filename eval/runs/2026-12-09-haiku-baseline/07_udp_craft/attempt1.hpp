#pragma once
// Craft an IPv4 + UDP datagram (no options, no fragmentation) with nanom's computed-field crafters.
// The header structs are described once (NANOM_DESCRIBE); lengths and both checksums are computed
// by nanom::computed<T> specialisations, the same pattern as examples/craft_frame.cpp.

#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace udp_craft_wire {

namespace nm = nanom;

struct ipv4_hdr {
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
  std::array<std::uint8_t, 4> src;
  std::array<std::uint8_t, 4> dst;
};
NANOM_DESCRIBE(ipv4_hdr, version, ihl, dscp, ecn, total_len, ident, flags, frag_off, ttl, proto, checksum,
               src, dst);

struct udp_hdr {
  nm::be<std::uint16_t> src_port;
  nm::be<std::uint16_t> dst_port;
  nm::be<std::uint16_t> length;
  nm::be<std::uint16_t> checksum;
};
NANOM_DESCRIBE(udp_hdr, src_port, dst_port, length, checksum);

// The UDP checksum covers the RFC 768 pseudo-header (addresses, protocol, UDP length), which the
// UDP header does not carry, so the UDP fields take this context.
struct udp_v4_ctx {
  std::span<const std::byte> payload{};
  std::array<std::uint8_t, 4> src{};
  std::array<std::uint8_t, 4> dst{};
};

}  // namespace udp_craft_wire

template <>
struct nanom::computed<udp_craft_wire::ipv4_hdr> {
  static constexpr auto fields = std::tuple{
      nanom::calc<"total_len">([](const udp_craft_wire::ipv4_hdr&, const nanom::emit_ctx& c) {
        return 20 + c.payload.size();
      }),
      // computed over the encoded header with `checksum` zeroed
      nanom::checksum<"checksum">([](std::span<const std::byte> hdr, const nanom::emit_ctx&) {
        return nanom::inet::checksum(hdr);
      }),
  };
};

template <>
struct nanom::computed<udp_craft_wire::udp_hdr> {
  static constexpr auto fields = std::tuple{
      nanom::calc<"length">([](const udp_craft_wire::udp_hdr&, const udp_craft_wire::udp_v4_ctx& c) {
        return 8 + c.payload.size();
      }),
      nanom::checksum<"checksum">([](std::span<const std::byte> hdr, const udp_craft_wire::udp_v4_ctx& c) {
        const auto ph = nanom::inet::pseudo_header_v4(c.src, c.dst, 17, std::uint16_t(hdr.size() + c.payload.size()));
        return nanom::inet::udp_checksum({ph, hdr, c.payload});  // a computed 0 is sent as 0xFFFF
      }),
  };
};

/// IPv4 (version 4, IHL 5, TTL 64, protocol 17, DF clear) + UDP header + payload, all big-endian.
inline std::vector<std::byte> udp_ipv4(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                                       std::uint16_t sport, std::uint16_t dport, std::uint16_t ident,
                                       std::span<const std::byte> payload) {
  namespace nc = nanom::craft;
  using namespace udp_craft_wire;

  ipv4_hdr ip{};
  ip.version = 4;
  ip.ihl = 5;
  ip.ident = ident;
  ip.ttl = 64;
  ip.proto = 17;
  ip.src = src;
  ip.dst = dst;

  const udp_hdr udp{.src_port = sport, .dst_port = dport, .length = 0, .checksum = 0};

  // Inside-out: the UDP header is back-patched with the payload and addresses, then the IPv4
  // header is back-patched with the whole UDP datagram as its payload.
  auto frame = nc::put_bytes(payload) | nc::framed_by(udp, udp_v4_ctx{{}, src, dst}) | nc::framed_by(ip);

  auto vec = nc::to_vector(frame);
  if (!vec) return {};
  return std::vector<std::byte>(std::ranges::begin(*vec), std::ranges::end(*vec));
}
