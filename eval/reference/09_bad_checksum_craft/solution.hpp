#pragma once
#include <nanom/nanom.hpp>
#include <nanom/craft.hpp>
#include <nanom/checksum.hpp>
#include <array>
#include <vector>
namespace nm = nanom;
namespace nc = nanom::craft;

struct ipv4_hdr {
  nm::ubits<4> version; nm::ubits<4> ihl; std::uint8_t tos;
  nm::be<std::uint16_t> total_len, ident;
  nm::ubits<3> flags; nm::ubits<13> frag_off;
  std::uint8_t ttl, proto;
  nm::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};
NANOM_DESCRIBE(ipv4_hdr, version, ihl, tos, total_len, ident, flags, frag_off, ttl, proto, checksum, src, dst);
struct udp_hdr { nm::be<std::uint16_t> sport, dport, length, checksum; };
NANOM_DESCRIBE(udp_hdr, sport, dport, length, checksum);

// UDP needs the IPv4 addresses for its pseudo-header: a custom context next to the payload.
struct udp_ctx { std::span<const std::byte> payload{}; std::array<std::uint8_t, 4> src{}, dst{}; };

template <> struct nm::computed<ipv4_hdr> {
  static constexpr auto fields = std::tuple{
      nm::calc<"total_len">([](const ipv4_hdr&, const nm::emit_ctx& c) { return 20 + c.payload.size(); }),
      nm::checksum<"checksum">([](std::span<const std::byte> h, const nm::emit_ctx&) {
        return nm::inet::checksum(h);
      })};
};
template <> struct nm::computed<udp_hdr> {
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const udp_hdr&, const udp_ctx& c) { return 8 + c.payload.size(); }),
      nm::checksum<"checksum">([](std::span<const std::byte> h, const udp_ctx& c) {
        const auto ph = nm::inet::pseudo_header_v4(c.src, c.dst, 17, std::uint16_t(h.size() + c.payload.size()));
        return nm::inet::udp_checksum({ph, h, c.payload});   // a computed 0 is sent as 0xFFFF
      })};
};

inline std::vector<std::byte> udp_ipv4(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                                       std::uint16_t sport, std::uint16_t dport, std::uint16_t ident,
                                       std::span<const std::byte> payload) {
  ipv4_hdr ip{4, 5, 0, 0, ident, 0, 0, 64, 17, 0, src, dst};
  udp_hdr udp{sport, dport, 0, 0};
  auto frame = nc::put_bytes(payload) | nc::framed_by(udp, udp_ctx{{}, src, dst}) | nc::framed_by(ip);
  return *nc::to_vector(frame);
}

// Negative testing: build the correct datagram, then patch one field in place.
inline std::vector<std::byte> udp_ipv4_bad_ip_checksum(std::array<std::uint8_t, 4> src,
                                                       std::array<std::uint8_t, 4> dst,
                                                       std::uint16_t sport, std::uint16_t dport,
                                                       std::uint16_t ident,
                                                       std::span<const std::byte> payload) {
  auto wire = udp_ipv4(src, dst, sport, dport, ident, payload);
  auto ip = nm::overlay_mut<ipv4_hdr>(std::span(wire).first(20));
  const std::uint16_t right = ip->get<"checksum">();
  (void)ip->set<"checksum">(std::uint16_t(right + 1));
  return wire;
}
