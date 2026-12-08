#pragma once
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <tuple>
#include <vector>

namespace udp_craft_detail {
namespace nm = nanom;
using u8 = std::uint8_t;
using u16 = std::uint16_t;
using bspan = std::span<const std::byte>;

struct ipv4_hdr {
  nm::ubits<4> version;
  nm::ubits<4> ihl;
  nm::ubits<6> dscp;
  nm::ubits<2> ecn;
  nm::be<u16> total_len;
  nm::be<u16> ident;
  nm::ubits<3> flags;
  nm::ubits<13> frag_off;
  u8 ttl;
  u8 proto;
  nm::be<u16> checksum;
  std::array<u8, 4> src, dst;
};
NANOM_DESCRIBE(ipv4_hdr, version, ihl, dscp, ecn, total_len, ident, flags, frag_off, ttl, proto, checksum,
               src, dst);

struct udp_hdr {
  nm::be<u16> src_port, dst_port, length, checksum;
};
NANOM_DESCRIBE(udp_hdr, src_port, dst_port, length, checksum);

struct udp_v4_ctx {
  bspan payload{};
  std::array<u8, 4> src{}, dst{};
};
}  // namespace udp_craft_detail

template <>
struct nanom::computed<udp_craft_detail::ipv4_hdr> {
  static constexpr auto fields = std::tuple{
      nanom::calc<"total_len">(
          [](const udp_craft_detail::ipv4_hdr&, const nanom::emit_ctx& c) { return 20 + c.payload.size(); }),
      nanom::checksum<"checksum">(
          [](std::span<const std::byte> hdr, const nanom::emit_ctx&) { return nanom::inet::checksum(hdr); }),
  };
};

template <>
struct nanom::computed<udp_craft_detail::udp_hdr> {
  static constexpr auto fields = std::tuple{
      nanom::calc<"length">(
          [](const udp_craft_detail::udp_hdr&, const udp_craft_detail::udp_v4_ctx& c) { return 8 + c.payload.size(); }),
      nanom::checksum<"checksum">([](std::span<const std::byte> hdr, const udp_craft_detail::udp_v4_ctx& c) {
        const auto ph =
            nanom::inet::pseudo_header_v4(c.src, c.dst, 17, std::uint16_t(hdr.size() + c.payload.size()));
        return nanom::inet::udp_checksum({ph, hdr, c.payload});  // computed 0 -> 0xFFFF
      }),
  };
};

inline std::vector<std::byte> udp_ipv4(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                                       std::uint16_t sport, std::uint16_t dport, std::uint16_t ident,
                                       std::span<const std::byte> payload) {
  namespace nc = nanom::craft;
  using namespace udp_craft_detail;
  ipv4_hdr ip{};
  ip.version = 4;
  ip.ihl = 5;
  ip.ident = ident;
  ip.ttl = 64;
  ip.proto = 17;
  ip.src = src;
  ip.dst = dst;
  const udp_hdr udp{.src_port = sport, .dst_port = dport, .length = 0, .checksum = 0};
  auto frame = nc::put_bytes(payload) | nc::framed_by(udp, udp_v4_ctx{{}, src, dst}) | nc::framed_by(ip);
  auto vec = nc::to_vector(frame);
  if (!vec) return {};
  return std::move(*vec);
}
