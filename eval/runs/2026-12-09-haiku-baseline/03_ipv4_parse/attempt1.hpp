// solution.hpp: parse an IPv4 packet (RFC 791) with nanom.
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
  std::vector<std::byte> options;   // header bytes after the first 20 (IHL * 4 - 20)
  std::vector<std::byte> payload;   // from the end of the header to total_length
};

// The fixed 20-byte IPv4 header, described once from the RFC 791 diagram. nanom decodes it with
// strct<>(): the be<> fields are big-endian on the wire, ubits<N> are bit fields.
struct ipv4_wire_header {
  nanom::ubits<4> version, ihl;                 // ihl: header length in 32-bit words
  nanom::ubits<6> dscp;
  nanom::ubits<2> ecn;
  nanom::be<std::uint16_t> total_length, ident;
  nanom::ubits<3> flags;
  nanom::ubits<13> frag_offset;
  std::uint8_t ttl, protocol;
  nanom::be<std::uint16_t> checksum;
  std::array<std::uint8_t, 4> src, dst;
};
NANOM_DESCRIBE(ipv4_wire_header, version, ihl, dscp, ecn, total_length, ident, flags, frag_offset, ttl,
               protocol, checksum, src, dst);

// Standard IPv4 header (RFC 791): version (4 bits) and IHL (4 bits, in 32-bit words), DSCP/ECN,
// total length, identification, flags (3 bits) and fragment offset (13 bits), TTL, protocol, header
// checksum, source and destination address; all multi-byte fields big-endian.
// Return std::nullopt unless: version is 4, IHL >= 5, the header checksum is correct (the Internet
// checksum over the whole header is 0), and header length <= total_length <= input size.
// Bytes after total_length are ignored.
inline std::optional<ipv4_packet> parse_ipv4(std::span<const std::byte> pkt) {
  // The fixed header: nanom's strct<> fails (incomplete input) when fewer than 20 bytes are present.
  const nanom::input in = nanom::from(pkt.data(), pkt.size());
  auto h = nanom::strct<ipv4_wire_header>()(in);
  if (!h) return std::nullopt;

  const std::size_t hlen  = std::size_t(h->value.ihl) * 4u;
  const std::size_t total = h->value.total_length;
  if (h->value.version != 4 || hlen < 20 || total < hlen || total > pkt.size()) return std::nullopt;

  // The Internet checksum over the whole header, options included, must be 0 (RFC 1071).
  const std::span<const std::byte> header = pkt.first(hlen);
  if (!nanom::inet::verify(header)) return std::nullopt;

  ipv4_packet out;
  out.ttl      = h->value.ttl;
  out.protocol = h->value.protocol;
  out.src      = h->value.src;
  out.dst      = h->value.dst;
  const auto options = header.subspan(20);
  const auto body    = pkt.subspan(hlen, total - hlen);
  out.options.assign(options.begin(), options.end());
  out.payload.assign(body.begin(), body.end());
  return out;
}
