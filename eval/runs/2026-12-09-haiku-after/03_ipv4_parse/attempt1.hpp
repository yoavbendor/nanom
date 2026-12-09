// solution.hpp: parse an IPv4 packet (RFC 791) with nanom's nom-style parsers.
#pragma once

#include <nanom/checksum.hpp>
#include <nanom/nanom.hpp>
#include <nanom/record.hpp>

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

// The fixed 20-byte IPv4 header, described from the RFC 791 diagram. nanom reads the bit fields
// (ubits) and big-endian fields (be) in wire order.
struct ipv4_header {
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
NANOM_DESCRIBE(ipv4_header, version, ihl, dscp, ecn, total_length, ident, flags, frag_offset, ttl,
               protocol, checksum, src, dst);

// Returns std::nullopt unless: version is 4, IHL >= 5, the header checksum verifies (the Internet
// checksum over the whole header is 0), and header length <= total_length <= input size.
// Bytes after total_length are ignored.
inline std::optional<ipv4_packet> parse_ipv4(std::span<const std::byte> pkt) {
  // The fixed header: fails if fewer than 20 bytes are present.
  auto h = nanom::strct<ipv4_header>()(nanom::from(pkt));
  if (!h) return std::nullopt;

  const std::size_t hlen = h->value.ihl * 4u;
  const std::size_t total = h->value.total_length;
  if (h->value.version != 4 || hlen < 20 || total < hlen) return std::nullopt;

  // The whole header, options included. Fails if the input is shorter than the header.
  auto header = nanom::take(hlen)(nanom::from(pkt));
  if (!header) return std::nullopt;
  const std::span<const std::byte> hdr_bytes = header->value;
  if (!nanom::inet::verify(hdr_bytes)) return std::nullopt;

  // Bytes from the end of the header up to total_length. Fails if total_length exceeds the input.
  auto payload = nanom::take(total - hlen)(header->rest);
  if (!payload) return std::nullopt;
  const std::span<const std::byte> payload_bytes = payload->value;

  const std::span<const std::byte> options_bytes = hdr_bytes.subspan(20);

  ipv4_packet out{
      .ttl = h->value.ttl,
      .protocol = h->value.protocol,
      .src = h->value.src,
      .dst = h->value.dst,
      .options = std::vector<std::byte>(options_bytes.begin(), options_bytes.end()),
      .payload = std::vector<std::byte>(payload_bytes.begin(), payload_bytes.end()),
  };
  return out;
}
