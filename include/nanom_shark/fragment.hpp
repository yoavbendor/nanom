// SPDX-License-Identifier: Apache-2.0
#pragma once

// IPv4 and IPv6 fragmentation: the other half of defrag.hpp. Each function splits the payload of
// one IP packet (everything after its base header) into fragments that fit `mtu` bytes, data in
// multiples of 8 bytes, and returns each fragment as a complete packet:
//   ipv4: a copy of the header with its offset, more-fragments flag, total length and checksum;
//   ipv6: the base header (next header 44, payload length) + a Fragment header (RFC 8200 4.5).
// Fragmenting a fragment works (offsets add up, the last piece keeps the original MF flag).
// Checked by feeding the fragments, in any order, to defrag.hpp's ReassemblyTable.

#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>

#include "protocols.hpp"

#include <algorithm>
#include <vector>

namespace nanom_shark::fragment {

namespace nm = nanom;
namespace nc = nanom::craft;
using bspan = std::span<const std::byte>;
using packets = std::vector<std::vector<std::byte>>;

/// Split an IPv4 packet's payload. Errors: options in the header (IHL other than 5), DF set when
/// the packet does not fit, or an MTU too small for 8 bytes of data.
inline nm::expected<packets, nm::encode_error> ipv4(nmproto::Ipv4 hdr, bspan payload, std::size_t mtu) {
  if (hdr.ihl != 5) return nm::unexpected(nm::encode_error{"IPv4 options are not fragmented", "Ipv4", "ihl"});
  if (mtu < 28) return nm::unexpected(nm::encode_error{"an MTU below 28 bytes", "Ipv4", ""});
  if ((hdr.flags & 2u) && 20 + payload.size() > mtu)
    return nm::unexpected(nm::encode_error{"a packet with don't-fragment set that does not fit", "Ipv4", "flags"});
  const std::size_t step = (mtu - 20) / 8 * 8, base = std::size_t(hdr.frag_offset) * 8;
  const bool last_mf = hdr.flags & 1u;
  packets out;
  std::size_t off = 0;
  do {
    const auto part = payload.subspan(off, std::min(step, payload.size() - off));
    const bool more = off + part.size() < payload.size() || last_mf;
    hdr.flags = std::uint8_t((hdr.flags & ~1u) | (more ? 1u : 0u));
    hdr.frag_offset = std::uint16_t((base + off) / 8);
    hdr.total_length = std::uint16_t(20 + part.size());
    hdr.checksum = 0;
    const auto ctx = nm::keep<"total_length", "checksum">(nm::emit_ctx{part});  // as set here, even if
                                                                                 // computed<Ipv4> exists
    auto raw = nm::to_bytes(hdr, ctx);
    if (!raw) return nm::unexpected(raw.error());
    hdr.checksum = nm::inet::checksum(bspan(*raw));
    auto pkt = nc::to_vector(nc::put_struct(hdr, ctx) + nc::put_bytes(part));
    if (!pkt) return nm::unexpected(pkt.error());
    out.push_back(std::move(*pkt));
    off += part.size();
  } while (off < payload.size());
  return out;
}

/// Split an IPv6 packet's payload (everything after the 40-byte base header; `hdr.next_header` is
/// what it starts with) into fragments with identification `id`.
inline nm::expected<packets, nm::encode_error> ipv6(nmproto::Ipv6 hdr, std::uint32_t id, bspan payload,
                                                     std::size_t mtu) {
  if (mtu < 56) return nm::unexpected(nm::encode_error{"an MTU below 56 bytes", "Ipv6", ""});
  const std::size_t step = (mtu - 48) / 8 * 8;
  nmproto::Ipv6Fragment fh{hdr.next_header, 0, 0, id};
  hdr.next_header = 44;
  packets out;
  std::size_t off = 0;
  do {
    const auto part = payload.subspan(off, std::min(step, payload.size() - off));
    const bool more = off + part.size() < payload.size();
    fh.offset_flags = std::uint16_t(off | (more ? 1u : 0u));    // off is a multiple of 8: offset << 3
    hdr.payload_length = std::uint16_t(8 + part.size());
    auto pkt = nc::to_vector(nc::put_struct(hdr, nm::emit_ctx{}, std::endian::big) +
                             nc::put_struct(fh, nm::emit_ctx{}, std::endian::big) + nc::put_bytes(part));
    if (!pkt) return nm::unexpected(pkt.error());
    out.push_back(std::move(*pkt));
    off += part.size();
  } while (off < payload.size());
  return out;
}

}  // namespace nanom_shark::fragment
