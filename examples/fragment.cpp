// SPDX-License-Identifier: Apache-2.0
// nanom example (craft, then parse): an IPv4 fragmenter, checked by nanom_shark's own reassembler.
//   craft: a UDP datagram is split into fragments whose data is a multiple of 8 bytes; each gets a
//          copy of the IPv4 header with its offset and more-fragments flag, and its own total length
//          and checksum (computed<Ipv4>, filled in by framed_by).
//   parse: every fragment is read back with strct<Ipv4>, its checksum checked with verify_computed,
//          and fed in shuffled order to nanom_shark::defrag. The reassembled datagram is zero-copy
//          segments over the fragments; strct_seg reads the UDP header from them.
// Checked against scapy's fragment() of the same datagram: the same fragments, byte for byte.
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom_shark/defrag.hpp>
#include <nanom_shark/protocols.hpp>

#include <algorithm>
#include <random>
#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;
namespace df = nanom_shark::defrag;
using bspan = std::span<const std::byte>;

template <> struct nm::computed<nmproto::Ipv4> {      // what every fragment header recomputes
  static constexpr auto fields = std::tuple{
      nm::calc<"total_length">([](const nmproto::Ipv4& h, const nm::emit_ctx& c) {
        return h.ihl * 4 + c.payload.size();
      }),
      nm::checksum<"checksum">([](bspan hdr, const nm::emit_ctx&) { return nm::inet::checksum(hdr); })};
};

std::vector<std::vector<std::byte>> fragment(nmproto::Ipv4 hdr, bspan datagram, std::size_t mtu) {
  const std::size_t step = (mtu - 20) / 8 * 8;            // offsets count 8-byte units
  std::vector<std::vector<std::byte>> out;
  for (std::size_t off = 0; off < datagram.size(); off += step) {
    hdr.flags = off + step < datagram.size() ? 1 : 0;      // more fragments (the lowest flag bit)
    hdr.frag_offset = std::uint16_t(off / 8);
    out.push_back(*nc::to_vector(nc::put_bytes(datagram.subspan(off, std::min(step, datagram.size() - off))) |
                                 nc::framed_by(hdr)));
  }
  return out;
}

int main() {
  // a UDP datagram: 8-byte header + 1000 bytes of payload
  std::vector<std::byte> payload(1000);
  for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = std::byte(i * 7);
  nmproto::Udp udp{5000, 6000, 1008, 0};
  auto datagram = *nc::to_vector(nc::put_struct(udp) + nc::put_bytes(payload));

  nmproto::Ipv4 ip{4, 5, 0, 0, 0, 0x1234, 0, 0, 64, 17, 0, {10, 0, 0, 1}, {10, 0, 0, 2}};
  auto frags = fragment(ip, datagram, 300);
  EXPECT(frags.size() == 4 && frags[0].size() == 300 && frags[3].size() == 20 + 1008 - 3 * 280);
  nm::crc32 all;                    // scapy: fragment(IP(...)/UDP(..., chksum=0)/Raw(...), fragsize=280)
  for (const auto& f : frags) all.update(bspan(f));
  EXPECT(all.value() == 0x994a1d68u);   // last header: offset 105 (x8 = 840), MF clear
  EXPECT(same_bytes(bspan(frags[3]).first(20), unhex("450000bc12340069401153920a0000010a000002")));

  std::shuffle(frags.begin(), frags.end(), std::mt19937(42));   // arrival order does not matter
  df::ReassemblyTable<df::Ipv4Key> table;
  df::ReassemblyTable<df::Ipv4Key>::Result done;
  for (std::size_t i = 0; i < frags.size(); ++i) {
    bspan wire = frags[i];
    auto h = nm::strct<nmproto::Ipv4>()(nm::from(wire));
    EXPECT(h && nm::verify_computed<nmproto::Ipv4>(wire.first(20), nm::emit_ctx{wire.subspan(20)}));
    const auto& v = h->value;
    df::Ipv4Key key{v.src, v.dst, v.protocol, v.identification};
    auto r = table.add_fragment(key, i, std::uint32_t(v.frag_offset) * 8, v.flags & 1, wire.subspan(20));
    if (r.completed) done = r;
  }
  EXPECT(done.completed && done.parts.size() == datagram.size());
  std::vector<std::byte> joined;                           // only to compare: the parts are views
  for (std::size_t i = 0; i < done.parts.parts(); ++i)
    joined.insert(joined.end(), done.parts.part(i).begin(), done.parts.part(i).end());
  EXPECT(same_bytes(joined, datagram));
  auto u = nm::strct_seg<nmproto::Udp>(std::endian::big)(nm::from(done.parts));
  EXPECT(u && u->value.dst_port == 6000 && u->value.length == 1008);
  std::puts("fragment OK");
  return 0;
}
