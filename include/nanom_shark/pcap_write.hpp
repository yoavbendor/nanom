// SPDX-License-Identifier: Apache-2.0
#pragma once

// Writing capture files: the other half of pcap.hpp. Classic pcap (a file header, then one record
// per packet) and pcapng (a Section Header Block, an Interface Description Block per interface, then
// an Enhanced Packet Block per packet), in either byte order. The block structs are the ones
// pcap.hpp reads with; each function writes one header or one packet straight into a byte sink and
// returns the bytes written, so a file of any size is written without holding it in memory.
//
//   std::vector<std::byte> file;  nm::vector_sink sink{&file};
//   nmpcap::write_pcapng_header(sink);                       // SHB
//   nmpcap::write_pcapng_interface(sink, 1 /*Ethernet*/);    // IDB: interface 0
//   nmpcap::write_pcapng_packet(sink, 0, ts_us, frame);      // EPB
//
// Read back by pcap.hpp (scan_blocks, parse_epb) and by tshark / scapy.

#include <nanom/craft.hpp>

#include "pcap.hpp"

namespace nmpcap {

struct pcap_file_hdr {             // classic pcap: the magic, then pcap_global_hdr's fields
  std::uint32_t magic;
  std::uint16_t major, minor;
  std::uint32_t thiszone, sigfigs, snaplen, link_type;
};
struct png_u32 { std::uint32_t value; };   // a block's trailing total length

}  // namespace nmpcap

NANOM_DESCRIBE(nmpcap::pcap_file_hdr, magic, major, minor, thiszone, sigfigs, snaplen, link_type);
NANOM_DESCRIBE(nmpcap::png_u32, value);

namespace nmpcap {

namespace nc = nanom::craft;
using write_result = nm::expected<std::size_t, nm::encode_error>;

struct pcap_format {
  std::uint32_t link_type = 1;      // 1 = Ethernet (LINKTYPE_ETHERNET)
  std::uint32_t snaplen = 262144;
  bool nanoseconds = false;         // timestamps' fraction in ns instead of us
  std::endian order = std::endian::little;
};

/// Classic pcap: the 24-byte file header.
template <nm::byte_sink S>
write_result write_pcap_header(S& sink, const pcap_format& f = {}) {
  const pcap_file_hdr h{f.nanoseconds ? kMagicNsLE : kMagicUsLE, 2, 4, 0, 0, f.snaplen, f.link_type};
  return nc::write(nc::put_struct(h, nm::emit_ctx{}, f.order), sink);
}

/// Classic pcap: one record. `ts` counts microseconds (or nanoseconds, per the format) since the
/// epoch; `origlen` 0 means the frame was captured whole.
template <nm::byte_sink S>
write_result write_pcap_packet(S& sink, const pcap_format& f, std::uint64_t ts,
                               std::span<const std::byte> frame, std::uint32_t origlen = 0) {
  const std::uint64_t unit = f.nanoseconds ? 1'000'000'000u : 1'000'000u;
  const pcap_rec_hdr r{std::uint32_t(ts / unit), std::uint32_t(ts % unit), std::uint32_t(frame.size()),
                       origlen ? origlen : std::uint32_t(frame.size())};
  return nc::write(nc::put_struct(r, nm::emit_ctx{}, f.order) + nc::put_bytes(frame), sink);
}

/// pcapng: a Section Header Block (no options; section length unknown).
template <nm::byte_sink S>
write_result write_pcapng_header(S& sink, std::endian order = std::endian::little) {
  const png_block_hdr h{kShb, 28};
  const png_shb_body b{kByteOrderMagic, 1, 0, ~std::uint64_t{0}};
  const png_u32 t{28};
  return nc::write(nc::put_struct(h, nm::emit_ctx{}, order) + nc::put_struct(b, nm::emit_ctx{}, order) +
                       nc::put_struct(t, nm::emit_ctx{}, order), sink);
}

/// pcapng: an Interface Description Block. Interfaces are numbered in the order they are written.
/// Timestamps on it count microseconds, or nanoseconds (an if_tsresol option of 9) if asked.
template <nm::byte_sink S>
write_result write_pcapng_interface(S& sink, std::uint16_t link_type, std::uint32_t snaplen = 262144,
                                    bool nanoseconds = false, std::endian order = std::endian::little) {
  const std::uint32_t total = nanoseconds ? 32 : 20;
  const png_block_hdr h{kIdb, total};
  const png_idb_body b{link_type, 0, snaplen};
  const png_opt_hdr tsresol{9, 1}, end{0, 0};
  const std::array<std::byte, 4> nine{std::byte{9}, {}, {}, {}};   // the value, padded to 4
  const png_u32 t{total};
  auto opts = nc::put_struct(tsresol, nm::emit_ctx{}, order) + nc::put_bytes(nine) +
              nc::put_struct(end, nm::emit_ctx{}, order);
  return nc::write(nc::put_struct(h, nm::emit_ctx{}, order) + nc::put_struct(b, nm::emit_ctx{}, order) +
                       nc::when(nanoseconds, opts) + nc::put_struct(t, nm::emit_ctx{}, order), sink);
}

/// pcapng: an Enhanced Packet Block on `interface_id`; `ts` in that interface's unit.
template <nm::byte_sink S>
write_result write_pcapng_packet(S& sink, std::uint32_t interface_id, std::uint64_t ts,
                                 std::span<const std::byte> frame, std::uint32_t origlen = 0,
                                 std::endian order = std::endian::little) {
  const auto caplen = std::uint32_t(frame.size());
  const auto total = std::uint32_t(32 + pad4(frame.size()));
  const png_block_hdr h{kEpb, total};
  const png_epb_body b{interface_id, std::uint32_t(ts >> 32), std::uint32_t(ts), caplen,
                       origlen ? origlen : caplen};
  const png_u32 t{total};
  return nc::write(nc::put_struct(h, nm::emit_ctx{}, order) + nc::put_struct(b, nm::emit_ctx{}, order) +
                       (nc::put_bytes(frame) | nc::padded_to(4)) + nc::put_struct(t, nm::emit_ctx{}, order),
                   sink);
}

}  // namespace nmpcap
