// SPDX-License-Identifier: Apache-2.0
// The round trips docs/SYMMETRY.md points to that no other test covers: every described wire struct
// of nanom_shark (Ethernet ... TCP, IPv6 extension headers, pcap / pcapng block headers, SOME/IP
// and LLDP tags) is read from random bytes and written back to exactly the same bytes, and Parquet
// PLAIN byte arrays written with crafters are read back by values.hpp. tools/check_symmetry.py
// (also a ctest) checks that every read header has a row in SYMMETRY.md.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom/values.hpp>
#include <nanom_shark/lldp.hpp>
#include <nanom_shark/pcap.hpp>
#include <nanom_shark/protocols.hpp>
#include <nanom_shark/someip.hpp>

#include <array>
#include <random>
#include <string_view>
#include <vector>

#include "check.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;

template <class T>
static void bytes_roundtrip(const char* name, std::endian order) {
  SECTION(name);
  std::mt19937 rng(0x5eed);
  for (int i = 0; i < 300; ++i) {
    std::array<std::uint8_t, nm::wire_size_v<T>> wire{};
    for (auto& b : wire) b = std::uint8_t(rng());
    auto write = [order](const T& v) { return nc::put_struct(v, nm::emit_ctx{}, order); };
    CHECK_BYTES_ROUNDTRIP(nm::strct<T>(order), write, wire);
  }
}

static void test_shark_structs() {
  constexpr auto BE = std::endian::big, LE = std::endian::little;
  bytes_roundtrip<nmproto::Ethernet>("Ethernet", BE);
  bytes_roundtrip<nmproto::VlanTag>("802.1Q tag", BE);
  bytes_roundtrip<nmproto::Ipv4>("IPv4 header", BE);
  bytes_roundtrip<nmproto::Ipv6>("IPv6 header", BE);
  bytes_roundtrip<nmproto::Udp>("UDP header", BE);
  bytes_roundtrip<nmproto::Tcp>("TCP header", BE);
  bytes_roundtrip<nmproto::Ipv6ExtOpt>("IPv6 option header", BE);
  bytes_roundtrip<nmproto::Ipv6Srh>("IPv6 segment routing header", BE);
  bytes_roundtrip<nmproto::Ipv6Fragment>("IPv6 fragment header", BE);
  bytes_roundtrip<nmproto::Ipv6Ah>("IPv6 authentication header", BE);
  for (auto order : {BE, LE}) {                           // pcap files come in both byte orders
    bytes_roundtrip<nmpcap::pcap_global_hdr>("pcap global header", order);
    bytes_roundtrip<nmpcap::pcap_rec_hdr>("pcap record header", order);
    bytes_roundtrip<nmpcap::png_block_hdr>("pcapng block header", order);
    bytes_roundtrip<nmpcap::png_shb_body>("pcapng section header", order);
    bytes_roundtrip<nmpcap::png_idb_body>("pcapng interface block", order);
    bytes_roundtrip<nmpcap::png_epb_body>("pcapng enhanced packet block", order);
    bytes_roundtrip<nmpcap::png_opt_hdr>("pcapng option header", order);
  }
  bytes_roundtrip<nanom_shark::someip::someip_tag>("SOME/IP TLV tag", BE);
  bytes_roundtrip<nanom_shark::lldp::lldp_hdr>("LLDP TLV header", BE);
}

static void test_parquet_plain_byte_arrays() {
  SECTION("Parquet PLAIN BYTE_ARRAY: [u32 LE length][bytes] written with crafters, read by values.hpp");
  const std::vector<std::string_view> values{"", "a", "parquet", std::string_view("\0\xff", 2)};
  auto page = nc::to_vector(nc::each(values, [](std::string_view s) {
    return nc::put_le32(s.size()) + nc::put_lit(s);
  }));
  CHECK(page.has_value());
  std::vector<std::string_view> back(values.size());
  auto used = nm::columnar::length_prefixed_views(*page, values.size(), back);
  CHECK(used && *used == page->size());
  CHECK(back == values);
}

int main() {
  test_shark_structs();
  test_parquet_plain_byte_arrays();
  if (failures) {
    std::printf("%d failure(s)\n", failures);
    return 1;
  }
  std::puts("symmetry OK");
  return 0;
}
