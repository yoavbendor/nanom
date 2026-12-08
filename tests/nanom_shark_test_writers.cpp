// SPDX-License-Identifier: Apache-2.0
// nanom_shark's writers, each checked by the matching reader:
//   pcap_write.hpp   a classic pcap file equal to the one scapy's wrpcap writes; pcap and pcapng in
//                    both byte orders read back by scan_blocks / parse_epb, frames byte for byte;
//   fragment.hpp     IPv4 and IPv6 fragments reassembled by the decode pass (ReassemblyTable);
//   lldp_write.hpp, gptp_write.hpp, someip_write.hpp
//                    frames decoded by the decode pass into the same rows a real capture gives.
// Everything goes through one pcapng file built here and decoded with run_decode_pass.
#include <nanom_shark/decode_pass.hpp>
#include <nanom_shark/fragment.hpp>
#include <nanom_shark/gptp_write.hpp>
#include <nanom_shark/lldp_write.hpp>
#include <nanom_shark/pcap_write.hpp>
#include <nanom_shark/someip_write.hpp>

#include <string>
#include <vector>

#include "check.hpp"

namespace {

namespace nm = nanom;
namespace nc = nanom::craft;
namespace ns = nanom_shark;
using bytes_t = std::vector<std::byte>;
using bspan = std::span<const std::byte>;

bytes_t hex(std::string_view s) {
  bytes_t out;
  auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == ' ') continue;
    out.push_back(std::byte(nib(s[i]) << 4 | nib(s[i + 1])));
    ++i;
  }
  return out;
}

bytes_t ether(std::uint16_t type, bspan payload, std::array<std::uint8_t, 6> dst = {2, 0, 0, 0, 0, 2}) {
  const nmproto::Ethernet e{dst, {2, 0, 0, 0, 0, 1}, type};
  return *nc::to_vector(nc::put_struct(e) + nc::put_bytes(payload));
}

bytes_t udp(std::uint16_t sport, std::uint16_t dport, bspan payload) {
  const nmproto::Udp u{sport, dport, std::uint16_t(8 + payload.size()), 0};
  return *nc::to_vector(nc::put_struct(u) + nc::put_bytes(payload));
}

const nmproto::Ipv4 kIp{4, 5, 0, 0, 0, 0x4242, 0, 0, 64, 17, 0, {10, 0, 0, 1}, {10, 0, 0, 2}};

void test_pcap_matches_scapy() {
  SECTION("pcap: the same file as scapy's wrpcap");
  // scapy: wrpcap(f, [Ether(dst="02:00:00:00:00:02", src="02:00:00:00:00:01")/IP(src="10.0.0.1",
  //   dst="10.0.0.2", id=0x4242)/UDP(sport=1000, dport=2000, chksum=0)/b"hi"], with time 1700000000.25
  auto ip = ns::fragment::ipv4(kIp, udp(1000, 2000, hex("6869")), 1500);
  CHECK(ip && ip->size() == 1);
  if (!ip) return;
  auto frame = ether(0x0800, (*ip)[0]);
  bytes_t file;
  nm::vector_sink sink{&file};
  const nmpcap::pcap_format fmt{1, 65535};
  CHECK(nmpcap::write_pcap_header(sink, fmt) && nmpcap::write_pcap_packet(sink, fmt, 1700000000'250000, frame));
  CHECK(file == hex("d4c3b2a1 0200 0400 00000000 00000000 ffff0000 01000000"
                    "00f15365 90d00300 2c000000 2c000000"
                    "020000000002 020000000001 0800"
                    "4500001e 42420000 4011248b 0a000001 0a000002"
                    "03e8 07d0 000a 0000 6869"));
}

void test_read_back(bool pcapng, std::endian order) {
  SECTION("pcap / pcapng in both byte orders, read back by pcap.hpp");
  const bytes_t a = hex("0102030405"), b = hex("aabbccddeeff0011");
  bytes_t file;
  nm::vector_sink sink{&file};
  if (pcapng) {
    CHECK(nmpcap::write_pcapng_header(sink, order) && nmpcap::write_pcapng_interface(sink, 1, 9000, true, order) &&
          nmpcap::write_pcapng_packet(sink, 0, 123456789, a, 0, order) &&
          nmpcap::write_pcapng_packet(sink, 0, 1ull << 40, b, 100, order));
  } else {
    const nmpcap::pcap_format fmt{1, 9000, true, order};
    CHECK(nmpcap::write_pcap_header(sink, fmt) && nmpcap::write_pcap_packet(sink, fmt, 123456789, a) &&
          nmpcap::write_pcap_packet(sink, fmt, 5'000000001, b, 100));
  }
  std::vector<nmpcap::BlockRef> refs;
  std::string err;
  CHECK(nmpcap::scan_blocks(nm::bytes(file), refs, err));
  std::vector<bytes_t> frames;
  std::vector<std::uint32_t> origlens;
  for (const auto& r : refs) {
    nmpcap::IdbView idb{};
    nmpcap::EpbView epb{};
    if (nmpcap::parse_idb(nm::bytes(file), r, idb)) CHECK(idb.snaplen == 9000u && idb.link_type == 1);
    if (!nmpcap::parse_epb(nm::bytes(file), r, epb)) continue;
    const auto* p = file.data() + epb.payload_file_offset;
    frames.emplace_back(p, p + epb.caplen);
    origlens.push_back(epb.origlen);
  }
  CHECK(frames.size() == 2 && frames[0] == a && frames[1] == b);
  CHECK(origlens.size() == 2 && origlens[0] == 5 && origlens[1] == 100);
}

// One pcapng with a frame from every writer; the decode pass reads it.
struct capture {
  bytes_t file;
  nm::vector_sink sink{&file};
  std::uint64_t t = 1'700'000'000'000'000;
  capture() {
    (void)nmpcap::write_pcapng_header(sink, std::endian::big);
    (void)nmpcap::write_pcapng_interface(sink, 1, 65535, false, std::endian::big);
  }
  void add(bspan frame) { CHECK(nmpcap::write_pcapng_packet(sink, 0, t++, frame, 0, std::endian::big)); }
};

void add_fragments(capture& cap) {
  bytes_t data(1000);
  for (std::size_t i = 0; i < data.size(); ++i) data[i] = std::byte(i * 13);
  auto v4 = ns::fragment::ipv4(kIp, udp(5001, 6001, data), 300);
  CHECK(v4 && v4->size() == 4);
  nm::crc32 all;   // scapy: fragment(IP(src, dst, id=0x4242)/UDP(5001, 6001, chksum=0)/data, fragsize=280)
  if (v4) for (const auto& f : *v4) all.update(bspan(f));
  CHECK(all.value() == 0xacb4b39fu);
  if (v4) for (auto it = v4->rbegin(); it != v4->rend(); ++it) cap.add(ether(0x0800, *it));   // reversed
  nmproto::Ipv6 ip6{6, 0, 0, 0, 17, 64, {0xfe, 0x80, 15, 1}, {0xfe, 0x80, 15, 2}};
  auto v6 = ns::fragment::ipv6(ip6, 0xabcdef, udp(5002, 6002, data), 400);
  CHECK(v6 && v6->size() == 3 && (*v6)[0].size() == 40 + 8 + 352);
  if (v6) for (const auto& f : *v6) cap.add(ether(0x86DD, f));
  nmproto::Ipv4 df = kIp;
  df.flags = 2;
  CHECK(!ns::fragment::ipv4(df, data, 300));
}

void add_lldp_gptp_sd(capture& cap) {
  const std::array<std::byte, 6> mac{std::byte{2}, {}, {}, {}, {}, std::byte{1}};
  auto du = ns::lldp::lldpdu{}.chassis_id(4, mac).port_id(7, "eth0").ttl(120).system_name("switch-1")
                .system_capabilities(0x14, 0x04).finish();
  CHECK(du.has_value());
  if (du) cap.add(ether(0x88CC, *du, {0x01, 0x80, 0xc2, 0, 0, 0x0e}));
  CHECK(!ns::lldp::lldpdu{}.tlv(200, "x").finish());

  nmgptp::GptpHeader h{};
  h.version_ptp = 2;
  h.sequence_id = 77;
  h.source_port_identity = {{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7}, 1};
  const std::array<std::uint8_t, 6> ptp_mac{0x01, 0x80, 0xc2, 0, 0, 0x0e};
  for (auto m : {nmgptp::sync(h), nmgptp::follow_up(h, {1700000000, 123456789}, {-100, 3, {}, 0}),
                 nmgptp::pdelay_resp(h, {1700000001, 5}, {{1, 2, 3, 4, 5, 6, 7, 8}, 9})}) {
    CHECK(m.has_value());
    if (m) cap.add(ether(0x88F7, *m, ptp_mac));
  }

  ns::someip::sd_message sd;
  const int ep = sd.ipv4_endpoint({192, 168, 0, 10}, 17, 30501);
  sd.offer_service(0x1234, 1, 1, 7, 3, ep).subscribe_eventgroup(0x5678, 1, 1, 0x0010, 3);
  auto msg = sd.message(1);
  CHECK(msg.has_value());
  if (!msg) return;
  auto ip = ns::fragment::ipv4(kIp, udp(30490, 30490, *msg), 1500);
  if (ip) cap.add(ether(0x0800, (*ip)[0]));
}

std::string decode_all(const bytes_t& file) {
  ns::AllTables tables;
  std::vector<ns::PacketJson> packets;
  ns::SinkHub sink{&packets};
  ns::DecodeOptions opts{};
  std::string error, all;
  CHECK(ns::run_decode_pass(nm::bytes(file), tables, sink, opts, error));
  for (const auto& p : packets) all += p.to_json() + "\n";
  return all;
}

void test_decode_pass() {
  SECTION("every writer, decoded by the decode pass");
  capture cap;
  add_fragments(cap);
  add_lldp_gptp_sd(cap);
  const std::string j = decode_all(cap.file);
  for (const char* want : {
           "\"src_port\":5001,\"dst_port\":6001,\"length\":1008",          // IPv4, reassembled
           "\"src_port\":5002,\"dst_port\":6002,\"length\":1008",          // IPv6, reassembled
           "\"tlv_type\":3,\"tlv_length\":2", "\"ttl_seconds\":120",       // LLDP
           "\"caps_supported\":20,\"caps_enabled\":4",
           "\"gptp.sync\"", "\"sequence_id\":77",
           "\"precise_origin_timestamp_seconds\":1700000000,\"precise_origin_timestamp_nanoseconds\":123456789",
           "\"has_follow_up_info_tlv\":1,\"cumulative_scaled_rate_offset\":-100,\"gm_time_base_indicator\":3",
           "\"request_receipt_timestamp_seconds\":1700000001",
           "\"type\":1,\"index_1st_opts\":0,\"index_2nd_opts\":0,\"num_opt_1\":1",   // SD offer
           "\"service_id\":22136", "\"minor_version\":16",                         // SD subscribe
           "\"length\":9,\"type\":4,\"l4proto\":17,\"port\":30501,\"address\":\"c0a8000a",
       })
    CHECK_CONTAINS(j, want);
}

void test_sd_matches_example() {
  SECTION("someip_write: the message examples/someip_sd.cpp checks against scapy");
  ns::someip::sd_message sd;
  sd.offer_service(0x1234, 1, 1, 7, 3, sd.ipv4_endpoint({192, 168, 0, 10}, 17, 30501));
  auto msg = sd.message(1);
  CHECK(msg && *msg == hex("ffff8100 00000030 00000001 01010200 c0000000"
                           "00000010 01000010 12340001 01000003 00000007"
                           "0000000c 00090400 c0a8000a 00117725"));
}

}  // namespace

int main() {
  test_pcap_matches_scapy();
  for (bool png : {false, true})
    for (auto order : {std::endian::little, std::endian::big}) test_read_back(png, order);
  test_decode_pass();
  test_sd_matches_example();
  if (failures) {
    std::printf("nanom_shark writers: %d failure(s)\n", failures);
    return 1;
  }
  std::printf("nanom_shark writers: all checks passed\n");
  return 0;
}
