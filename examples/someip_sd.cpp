// SPDX-License-Identifier: Apache-2.0
// nanom example (craft, then parse): a SOME/IP Service Discovery OfferService message.
//   [SOME/IP header: Message ID 0xFFFF/0x8100, length = 8 + payload]
//   [flags][reserved:24][entries length][16-byte entries...][options length][options...]
//   craft: nanom_shark's described SomeipHeader and SomeipSdEntry structs are written with
//          put_struct; the header length is a computed field, the two arrays are prefixed_with
//          their byte length, and the IPv4 endpoint option is a small described struct.
//   parse: nanom_shark's own SD walker (for_each_sd_child) reads the crafted message back.
// Checked against a message built by scapy's SOME/IP layer: the same bytes.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom_shark/someip.hpp>

#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;
namespace ns = nanom_shark;
using u8 = std::uint8_t;

struct ipv4_endpoint {                       // SD option type 0x04
  nm::be<std::uint16_t> length;              // bytes after the type octet: 9
  u8 type, reserved;
  std::array<u8, 4> addr;
  u8 reserved2, l4proto;                     // 6 = TCP, 17 = UDP
  nm::be<std::uint16_t> port;
};
NANOM_DESCRIBE(ipv4_endpoint, length, type, reserved, addr, reserved2, l4proto, port);

template <> struct nm::computed<ipv4_endpoint> {
  static constexpr auto fields =
      std::tuple{nm::calc<"length">([](const ipv4_endpoint&) { return nm::wire_size_v<ipv4_endpoint> - 3; })};
};
template <> struct nm::computed<ns::SomeipHeader> {   // length counts from client_id onwards
  static constexpr auto fields = std::tuple{
      nm::calc<"length">([](const ns::SomeipHeader&, const nm::emit_ctx& c) {
        return 8 + c.payload.size();
      })};
};

auto sd_message(std::uint16_t session, const std::vector<ns::SomeipSdEntry>& entries,
                const std::vector<ipv4_endpoint>& options) {
  auto put = [](const auto& v) { return nc::put_struct(v); };
  auto sd = nc::put_u8(0xC0) + nc::put_be24(0) +            // flags: reboot, unicast
            (nc::each(entries, put) | nc::prefixed_with(nc::put_be32)) +
            (nc::each(options, put) | nc::prefixed_with(nc::put_be32));
  ns::SomeipHeader hdr{0xFFFF, 0x8100, 0, 0, session, 1, 1, ns::someip::kSomeipNotification, 0};
  return nc::to_vector(sd | nc::framed_by(hdr));
}

int main() {
  ns::SomeipSdEntry offer{ns::someip::kSdEntryOfferService, 0, 0, 1, 0, 0x1234, 0x0001, 1, 3, 7};
  ipv4_endpoint ep{0, ns::someip::kSdOptIpv4Endpoint, 0, {192, 168, 0, 10}, 0, 17, 30501};
  auto msg = sd_message(1, {offer}, {ep});

  // scapy: SOMEIP(srv_id=0xFFFF, sub_id=0x8100, session_id=1, msg_type=2)/SD(flags=0xC0,
  //   entry_array=[SDEntry_Service(type=1, n_opt_1=1, srv_id=0x1234, inst_id=1, major_ver=1, ttl=3,
  //   minor_ver=7)], option_array=[SDOption_IP4_EndPoint(addr="192.168.0.10", l4_proto=17, port=30501)])
  EXPECT(msg && same_bytes(*msg, unhex("ffff8100 00000030 00000001 01010200 c0000000"
                                       "00000010 01000010 12340001 01000003 00000007"
                                       "0000000c 00090400 c0a8000a 00117725")));

  // read it back with nanom_shark's SD walker (the same code that decodes captures)
  auto hdr = nm::strct<ns::SomeipHeader>()(nm::from(*msg));
  EXPECT(hdr && hdr->value.length == 48u);
  std::array<std::span<const std::byte>, 1> one{std::span(*msg).subspan(16)};
  int entries = 0, options = 0;
  ns::someip::for_each_sd_child(
      hdr->value, nm::from(nm::segments(one)),
      [&](u8, const ns::SomeipSdEntry& e) {
        entries += e.service_id == 0x1234 && e.ttl == 3u && e.num_opt_1 == 1u;
      },
      [&](u8, std::uint16_t len, u8 type, const std::array<u8, 16>& addr, u8 l4, std::uint16_t port) {
        options += len == 9 && type == 0x04 && addr[0] == 192 && addr[3] == 10 && l4 == 17 && port == 30501;
      });
  EXPECT(entries == 1 && options == 1);
  std::puts("someip_sd OK");
  return 0;
}
