// SPDX-License-Identifier: Apache-2.0
#pragma once

// Building SOME/IP Service Discovery messages: the other half of someip.hpp's SD walker. Add
// entries and endpoint options in order; message() writes the SOME/IP header (Message ID
// 0xFFFF/0x8100, notification, length computed), the SD flags, and both arrays with their byte
// lengths. An entry refers to options by index, as on the wire (index_1st_opts / num_opt_1).
//
//   nanom_shark::someip::sd_message sd;
//   auto ep = sd.ipv4_endpoint({192, 168, 0, 10}, 17, 30501);     // returns the option index
//   sd.offer_service(0x1234, 1, 1, 0, 3, ep);
//   auto bytes = sd.message(session_id);                            // the UDP payload (port 30490)

#include <nanom/craft.hpp>

#include "someip.hpp"

#include <vector>

namespace nanom_shark::someip {

namespace nc = nanom::craft;

class sd_message {
 public:
  std::uint8_t flags = 0xC0;     // reboot + unicast

  /// Any entry, as is.
  sd_message& entry(const SomeipSdEntry& e) {
    entries_.push_back(e);
    return *this;
  }
  /// OfferService (FindService with `find`), its endpoint option at index `opt` (-1: none).
  sd_message& offer_service(u16 service, u16 instance, u8 major, u32 minor, u32 ttl, int opt = -1,
                            bool find = false) {
    return entry(SomeipSdEntry{find ? kSdEntryFindService : kSdEntryOfferService, opt_index(opt), 0,
                               opt_count(opt), 0, service, instance, major, ttl, minor});
  }
  /// SubscribeEventgroup (SubscribeEventgroupAck with `ack`); ttl 0 = stop subscribing.
  sd_message& subscribe_eventgroup(u16 service, u16 instance, u8 major, u16 eventgroup, u32 ttl, int opt = -1,
                                   bool ack = false, u8 counter = 0) {
    const u32 word = (u32(counter & 0x0F) << 16) | eventgroup;   // reserved:12 counter:4 eventgroup:16
    return entry(SomeipSdEntry{ack ? kSdEntrySubscribeEventgroupAck : kSdEntrySubscribeEventgroup,
                               opt_index(opt), 0, opt_count(opt), 0, service, instance, major, ttl, word});
  }

  /// An IPv4 endpoint option (`type` kSdOptIpv4Endpoint, ...Multicast, ...SdEndpoint); returns its index.
  int ipv4_endpoint(std::array<u8, 4> addr, u8 l4proto, u16 port, u8 type = kSdOptIpv4Endpoint) {
    return endpoint(std::span<const u8>(addr), l4proto, port, type);
  }
  /// An IPv6 endpoint option (`type` kSdOptIpv6Endpoint, ...); returns its index.
  int ipv6_endpoint(std::array<u8, 16> addr, u8 l4proto, u16 port, u8 type = kSdOptIpv6Endpoint) {
    return endpoint(std::span<const u8>(addr), l4proto, port, type);
  }

  /// The whole SOME/IP message: header, SD flags, entries and options.
  nm::expected<std::vector<std::byte>, nm::encode_error> message(u16 session_id, u16 client_id = 0) const {
    auto put = [](const SomeipSdEntry& e) { return nc::put_struct(e, nm::emit_ctx{}, std::endian::big); };
    auto sd = nc::put_u8(flags) + nc::put_be24(0) + (nc::each(entries_, put) | nc::prefixed_with(nc::put_be32)) +
              (nc::put_bytes(options_) | nc::prefixed_with(nc::put_be32));
    auto n = nc::size_of(sd);
    if (!n) return nm::unexpected(n.error());
    const SomeipHeader h{kSomeipSdServiceId, kSomeipSdMethodId, u32(8 + *n), client_id, session_id,
                         1, 1, kSomeipNotification, 0};
    return nc::to_vector(nc::put_struct(h, nm::emit_ctx{}, std::endian::big) + sd);
  }

 private:
  std::vector<SomeipSdEntry> entries_;
  std::vector<std::byte> options_;
  int n_options_ = 0;

  static u8 opt_index(int opt) { return opt < 0 ? 0 : u8(opt); }
  static u8 opt_count(int opt) { return opt < 0 ? 0 : 1; }

  int endpoint(std::span<const u8> addr, u8 l4proto, u16 port, u8 type) {
    const auto len = u16(addr.size() + 5);   // after the type octet: reserved, address, reserved, proto, port
    nm::vector_sink sink{&options_};
    (void)nc::write(nc::put_be16(len) + nc::put_u8(type) + nc::put_u8(0) +
                        nc::put_bytes(std::as_bytes(addr)) + nc::put_u8(0) + nc::put_u8(l4proto) + nc::put_be16(port),
                    sink);
    return n_options_++;
  }
};

}  // namespace nanom_shark::someip
