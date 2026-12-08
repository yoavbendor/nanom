// SPDX-License-Identifier: Apache-2.0
#pragma once

// Building LLDP data units (IEEE 802.1AB): the other half of lldp.hpp. Add TLVs in order; finish()
// appends the End TLV and returns the Ethernet payload for EtherType 0x88CC (sent to
// 01:80:C2:00:00:0E). Each TLV header is [type:7][length:9], written from lldp.hpp's own lldp_hdr struct.
//
//   auto du = nanom_shark::lldp::lldpdu{}
//                 .chassis_id(4, mac).port_id(5, "eth0").ttl(120).system_name("sw1").finish();

#include <nanom/craft.hpp>

#include "lldp.hpp"

#include <optional>
#include <string_view>
#include <vector>

namespace nanom_shark::lldp {

namespace nc = nanom::craft;
using bspan = std::span<const std::byte>;

inline constexpr std::uint16_t kTlvPortDescription = 4, kTlvSystemName = 5, kTlvSystemDescription = 6;

class lldpdu {
 public:
  /// Any TLV: a type (1..127) and a value of at most 511 bytes.
  lldpdu& tlv(std::uint16_t type, bspan value) {
    if (error_) return *this;
    if (type == 0 || type > 127) return fail("an LLDP TLV type outside 1..127", "type");
    if (value.size() > 511) return fail("an LLDP TLV value longer than 511 bytes", "length");
    const lldp_hdr h{std::uint8_t(type), std::uint16_t(value.size())};
    nm::vector_sink sink{&out_};
    (void)nc::write(nc::put_struct(h, nm::emit_ctx{}, std::endian::big) + nc::put_bytes(value), sink);
    return *this;
  }
  lldpdu& tlv(std::uint16_t type, std::string_view text) { return tlv(type, as_bytes(text)); }

  /// Chassis ID / Port ID: a subtype (chassis 4 / port 3 = MAC address, 7 = locally assigned, ...)
  /// then the id.
  lldpdu& chassis_id(std::uint8_t subtype, bspan id) { return with_subtype(kTlvChassisId, subtype, id); }
  lldpdu& chassis_id(std::uint8_t subtype, std::string_view id) { return chassis_id(subtype, as_bytes(id)); }
  lldpdu& port_id(std::uint8_t subtype, bspan id) { return with_subtype(kTlvPortId, subtype, id); }
  lldpdu& port_id(std::uint8_t subtype, std::string_view id) { return port_id(subtype, as_bytes(id)); }

  lldpdu& ttl(std::uint16_t seconds) {
    auto v = be16(seconds);
    return tlv(kTlvTtl, bspan(v).first(2));
  }
  lldpdu& system_name(std::string_view name) { return tlv(kTlvSystemName, name); }
  lldpdu& port_description(std::string_view text) { return tlv(kTlvPortDescription, text); }
  lldpdu& system_capabilities(std::uint16_t supported, std::uint16_t enabled) {
    auto v = be16(supported, enabled);
    return tlv(kTlvSysCaps, v);
  }

  /// The data unit with its End TLV, or the first error.
  nm::expected<std::vector<std::byte>, nm::encode_error> finish() const {
    if (error_) return nm::unexpected(*error_);
    auto du = out_;
    du.push_back(std::byte{0});
    du.push_back(std::byte{0});
    return du;
  }

 private:
  std::vector<std::byte> out_;
  std::optional<nm::encode_error> error_;

  static bspan as_bytes(std::string_view s) { return {reinterpret_cast<const std::byte*>(s.data()), s.size()}; }
  static std::array<std::byte, 4> be16(std::uint16_t a, std::uint16_t b = 0) {
    return {std::byte(a >> 8), std::byte(a), std::byte(b >> 8), std::byte(b)};
  }
  lldpdu& fail(const char* what, const char* field) {
    error_ = nm::encode_error{what, "lldp", field};
    return *this;
  }
  lldpdu& with_subtype(std::uint16_t type, std::uint8_t subtype, bspan id) {
    std::vector<std::byte> v{std::byte{subtype}};
    v.insert(v.end(), id.begin(), id.end());
    return tlv(type, v);
  }
};

}  // namespace nanom_shark::lldp
