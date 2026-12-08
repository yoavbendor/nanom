// SPDX-License-Identifier: Apache-2.0
#pragma once

// Building gPTP (IEEE 802.1AS) messages: the other half of gptp.hpp. Each function takes the common
// header (domain, sequence id, source port, log interval, ...), sets its message type and length,
// and appends the body; the result is the Ethernet payload for EtherType 0x88F7 (kEtherTypeGptp).
// Read back by gptp.hpp's decoder, which is how the tests check them.

#include <nanom/craft.hpp>

#include "gptp_rows.hpp"

#include <vector>

namespace nmgptp {

namespace nc = nanom::craft;
using message_bytes = nm::expected<std::vector<std::byte>, nm::encode_error>;

struct ptp_time { std::uint64_t seconds = 0; std::uint32_t nanoseconds = 0; };   // 48-bit seconds

/// The 802.1AS Follow_Up information TLV (organization extension 00-80-C2, subtype 1).
struct follow_up_info {
  std::int32_t cumulative_scaled_rate_offset = 0;
  std::uint16_t gm_time_base_indicator = 0;
  std::array<std::uint8_t, 12> last_gm_phase_change{};
  std::int32_t scaled_last_gm_freq_change = 0;
};

}  // namespace nmgptp

NANOM_DESCRIBE(nmgptp::follow_up_info, cumulative_scaled_rate_offset, gm_time_base_indicator,
               last_gm_phase_change, scaled_last_gm_freq_change);

namespace nmgptp {
namespace detail {

inline auto put_time(const ptp_time& t) { return nc::put_be48(t.seconds) + nc::put_be32(t.nanoseconds); }
inline auto put_port(const PortIdentity& p) { return nc::put_struct(p, nm::emit_ctx{}, std::endian::big); }

/// Header with type and length filled in, then `body`.
template <nc::Crafter Body>
message_bytes message(GptpHeader h, std::uint8_t type, const Body& body) {
  auto n = nc::size_of(body);
  if (!n) return nm::unexpected(n.error());
  h.message_type = type;
  h.message_length = std::uint16_t(34 + *n);
  return nc::to_vector(nc::put_struct(h, nm::emit_ctx{}, std::endian::big) + body);
}

}  // namespace detail

/// Sync (two-step: the origin timestamp is zero; the time follows in Follow_Up).
inline message_bytes sync(const GptpHeader& h) {
  return detail::message(h, kMsgSync, nc::put_pad(10));
}

/// Follow_Up: the precise origin time and the 802.1AS information TLV.
inline message_bytes follow_up(const GptpHeader& h, const ptp_time& precise, const follow_up_info& info = {}) {
  static constexpr std::array<std::byte, 6> oui_subtype{std::byte{0x00}, std::byte{0x80}, std::byte{0xC2},
                                                        std::byte{0x00}, std::byte{0x00}, std::byte{0x01}};
  return detail::message(h, kMsgFollowUp,
                         detail::put_time(precise) + nc::put_be16(0x0003) + nc::put_be16(28) +
                             nc::put_bytes(oui_subtype) + nc::put_struct(info, nm::emit_ctx{}, std::endian::big));
}

/// Pdelay_Req: a zero origin timestamp and 10 reserved bytes.
inline message_bytes pdelay_req(const GptpHeader& h) {
  return detail::message(h, kMsgPdelayReq, nc::put_pad(20));
}

/// Pdelay_Resp: when the request was received, and who sent it.
inline message_bytes pdelay_resp(const GptpHeader& h, const ptp_time& receipt, const PortIdentity& requester) {
  return detail::message(h, kMsgPdelayResp, detail::put_time(receipt) + detail::put_port(requester));
}

/// Pdelay_Resp_Follow_Up: when the response was sent, and who asked.
inline message_bytes pdelay_resp_follow_up(const GptpHeader& h, const ptp_time& origin,
                                           const PortIdentity& requester) {
  return detail::message(h, kMsgPdelayRespFollowUp, detail::put_time(origin) + detail::put_port(requester));
}

}  // namespace nmgptp
