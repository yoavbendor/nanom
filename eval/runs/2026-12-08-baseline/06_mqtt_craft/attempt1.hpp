#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>
#include <nanom/craft.hpp>

namespace mqtt_detail {
namespace nc = nanom::craft;
}

inline std::vector<std::byte> mqtt_connect(std::string_view client_id, std::uint16_t keep_alive) {
  namespace nc = nanom::craft;
  // MQTT remaining-length varint is the same encoding as LEB128 (7 bits, LSB first, high bit = more).
  auto body = (nc::put_lit("MQTT") | nc::prefixed_with(nc::put_be16))
            + nc::put_u8(4)
            + nc::put_u8(0x02)
            + nc::put_be16(keep_alive)
            + (nc::put_lit(client_id) | nc::prefixed_with(nc::put_be16));
  auto pkt = nc::put_u8(0x10) + (body | nc::prefixed_with(nc::put_uleb128));
  auto r = nc::to_vector(pkt);
  if (!r) return {};
  return std::move(*r);
}
