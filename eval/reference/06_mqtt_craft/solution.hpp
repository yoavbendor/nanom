#pragma once
#include <nanom/craft.hpp>
#include <string_view>
#include <vector>
namespace nc = nanom::craft;

inline std::vector<std::byte> mqtt_connect(std::string_view client_id, std::uint16_t keep_alive) {
  auto body = (nc::put_lit("MQTT") | nc::prefixed_with(nc::put_be16))
            + nc::put_u8(4) + nc::put_u8(0x02) + nc::put_be16(keep_alive)
            + (nc::put_lit(client_id) | nc::prefixed_with(nc::put_be16));
  // MQTT's variable byte integer is LEB128: least significant 7 bits first
  return *nc::to_vector(nc::put_u8(0x10) + (body | nc::prefixed_with(nc::put_uleb128)));
}
