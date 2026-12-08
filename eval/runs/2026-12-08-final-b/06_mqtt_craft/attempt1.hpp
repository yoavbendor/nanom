#pragma once
#include <nanom/craft.hpp>

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

inline std::vector<std::byte> mqtt_connect(std::string_view client_id, std::uint16_t keep_alive) {
  namespace nc = nanom::craft;
  auto put_str = [](std::string_view s) { return nc::put_lit(s) | nc::prefixed_with(nc::put_be16); };
  auto body = put_str("MQTT") + nc::put_u8(4) + nc::put_u8(0x02) + nc::put_be16(keep_alive) +
              put_str(client_id);
  auto packet = nc::put_u8(0x10) + (body | nc::prefixed_with(nc::put_uleb128));
  auto r = nc::to_vector(packet);
  if (!r) return {};
  return std::move(*r);
}
