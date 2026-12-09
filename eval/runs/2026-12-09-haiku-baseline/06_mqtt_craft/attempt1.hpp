// SPDX-License-Identifier: Apache-2.0
// solution.hpp: craft an MQTT 3.1.1 CONNECT packet with nanom's write side (nanom::craft).
//   fixed header:    0x10, then the remaining length as a variable byte integer (LEB128-style)
//   variable header: "MQTT" (u16 BE length prefix), protocol level 4, connect flags 0x02
//                    (clean session), keep alive (u16 BE)
//   payload:         client id (u16 BE length prefix)
#pragma once

#include <nanom/craft.hpp>

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

inline std::vector<std::byte> mqtt_connect(std::string_view client_id, std::uint16_t keep_alive) {
  namespace nc = nanom::craft;

  // Strings are a u16 big-endian length followed by the bytes.
  auto put_str = [](std::string_view s) { return nc::put_lit(s) | nc::prefixed_with(nc::put_be16); };

  // Variable header and payload: the body whose length becomes the remaining length.
  auto body = put_str("MQTT") + nc::put_u8(4) + nc::put_u8(0x02) + nc::put_be16(keep_alive) +
              put_str(client_id);

  // Fixed header: packet type 1 (CONNECT) in the high nibble, then the remaining length.
  auto packet = nc::put_u8(0x10) + (body | nc::prefixed_with(nc::put_uleb128));

  // The only failure is a client id longer than 65535 bytes (a u16 length cannot hold it).
  return nc::to_vector(packet).value();
}
