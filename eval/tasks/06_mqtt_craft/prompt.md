# Craft an MQTT CONNECT packet

Implement, in `solution.hpp`:

```cpp
// MQTT 3.1.1 CONNECT:
//   fixed header: 0x10, then the remaining length (bytes after it) as an MQTT variable byte integer
//                 (7 bits per byte, least significant group first, high bit set = more bytes follow)
//   variable header: protocol name "MQTT" with a u16 big-endian length prefix, protocol level 4,
//                    connect flags 0x02 (clean session), keep alive (u16 big-endian)
//   payload: the client id with a u16 big-endian length prefix
std::vector<std::byte> mqtt_connect(std::string_view client_id, std::uint16_t keep_alive);
```
