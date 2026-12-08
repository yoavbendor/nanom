# Craft an IPv4 + UDP datagram

Implement, in `solution.hpp`:

```cpp
// IPv4 header without options: version 4, IHL 5, DSCP/ECN 0, total length, identification = ident,
// flags 0, fragment offset 0, TTL 64, protocol 17, header checksum (RFC 1071 Internet checksum),
// source and destination address. Then the UDP header: source port, destination port, length
// (8 + payload size), checksum (Internet checksum over the RFC 768 pseudo-header, the UDP header and
// the payload; a computed 0 is sent as 0xFFFF). Then the payload. All fields big-endian.
std::vector<std::byte> udp_ipv4(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                                std::uint16_t sport, std::uint16_t dport, std::uint16_t ident,
                                std::span<const std::byte> payload);
```
