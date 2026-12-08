# Craft a datagram with a wrong IPv4 checksum (negative testing)

Implement, in `solution.hpp`:

```cpp
// The same IPv4 + UDP datagram as a correct builder produces (IPv4 header without options:
// version 4, IHL 5, DSCP/ECN 0, total length, identification = ident, flags 0, fragment offset 0,
// TTL 64, protocol 17, header checksum, source and destination; UDP: ports, length, checksum over
// the RFC 768 pseudo-header, a computed 0 sent as 0xFFFF; then the payload; all big-endian),
// EXCEPT that the IPv4 header checksum is wrong on purpose: the correct value plus one, modulo
// 2^16. Every other field, including the UDP checksum, must be correct.
std::vector<std::byte> udp_ipv4_bad_ip_checksum(std::array<std::uint8_t, 4> src,
                                                std::array<std::uint8_t, 4> dst,
                                                std::uint16_t sport, std::uint16_t dport,
                                                std::uint16_t ident,
                                                std::span<const std::byte> payload);
```
