# Parse an IPv4 packet

Implement, in `solution.hpp`:

```cpp
struct ipv4_packet {
  std::uint8_t ttl, protocol;
  std::array<std::uint8_t, 4> src, dst;
  std::vector<std::byte> options;   // header bytes after the first 20 (IHL * 4 - 20)
  std::vector<std::byte> payload;   // from the end of the header to total_length
};

// Standard IPv4 header (RFC 791): version (4 bits) and IHL (4 bits, in 32-bit words), DSCP/ECN,
// total length, identification, flags (3 bits) and fragment offset (13 bits), TTL, protocol, header
// checksum, source and destination address; all multi-byte fields big-endian.
// Return std::nullopt unless: version is 4, IHL >= 5, the header checksum is correct (the Internet
// checksum over the whole header is 0), and header length <= total_length <= input size.
// Bytes after total_length are ignored.
std::optional<ipv4_packet> parse_ipv4(std::span<const std::byte> pkt);
```
