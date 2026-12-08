# Parse a DNS query

Implement, in `solution.hpp`:

```cpp
struct dns_question { std::string name; std::uint16_t qtype, qclass; };
struct dns_message  { std::uint16_t id, flags; std::vector<dns_question> questions; };

// A DNS message starts with a 12-byte header: id, flags, qdcount, ancount, nscount, arcount (all u16
// big-endian). Then qdcount questions: a name as length-prefixed labels (1..63 bytes each) ending
// with a zero byte, e.g. 03 'w' 'w' 'w' 07 'e' 'x' 'a' 'm' 'p' 'l' 'e' 03 'c' 'o' 'm' 00 ->
// "www.example.com" (the root name, a lone 00, is ""), then qtype and qclass (u16 big-endian).
// Ignore anything after the questions. Return std::nullopt if the message is truncated or a label
// length byte is over 63 (compression pointers are not allowed in this task).
std::optional<dns_message> parse_dns(std::span<const std::byte> msg);
```
