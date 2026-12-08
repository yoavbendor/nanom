#include "solution.hpp"
#include "../../check.hpp"

static std::vector<std::byte> make(std::vector<std::byte> hdr, std::vector<std::byte> payload) {
  hdr[10] = hdr[11] = std::byte{0};
  auto c = ref::inet(hdr);
  hdr[10] = std::byte(c >> 8); hdr[11] = std::byte(c);
  hdr.insert(hdr.end(), payload.begin(), payload.end());
  return hdr;
}
int main() {
  // 20-byte header, total length 24, TTL 64, UDP, 10.0.0.1 -> 192.168.1.2
  auto p = make(ref::hex("45 00 0018 1234 4000 40 11 0000 0A000001 C0A80102"), ref::hex("01020304"));
  auto extra = p; extra.push_back(std::byte{0xEE});     // trailing byte beyond total_length
  auto r = parse_ipv4(extra);
  CHECK(r && r->ttl == 64 && r->protocol == 17);
  CHECK(r && r->src == (std::array<std::uint8_t, 4>{10, 0, 0, 1}));
  CHECK(r && r->dst == (std::array<std::uint8_t, 4>{192, 168, 1, 2}));
  CHECK(r && r->options.empty() && r->payload == ref::hex("01020304"));

  // IHL 6: one 4-byte option word
  auto o = make(ref::hex("46 00 001A 0001 0000 01 06 0000 01020304 05060708 94040000"), ref::hex("AABB"));
  auto ro = parse_ipv4(o);
  CHECK(ro && ro->options == ref::hex("94040000") && ro->payload == ref::hex("AABB") && ro->protocol == 6);

  auto bad_sum = p; bad_sum[11] ^= std::byte{1};
  CHECK(!parse_ipv4(bad_sum));
  CHECK(!parse_ipv4(make(ref::hex("65 00 0018 1234 4000 40 11 0000 0A000001 C0A80102"), ref::hex("01020304"))));
  CHECK(!parse_ipv4(make(ref::hex("44 00 0018 1234 4000 40 11 0000 0A000001 C0A80102"), ref::hex("01020304"))));
  CHECK(!parse_ipv4(make(ref::hex("45 00 0030 1234 4000 40 11 0000 0A000001 C0A80102"), ref::hex("01020304"))));
  CHECK(!parse_ipv4(make(ref::hex("45 00 0010 1234 4000 40 11 0000 0A000001 C0A80102"), ref::hex("01020304"))));
  CHECK(!parse_ipv4(std::span(p).first(19)));
  return EVAL_DONE();
}
