#include "solution.hpp"
#include "../07_udp_craft/udp_check.hpp"

int main() {
  const std::array<std::uint8_t, 4> src{10, 0, 0, 1}, dst{192, 168, 0, 2};
  auto payload = ref::bytes("ping");
  auto p = udp_ipv4_bad_ip_checksum(src, dst, 5000, 53, 0xABCD, payload);
  ref::check_ip_fields(p, payload.size());
  ref::check_udp_part(p, payload.size());
  if (p.size() >= 20) {
    std::vector<std::byte> h(p.begin(), p.begin() + 20);
    const std::uint16_t sent = ref::be16(h, 10);
    h[10] = h[11] = std::byte{0};
    const std::uint16_t right = ref::inet(h);
    CHECK(sent == std::uint16_t(right + 1));
  }
  return EVAL_DONE();
}
