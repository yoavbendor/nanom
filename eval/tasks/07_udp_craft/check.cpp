#include "solution.hpp"
#include "udp_check.hpp"

int main() {
  const std::array<std::uint8_t, 4> src{10, 0, 0, 1}, dst{192, 168, 0, 2};
  for (auto text : {"hello", "", "odd"}) {
    auto payload = ref::bytes(text);
    auto p = udp_ipv4(src, dst, 5000, 53, 0xABCD, payload);
    ref::check_ip_fields(p, payload.size());
    CHECK(p.size() >= 20 && ref::inet(std::span(p).first(20)) == 0);   // header checksum right
    ref::check_udp_part(p, payload.size());
    CHECK(p.size() >= 28 && std::equal(payload.begin(), payload.end(), p.begin() + 28));
  }
  return EVAL_DONE();
}
