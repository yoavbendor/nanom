#include "solution.hpp"
#include "../../check.hpp"
#include <string>

int main() {
  CHECK(mqtt_connect("abc", 60) == ref::hex("10 0F 0004 4D515454 04 02 003C 0003 616263"));
  CHECK(mqtt_connect("", 0) == ref::hex("10 0C 0004 4D515454 04 02 0000 0000"));
  std::string id(200, 'x');                       // remaining length 212 -> D4 01
  auto big = mqtt_connect(id, 300);
  CHECK(big.size() == 3 + 212 && big[0] == std::byte{0x10});
  CHECK(big[1] == std::byte{0xD4} && big[2] == std::byte{0x01});
  CHECK(ref::be16(big, 3 + 8) == 300 && ref::be16(big, 3 + 10) == 200);
  return EVAL_DONE();
}
