#include "solution.hpp"
#include "../../check.hpp"

int main() {
  auto t = ref::hex("00 903C40  8100 803C00  FFFFFF7F 903E40  7F 803E00");
  auto r = parse_midi(t);
  CHECK(r && r->size() == 4);
  CHECK(r && (*r)[0].delta == 0 && (*r)[0].msg == (std::array<std::uint8_t, 3>{0x90, 0x3C, 0x40}));
  CHECK(r && (*r)[1].delta == 128);
  CHECK(r && (*r)[2].delta == 0x0FFFFFFF && (*r)[2].msg[1] == 0x3E);
  CHECK(r && (*r)[3].delta == 127);
  auto e = parse_midi({});
  CHECK(e && e->empty());
  CHECK(!parse_midi(ref::hex("00 903C")));                 // message cut short
  CHECK(!parse_midi(ref::hex("FFFFFFFF7F 903C40")));        // 5-byte quantity
  CHECK(!parse_midi(ref::hex("81")));                       // quantity cut short
  return EVAL_DONE();
}
