#include "solution.hpp"
#include "../../check.hpp"

int main() {
  auto q = ref::hex("BEEF 0100 0002 0000 0000 0000"
                    "03777777 076578616D706C65 03636F6D 00 0001 0001"
                    "00 0002 0001"
                    "DEADBEEF");                          // trailing bytes are ignored
  auto r = parse_dns(q);
  CHECK(r && r->id == 0xBEEF && r->flags == 0x0100);
  CHECK(r && r->questions.size() == 2);
  CHECK(r && r->questions[0].name == "www.example.com");
  CHECK(r && r->questions[0].qtype == 1 && r->questions[0].qclass == 1);
  CHECK(r && r->questions[1].name.empty() && r->questions[1].qtype == 2);

  auto one = ref::hex("0001 0000 0001 0000 0000 0000 02 6869 00 001C 0001");
  auto r1 = parse_dns(one);
  CHECK(r1 && r1->questions.size() == 1 && r1->questions[0].name == "hi" && r1->questions[0].qtype == 28);

  CHECK(!parse_dns(ref::hex("0001 0000 0001")));                                  // short header
  CHECK(!parse_dns(ref::hex("0001 0000 0001 0000 0000 0000 02 6869")));          // name not ended
  CHECK(!parse_dns(ref::hex("0001 0000 0001 0000 0000 0000 02 6869 00 00")));    // qtype cut
  CHECK(!parse_dns(ref::hex("0001 0000 0001 0000 0000 0000 C00C 0001 0001")));   // pointer
  CHECK(!parse_dns(ref::hex("0001 0000 0002 0000 0000 0000 00 0001 0001")));     // 2nd missing
  return EVAL_DONE();
}
