#include "solution.hpp"
#include "../../check.hpp"

int main() {
  CHECK(write_png({}) == ref::hex("89504E470D0A1A0A"));
  // IEND has a well-known encoding: 00000000 49454E44 AE426082
  CHECK(write_png({{"IEND", {}}}) == ref::hex("89504E470D0A1A0A 00000000 49454E44 AE426082"));
  auto f = write_png({{"tEXt", ref::bytes(std::string_view("k\0v", 3))}, {"IEND", {}}});
  CHECK(f.size() == 8 + (12 + 3) + 12);
  if (f.size() == 35) {
    CHECK(f[11] == std::byte{3} && f[12] == std::byte{'t'} && f[15] == std::byte{'t'});
    std::vector<std::byte> td(f.begin() + 12, f.begin() + 19);
    const std::uint32_t crc = ref::crc32(td);
    CHECK(f[19] == std::byte(crc >> 24) && f[22] == std::byte(crc));
  }
  return EVAL_DONE();
}
