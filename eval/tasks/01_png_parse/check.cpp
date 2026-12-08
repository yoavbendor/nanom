#include "solution.hpp"
#include "../../check.hpp"
#include <string>

static void put32(std::vector<std::byte>& v, std::uint32_t x) {
  for (int s = 24; s >= 0; s -= 8) v.push_back(std::byte(x >> s));
}
static void chunk(std::vector<std::byte>& f, std::string_view type, std::vector<std::byte> data) {
  put32(f, std::uint32_t(data.size()));
  auto td = ref::bytes(type);
  td.insert(td.end(), data.begin(), data.end());
  f.insert(f.end(), td.begin(), td.end());
  put32(f, ref::crc32(td));
}
int main() {
  std::vector<std::byte> f = ref::hex("89504E470D0A1A0A");
  chunk(f, "IHDR", ref::hex("00000001 00000001 08 02 00 00 00"));
  chunk(f, "IDAT", ref::hex("789C63"));
  chunk(f, "IEND", {});
  auto r = parse_png(f);
  CHECK(r && r->size() == 3);
  CHECK(r && (*r)[0].type == "IHDR" && (*r)[0].data.size() == 13);
  CHECK(r && (*r)[1].type == "IDAT" && (*r)[1].data == ref::hex("789C63"));
  CHECK(r && (*r)[2].type == "IEND" && (*r)[2].data.empty());

  auto bad_sig = f; bad_sig[1] = std::byte{'Q'};
  CHECK(!parse_png(bad_sig));
  auto bad_crc = f; bad_crc[8 + 4 + 4 + 2] ^= std::byte{1};   // one IHDR data byte
  CHECK(!parse_png(bad_crc));
  auto truncated = f; truncated.pop_back();
  CHECK(!parse_png(truncated));
  CHECK(!parse_png(ref::hex("89504E47")));
  auto only_sig = ref::hex("89504E470D0A1A0A");
  auto empty = parse_png(only_sig);
  CHECK(empty && empty->empty());
  return EVAL_DONE();
}
