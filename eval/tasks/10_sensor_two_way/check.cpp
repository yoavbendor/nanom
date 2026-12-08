#include "solution.hpp"
#include "../../check.hpp"

static std::vector<std::byte> with_crc(std::vector<std::byte> v) {
  auto c = ref::crc16_modbus(std::span(v).subspan(2));
  v.push_back(std::byte(c)); v.push_back(std::byte(c >> 8));
  return v;
}
int main() {
  const auto a = with_crc(ref::hex("AA55 07 01 00010203 02 FFFE 0100"));
  const auto b = with_crc(ref::hex("AA55 09 00 00"));
  CHECK(encode_sensor({7, 0x00010203u, {-2, 256}}) == a);
  CHECK(encode_sensor({9, std::nullopt, {}}) == b);

  auto da = decode_sensor(a);
  CHECK(da && da->node == 7 && da->timestamp == 0x00010203u);
  CHECK(da && da->samples == (std::vector<std::int16_t>{-2, 256}));
  auto db = decode_sensor(b);
  CHECK(db && db->node == 9 && !db->timestamp && db->samples.empty());

  auto bad_crc = a; bad_crc.back() ^= std::byte{1};
  CHECK(!decode_sensor(bad_crc));
  auto bad_sync = a; bad_sync[0] = std::byte{0};
  CHECK(!decode_sensor(bad_sync));
  CHECK(!decode_sensor(std::span(a).first(a.size() - 1)));
  auto trailing = a; trailing.push_back(std::byte{0});
  CHECK(!decode_sensor(trailing));

  sensor_frame big{1, 42u, {}};
  for (int i = 0; i < 255; ++i) big.samples.push_back(std::int16_t(i * 100 - 12000));
  auto rt = decode_sensor(encode_sensor(big));
  CHECK(rt && rt->samples == big.samples && rt->timestamp == 42u);
  return EVAL_DONE();
}
