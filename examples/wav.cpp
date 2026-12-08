// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft): a WAV file, i.e. RIFF chunks around a format header and samples.
//   parse: "RIFF" [size] "WAVE", then [id][size][data][pad to even] chunks; the "fmt " chunk is a
//          little-endian described struct, the "data" chunk is many0(le_i16).
//   craft: the chunk sizes are written by prefixed_with; byte_rate and block_align are computed
//          fields, so a header can never contradict itself (verify_computed checks a read one).
// Checked against a file written by Python's wave module: parse -> craft gives the same bytes.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;

struct wav_fmt {
  nm::le<std::uint16_t> format, channels;  // 1 = PCM
  nm::le<std::uint32_t> sample_rate, byte_rate;
  nm::le<std::uint16_t> block_align, bits;
};
NANOM_DESCRIBE(wav_fmt, format, channels, sample_rate, byte_rate, block_align, bits);

template <> struct nm::computed<wav_fmt> {   // derived fields, filled in when writing
  static constexpr auto fields = std::tuple{
      nm::calc<"block_align">([](const wav_fmt& f) { return f.channels * f.bits / 8; }),
      nm::calc<"byte_rate">([](const wav_fmt& f) { return f.sample_rate * f.block_align; })};
};

struct riff_chunk { std::string_view id; nm::bytes data; };

auto chunk = nm::flat_map(nm::pair(nm::take(4), nm::le_u32), [](const auto& p) {
  return nm::map(nm::terminated(nm::take(p.second), nm::cond(p.second % 2 == 1, nm::u8)),  // pad byte
                 [id = nm::as_str(p.first)](nm::bytes data) { return riff_chunk{id, data}; });
});
auto wav_file = nm::preceded(nm::seq(nm::tag("RIFF"), nm::le_u32, nm::tag("WAVE")),
                             nm::all_consuming(nm::many0(chunk)));

auto write_chunk(std::string_view id, auto body) {
  // the size excludes the pad byte that keeps chunks at even offsets
  return (nc::put_lit(id) + (std::move(body) | nc::prefixed_with(nc::put_le32))) | nc::padded_to(2);
}
auto write_wav(const wav_fmt& fmt, const std::vector<std::int16_t>& samples) {
  auto pcm = nc::each(samples, [](std::int16_t s) { return nc::put_le16(s); });  // negative: two's complement
  auto body = nc::put_lit("WAVE") + write_chunk("fmt ", nc::put_struct(fmt)) + write_chunk("data", pcm);
  return nc::to_vector(nc::put_lit("RIFF") + (body | nc::prefixed_with(nc::put_le32)));
}

int main() {
  // Python: wave.open(f, "wb"): 1 channel, 2-byte samples, 8000 Hz; writeframes(<h 0, 1000, -1000, 32767)
  const auto golden = unhex("524946462c00000057415645 666d74201000000001000100401f0000803e000002001000"
                            "6461746108000000 0000e80318fcff7f");
  auto r = wav_file(nm::from(golden));
  EXPECT(r && r->value.size() == 2 && r->value[0].id == "fmt " && r->value[1].id == "data");
  auto fmt = nm::strct<wav_fmt>()(nm::from(r->value[0].data));
  EXPECT(fmt && fmt->value.sample_rate == 8000u && fmt->value.byte_rate == 16000u);
  EXPECT(nm::verify_computed<wav_fmt>(std::span(golden).subspan(20, 16)));   // byte_rate etc. agree
  auto samples = nm::all_consuming(nm::many0(nm::le_i16))(nm::from(r->value[1].data));
  EXPECT(samples && samples->value == (std::vector<std::int16_t>{0, 1000, -1000, 32767}));

  // craft from the parsed values: the same file. byte_rate / block_align are recomputed (left at 0).
  auto again = write_wav(wav_fmt{1, 1, 8000, 0, 0, 16}, samples->value);
  EXPECT(again && same_bytes(*again, golden));

  // a stereo variant reads back with consistent derived fields
  auto stereo = write_wav(wav_fmt{1, 2, 44100, 0, 0, 16}, {1, -1, 2, -2});
  auto back = wav_file(nm::from(*stereo));
  EXPECT(back && nm::strct<wav_fmt>()(nm::from(back->value[0].data))->value.byte_rate == 176400u);

  auto odd = nc::to_vector(write_chunk("note", nc::put_lit("abc")));   // 3 bytes + 1 pad byte
  auto note = nm::all_consuming(chunk)(nm::from(*odd));
  EXPECT(odd->size() == 12 && note && nm::as_str(note->value.data) == "abc");
  std::puts("wav OK");
  return 0;
}
