// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft): PNG chunks, each guarded by a CRC-32.
//   parse: the signature, then [length][type][data][crc] chunks to the end; a wrong CRC is a parse
//          error pointing at the chunk. The IHDR chunk's data is read as a described struct.
//   craft: the same chunk list written back (the CRC computed while writing), and a new image
//          made from scratch with put_struct.
// Checked against a PNG written by Python's zlib + struct: parse -> craft gives the same bytes.
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <string>

#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;

struct chunk { std::string type; std::vector<std::byte> data; };

struct ihdr {                             // the image header, the first chunk's data
  nm::be<std::uint32_t> width, height;
  std::uint8_t bit_depth, color_type, compression, filter, interlace;
};
NANOM_DESCRIBE(ihdr, width, height, bit_depth, color_type, compression, filter, interlace);

std::span<const std::byte> as_span(nm::bytes b) {
  return {reinterpret_cast<const std::byte*>(b.data()), b.size()};
}

// [length] then [type + data] (what the CRC covers) then [crc]
auto png_chunk = nm::flat_map(nm::be_u32, [](std::uint32_t len) {
  auto covered_then_crc = nm::pair(nm::take(4 + std::size_t(len)), nm::be_u32);
  auto crc_ok = [](const auto& p) { return nm::crc32::compute(as_span(p.first)) == p.second; };
  // cut: once the length is read, a bad CRC is an error, not "no more chunks" for many0
  return nm::map(nm::cut(nm::context("chunk CRC", nm::verify(covered_then_crc, crc_ok))), [](const auto& p) {
    auto td = as_span(p.first);
    return chunk{std::string(nm::as_str(p.first).substr(0, 4)), {td.begin() + 4, td.end()}};
  });
});
auto png_file = nm::preceded(nm::tag("\x89PNG\r\n\x1a\n"), nm::all_consuming(nm::many0(png_chunk)));

auto write_png(const std::vector<chunk>& chunks) {
  return nc::to_vector(nc::put_lit("\x89PNG\r\n\x1a\n") + nc::each(chunks, [](const chunk& c) {
    auto crc = nm::crc32{}.update(c.type).update(std::span(c.data)).value();
    return nc::put_be32(c.data.size()) + nc::put_lit(c.type) + nc::put_bytes(c.data) + nc::put_be32(crc);
  }));
}

int main() {
  // Python: struct.pack(">I", len) + type + data + struct.pack(">I", zlib.crc32(type + data)) per
  // chunk; a 1x1 RGB image, IDAT = zlib.compress(b"\x00\xff\x00\x00") (one red pixel)
  const auto golden = unhex("89504e470d0a1a0a 0000000d 4948445200000001000000010802000000 907753de"
                            "0000000c 49444154789c63f8cfc0000003010100 c9fe92ef 00000000 49454e44 ae426082");
  auto r = png_file(nm::from(golden));
  EXPECT(r && r->value.size() == 3 && r->value[0].type == "IHDR" && r->value[2].type == "IEND");
  auto hdr = nm::strct<ihdr>()(nm::from(r->value[0].data));
  EXPECT(hdr && hdr->value.width == 1u && hdr->value.height == 1u && hdr->value.color_type == 2);

  auto again = write_png(r->value);                       // parse -> craft: the same bytes
  EXPECT(again && same_bytes(*again, golden));

  // craft a new 2x3 header from a struct, keep the other chunks, and read it back
  auto big = nc::to_vector(nc::put_struct(ihdr{2, 3, 8, 2, 0, 0, 0}));
  std::vector<chunk> chunks = r->value;
  chunks[0].data = *big;
  auto file = write_png(chunks);
  auto back = png_file(nm::from(*file));
  EXPECT(back && nm::strct<ihdr>()(nm::from(back->value[0].data))->value.height == 3u);

  auto bad = golden;                                      // one flipped bit in the pixel data
  bad[45] ^= std::byte{1};
  auto in = nm::from(bad);
  auto err = png_file(in);
  EXPECT(!err);
  std::printf("%s", err.error().render(in).c_str());     // names "chunk CRC" and the offset
  std::puts("png OK");
  return 0;
}
