#pragma once

// PNG chunk writer built on nanom's crafting layer (nanom::craft) and its CRC-32
// (nanom::crc32, the zlib/PNG/Ethernet CRC-32, check value 0xCBF43926).

#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct png_chunk {
  std::string type;
  std::vector<std::byte> data;
};

namespace png_detail {

// One chunk as a crafter: length (be32, size of data), type (4 ASCII bytes), data, then the
// CRC-32 (be32) of type + data. The CRC does not cover the length field.
inline auto craft_chunk(const png_chunk& c) {
  const auto data = std::span<const std::byte>(c.data);
  const std::uint32_t crc = nanom::crc32{}.update(std::string_view(c.type)).update(data).value();
  return nanom::craft::put_be32(static_cast<std::uint32_t>(data.size())) +
         nanom::craft::put_lit(c.type) + nanom::craft::put_bytes(data) +
         nanom::craft::put_be32(crc);
}

// Execute a crafter and append its bytes to `out`. The vector sink cannot refuse a write,
// so the expected result is always a value here.
template <class Crafter>
void append_crafted(std::vector<std::byte>& out, const Crafter& crafter) {
  auto bytes = nanom::craft::to_vector(crafter);
  if (bytes) out.insert(out.end(), bytes->begin(), bytes->end());
}

}  // namespace png_detail

// The 8-byte PNG signature 89 50 4E 47 0D 0A 1A 0A, then every chunk in order.
inline std::vector<std::byte> write_png(const std::vector<png_chunk>& chunks) {
  constexpr std::string_view signature{"\x89PNG\r\n\x1a\n", 8};
  std::vector<std::byte> out;
  png_detail::append_crafted(out, nanom::craft::put_lit(signature));
  for (const auto& c : chunks) png_detail::append_crafted(out, png_detail::craft_chunk(c));
  return out;
}
