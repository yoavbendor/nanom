#pragma once
// PNG chunk reader: 8-byte signature, then length(be32) type(4) data crc32(be32) chunks to the end.
// Built from nanom's chunk-stream recipe (docs/RECIPES.md, "Chunk stream").

#include <nanom/checksum.hpp>
#include <nanom/nanom.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace nm = nanom;

struct png_chunk {
  std::string type;
  std::vector<std::byte> data;
};

namespace png_detail {

inline constexpr std::string_view png_sig{"\x89PNG\r\n\x1a\n", 8};

// length(be32), then type(4) data(length) crc32(be32); the CRC covers type and data.
// flat_map reads the length and builds the rest of the chunk's parser from it; verify
// rejects a CRC mismatch, and a truncated chunk fails in take / be_u32.
inline auto chunk_parser() {
  return nm::flat_map(nm::be_u32, [](std::uint32_t n) {
    auto body = nm::verify(nm::seq(nm::take(4), nm::take(n), nm::be_u32), [](const auto& t) {
      auto& [type, data, crc] = t;
      return crc == nm::crc32{}.update(type).update(data).value();
    });
    return nm::map(body, [](const auto& t) {
      const auto& type = std::get<0>(t);
      const auto& data = std::get<1>(t);
      return png_chunk{std::string(nm::as_str(type)),
                       std::vector<std::byte>(data.begin(), data.end())};
    });
  });
}

}  // namespace png_detail

// Returns std::nullopt if the signature is wrong, a chunk is truncated, or a CRC does not match.
// all_consuming rejects trailing bytes that do not form a whole chunk.
inline std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file) {
  auto parser = nm::all_consuming(
      nm::preceded(nm::tag(png_detail::png_sig), nm::many0(png_detail::chunk_parser())));
  auto r = parser(nm::from(file));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
