#pragma once

#include <nanom/checksum.hpp>
#include <nanom/nanom.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nm = nanom;

struct png_chunk {
  std::string type;
  std::vector<std::byte> data;
};

namespace detail_png {

inline constexpr std::string_view png_signature{"\x89PNG\r\n\x1a\n", 8};

inline std::span<const std::byte> as_span(nm::bytes b) { return {b.data(), b.size()}; }

// One chunk: length(be32) type(4) data(length) crc32(be32), the CRC over type and data.
inline auto chunk_parser() {
  return nm::flat_map(nm::be_u32, [](std::uint32_t n) {
    auto body = nm::verify(nm::seq(nm::take(4), nm::take(n), nm::be_u32), [](const auto& t) {
      const auto& [type, data, crc] = t;
      return crc == nm::crc32{}.update(as_span(type)).update(as_span(data)).value();
    });
    return nm::map(body, [](const auto& t) {
      const auto& [type, data, crc] = t;
      (void)crc;
      return png_chunk{std::string(nm::as_str(type)), std::vector<std::byte>(data.begin(), data.end())};
    });
  });
}

// The signature, then chunks until the end of the input. all_consuming makes a truncated
// trailing chunk an error rather than a silent stop.
inline auto file_parser() {
  return nm::all_consuming(nm::preceded(nm::tag(png_signature), nm::many0(chunk_parser())));
}

}  // namespace detail_png

// A PNG file is the 8-byte signature followed by chunks until the end of the file. Returns
// std::nullopt if the signature is wrong, a chunk is truncated or a CRC does not match.
inline std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file) {
  auto r = detail_png::file_parser()(nm::from(file));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
