#pragma once
#include <nanom/nanom.hpp>
#include <nanom/checksum.hpp>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct png_chunk { std::string type; std::vector<std::byte> data; };

namespace png_detail {
namespace nm = nanom;

inline std::span<const std::byte> as_span(nm::bytes b) { return {b.data(), b.size()}; }

inline auto chunk_parser() {
  return nm::flat_map(nm::be_u32, [](std::uint32_t n) {
    auto body = nm::verify(nm::seq(nm::take(4), nm::take(n), nm::be_u32), [](const auto& t) {
      auto& [type, data, crc] = t;
      return crc == nm::crc32{}.update(as_span(type)).update(as_span(data)).value();
    });
    return nm::map(body, [](const auto& t) {
      const auto& type = std::get<0>(t);
      const auto& data = std::get<1>(t);
      return png_chunk{std::string(nm::as_str(type)),
                       std::vector<std::byte>(data.data(), data.data() + data.size())};
    });
  });
}
}  // namespace png_detail

inline std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file) {
  namespace nm = nanom;
  static constexpr std::string_view sig{"\x89PNG\r\n\x1a\n", 8};
  auto parser = nm::all_consuming(nm::preceded(nm::tag(sig), nm::many0(png_detail::chunk_parser())));
  nm::input in = nm::from(file);
  auto r = parser(in);
  if (!r) return std::nullopt;
  return std::vector<png_chunk>(r->value.begin(), r->value.end());
}
