#pragma once
#include <nanom/nanom.hpp>
#include <nanom/checksum.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

struct png_chunk {
  std::string type;
  std::vector<std::byte> data;
};

namespace png_detail {
namespace nm = nanom;

inline std::span<const std::byte> as_span(nm::bytes b) { return {b.data(), b.size()}; }

inline std::optional<std::vector<png_chunk>> parse(std::span<const std::byte> file) {
  static constexpr std::string_view sig{"\x89PNG\r\n\x1a\n", 8};
  auto chunk = nm::flat_map(nm::be_u32, [](std::uint32_t n) {
    auto body = nm::verify(nm::seq(nm::take(4), nm::take(n), nm::be_u32), [](const auto& t) {
      auto& [type, data, crc] = t;
      return crc == nm::crc32{}.update(as_span(type)).update(as_span(data)).value();
    });
    return nm::map(body, [](const auto& t) {
      const auto& d = std::get<1>(t);
      return png_chunk{std::string(nm::as_str(std::get<0>(t))),
                       std::vector<std::byte>(d.data(), d.data() + d.size())};
    });
  });
  auto parser = nm::all_consuming(nm::preceded(nm::tag(sig), nm::many0(chunk)));
  nm::input in = nm::from(file);
  auto r = parser(in);
  if (!r) return std::nullopt;
  return std::vector<png_chunk>(std::move(r->value));
}
}  // namespace png_detail

inline std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file) {
  return png_detail::parse(file);
}
