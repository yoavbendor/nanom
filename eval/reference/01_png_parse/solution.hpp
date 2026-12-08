#pragma once
#include <nanom/nanom.hpp>
#include <nanom/checksum.hpp>
#include <optional>
#include <string>
#include <vector>
namespace nm = nanom;

struct png_chunk { std::string type; std::vector<std::byte> data; };

inline std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file) {
  // length, then CRC-checked (type + data), then the CRC itself
  auto chunk = nm::flat_map(nm::be_u32, [](std::uint32_t len) {
    return nm::map_res(nm::pair(nm::recognize(nm::pair(nm::take(4), nm::take(len))), nm::be_u32),
                       [](const auto& p) -> std::optional<png_chunk> {
                         std::span<const std::byte> td(p.first.data(), p.first.size());
                         if (nm::crc32::compute(td) != p.second) return std::nullopt;
                         return png_chunk{std::string(nm::as_str(p.first.subspan(0, 4))),
                                          {td.begin() + 4, td.end()}};
                       });
  });
  auto png = nm::preceded(nm::tag("\x89PNG\r\n\x1a\n"), nm::all_consuming(nm::many0(chunk)));
  auto r = png(nm::from(file));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
