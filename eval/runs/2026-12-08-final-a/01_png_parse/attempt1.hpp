#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <nanom/checksum.hpp>

struct png_chunk { std::string type; std::vector<std::byte> data; };

inline std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file) {
  static constexpr unsigned char sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
  if (file.size() < 8) return std::nullopt;
  for (std::size_t i = 0; i < 8; ++i)
    if (std::to_integer<unsigned char>(file[i]) != sig[i]) return std::nullopt;

  auto be32 = [&](std::size_t pos) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) v = (v << 8) | std::to_integer<std::uint32_t>(file[pos + i]);
    return v;
  };

  std::vector<png_chunk> out;
  std::size_t pos = 8;
  while (pos < file.size()) {
    if (file.size() - pos < 12) return std::nullopt;  // length + type + crc
    const std::size_t len = be32(pos);
    if (len > file.size() - pos - 12) return std::nullopt;
    auto type_and_data = file.subspan(pos + 4, 4 + len);
    const std::uint32_t want = be32(pos + 8 + len);
    if (nanom::crc32::compute(type_and_data) != want) return std::nullopt;
    png_chunk c;
    c.type.reserve(4);
    for (std::size_t i = 0; i < 4; ++i) c.type.push_back(static_cast<char>(std::to_integer<unsigned char>(file[pos + 4 + i])));
    c.data.assign(file.begin() + static_cast<std::ptrdiff_t>(pos + 8),
                  file.begin() + static_cast<std::ptrdiff_t>(pos + 8 + len));
    out.push_back(std::move(c));
    pos += 12 + len;
  }
  return out;
}
