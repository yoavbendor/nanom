#pragma once
#include <nanom/checksum.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

struct png_chunk {
  std::string type;
  std::vector<std::byte> data;
};

inline std::vector<std::byte> write_png(const std::vector<png_chunk>& chunks) {
  std::vector<std::byte> out;
  auto put32 = [&](std::uint32_t v) {
    for (int s = 24; s >= 0; s -= 8) out.push_back(static_cast<std::byte>((v >> s) & 0xFF));
  };
  for (unsigned char b : {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}) out.push_back(static_cast<std::byte>(b));
  for (const auto& c : chunks) {
    put32(static_cast<std::uint32_t>(c.data.size()));
    nanom::crc32 crc;
    crc.update(std::string_view(c.type));
    crc.update(std::span<const std::byte>(c.data.data(), c.data.size()));
    for (char ch : c.type) out.push_back(static_cast<std::byte>(ch));
    out.insert(out.end(), c.data.begin(), c.data.end());
    put32(static_cast<std::uint32_t>(crc.value()));
  }
  return out;
}
