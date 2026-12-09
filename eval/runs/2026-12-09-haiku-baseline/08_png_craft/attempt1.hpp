#pragma once

#include <nanom/checksum.hpp>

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

// Append a 32-bit unsigned value in big-endian byte order.
inline void append_u32_be(std::vector<std::byte>& out, std::uint32_t v) {
  out.push_back(static_cast<std::byte>((v >> 24) & 0xFFu));
  out.push_back(static_cast<std::byte>((v >> 16) & 0xFFu));
  out.push_back(static_cast<std::byte>((v >> 8) & 0xFFu));
  out.push_back(static_cast<std::byte>(v & 0xFFu));
}

}  // namespace png_detail

// Write the 8-byte PNG signature 89 50 4E 47 0D 0A 1A 0A, then every chunk as: length (u32
// big-endian, the size of data), type (4 ASCII bytes), data, CRC (u32 big-endian): the CRC-32 (as
// used by zlib/PNG) of type + data.
inline std::vector<std::byte> write_png(const std::vector<png_chunk>& chunks) {
  static constexpr std::byte kSignature[8] = {
      std::byte{0x89}, std::byte{0x50}, std::byte{0x4E}, std::byte{0x47},
      std::byte{0x0D}, std::byte{0x0A}, std::byte{0x1A}, std::byte{0x0A}};

  std::vector<std::byte> out(kSignature, kSignature + 8);

  for (const png_chunk& chunk : chunks) {
    // Length field: size of data only, big-endian.
    png_detail::append_u32_be(out, static_cast<std::uint32_t>(chunk.data.size()));

    // Type: four ASCII bytes.
    for (char c : chunk.type) {
      out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }

    // Data.
    out.insert(out.end(), chunk.data.begin(), chunk.data.end());

    // CRC-32 over type + data (nanom's crc32 is the IEEE/zlib CRC: poly 0x04C11DB7, reflected).
    nanom::crc32 crc;
    crc.update(std::string_view(chunk.type));
    crc.update(std::span<const std::byte>(chunk.data));
    png_detail::append_u32_be(out, crc.value());
  }

  return out;
}
