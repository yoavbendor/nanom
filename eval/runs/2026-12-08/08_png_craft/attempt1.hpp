#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
#include <nanom/craft.hpp>
#include <nanom/checksum.hpp>

struct png_chunk { std::string type; std::vector<std::byte> data; };

inline std::vector<std::byte> write_png(const std::vector<png_chunk>& chunks) {
  namespace nc = nanom::craft;
  static constexpr std::uint8_t sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
  auto chunk = [](const png_chunk& c) {
    nanom::crc32 crc;
    crc.update(std::string_view(c.type)).update(std::span<const std::byte>(c.data));
    return nc::put_be32(static_cast<std::uint32_t>(c.data.size())) +
           nc::put_lit(c.type) +
           nc::put_bytes(std::span<const std::byte>(c.data)) +
           nc::put_be32(static_cast<std::uint32_t>(crc.value()));
  };
  auto all = nc::put_bytes(std::span<const std::uint8_t>(sig, 8)) + nc::each(chunks, chunk);
  auto out = nc::to_vector(all);
  if (!out) throw std::runtime_error("write_png failed");
  return *out;
}
