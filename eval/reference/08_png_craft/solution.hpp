#pragma once
#include <nanom/craft.hpp>
#include <nanom/checksum.hpp>
#include <string>
#include <vector>
namespace nm = nanom;
namespace nc = nanom::craft;

struct png_chunk { std::string type; std::vector<std::byte> data; };

inline std::vector<std::byte> write_png(const std::vector<png_chunk>& chunks) {
  auto file = nc::put_lit("\x89PNG\r\n\x1a\n") + nc::each(chunks, [](const png_chunk& c) {
    return nc::put_be32(std::uint32_t(c.data.size())) +
           ((nc::put_lit(c.type) + nc::put_bytes(c.data)) | nc::with_crc<nm::crc32>(nc::put_be32));
  });
  return *nc::to_vector(file);
}
