#pragma once
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <cstddef>
#include <span>
#include <string>
#include <vector>

struct png_chunk { std::string type; std::vector<std::byte> data; };

inline std::vector<std::byte> write_png(const std::vector<png_chunk>& chunks) {
  namespace nc = nanom::craft;
  auto out = nc::to_vector(nc::put_lit("\x89PNG\r\n\x1a\n") + nc::each(chunks, [](const png_chunk& c) {
    auto crc = nanom::crc32{}.update(c.type).update(std::span(c.data)).value();
    return nc::put_be32(c.data.size()) + nc::put_lit(c.type) + nc::put_bytes(c.data) + nc::put_be32(crc);
  }));
  return *out;
}
