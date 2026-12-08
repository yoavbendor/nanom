#pragma once
#include <nanom/nanom.hpp>
#include <nanom/checksum.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

struct png_chunk {
  std::string type;
  std::vector<std::byte> data;
};

inline std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file) {
  namespace nm = nanom;
  constexpr std::uint8_t sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};

  nm::input in = nm::from(file);
  auto s = nm::take(8)(in);
  if (!s) return std::nullopt;
  for (std::size_t i = 0; i < 8; ++i)
    if (std::to_integer<std::uint8_t>(s->value[i]) != sig[i]) return std::nullopt;
  in = s->rest;

  std::vector<png_chunk> out;
  while (!in.empty()) {
    auto len = nm::be_u32(in);
    if (!len) return std::nullopt;
    auto type = nm::take(4)(len->rest);
    if (!type) return std::nullopt;
    auto data = nm::take(static_cast<std::size_t>(len->value))(type->rest);
    if (!data) return std::nullopt;
    auto crc = nm::be_u32(data->rest);
    if (!crc) return std::nullopt;

    nm::crc32 c;
    c.update(std::span<const std::byte>(type->value.data(), type->value.size()));
    c.update(std::span<const std::byte>(data->value.data(), data->value.size()));
    if (c.value() != crc->value) return std::nullopt;

    png_chunk ch;
    ch.type = std::string(nm::as_str(type->value));
    ch.data.assign(data->value.data(), data->value.data() + data->value.size());
    out.push_back(std::move(ch));
    in = crc->rest;
  }
  return out;
}
