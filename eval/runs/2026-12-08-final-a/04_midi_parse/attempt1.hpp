#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <nanom/nanom.hpp>

struct midi_event {
  std::uint32_t delta;
  std::array<std::uint8_t, 3> msg;
};

inline std::optional<std::vector<midi_event>> parse_midi(std::span<const std::byte> track) {
  namespace nm = nanom;
  auto event = nm::map(nm::pair(nm::vlq<std::uint32_t>(4), nm::take(3)), [](auto&& p) {
    midi_event e{p.first, {}};
    for (std::size_t i = 0; i < 3; ++i) e.msg[i] = p.second[i];
    return e;
  });
  auto parser = nm::all_consuming(nm::many0(event));
  nm::input in = nm::from(track);
  auto r = parser(in);
  if (!r) return std::nullopt;
  return std::move(r->value);
}
