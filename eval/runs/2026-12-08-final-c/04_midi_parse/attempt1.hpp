#pragma once
#include <nanom/nanom.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace nm = nanom;

struct midi_event { std::uint32_t delta; std::array<std::uint8_t, 3> msg; };

inline std::optional<std::vector<midi_event>> parse_midi(std::span<const std::byte> track) {
  nm::input in = nm::from(track);
  std::vector<midi_event> out;
  auto delta_p = nm::vlq<std::uint32_t>(4);
  auto msg_p = nm::take(3);
  while (in.size() > 0) {
    auto d = delta_p(in);
    if (!d) return std::nullopt;
    auto m = msg_p(d->rest);
    if (!m) return std::nullopt;
    midi_event e{d->value, {m->value[0], m->value[1], m->value[2]}};
    out.push_back(e);
    in = m->rest;
  }
  return out;
}
