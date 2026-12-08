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
  std::vector<midi_event> out;
  nm::input in = nm::from(track);
  const auto delta_p = nm::vlq<std::uint32_t>(4);
  const auto msg_p = nm::take(3);
  while (!in.empty()) {
    auto d = delta_p(in);
    if (!d) return std::nullopt;
    auto m = msg_p(d->rest);
    if (!m) return std::nullopt;
    midi_event ev{d->value, {}};
    for (std::size_t i = 0; i < 3; ++i) ev.msg[i] = m->value[i];
    out.push_back(ev);
    in = m->rest;
  }
  return out;
}
