#pragma once
#include <nanom/nanom.hpp>
#include <array>
#include <optional>
#include <vector>
namespace nm = nanom;

struct midi_event { std::uint32_t delta; std::array<std::uint8_t, 3> msg; };

inline std::optional<std::vector<midi_event>> parse_midi(std::span<const std::byte> track) {
  // up to 3 bytes with the high bit set, then one without: big-endian 7-bit groups (not LEB128)
  auto vlq = nm::map(
      nm::recognize(nm::pair(nm::take_while_m_n(0, 3, [](std::uint8_t b) { return (b & 0x80) != 0; }),
                             nm::verify(nm::u8, [](std::uint8_t b) { return (b & 0x80) == 0; }))),
      [](nm::bytes b) {
        std::uint32_t v = 0;
        for (std::size_t i = 0; i < b.size(); ++i) v = (v << 7) | (b[i] & 0x7Fu);
        return v;
      });
  auto event = nm::map(nm::pair(vlq, nm::seq(nm::u8, nm::u8, nm::u8)), [](auto p) {
    auto [a, b, c] = p.second;
    return midi_event{p.first, {a, b, c}};
  });
  auto r = nm::all_consuming(nm::many0(event))(nm::from(track));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
