#pragma once

#include <nanom/nom.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <tuple>
#include <vector>

struct midi_event { std::uint32_t delta; std::array<std::uint8_t, 3> msg; };

// A simplified MIDI track body: repeated (delta-time, 3-byte message) until the end of the input.
// delta-time is a MIDI variable-length quantity: 1 to 4 bytes, big-endian groups of 7 bits, the high
// bit set on every byte except the last (00 -> 0, 81 00 -> 128, FF FF FF 7F -> 0x0FFFFFFF).
// Return std::nullopt if the input does not split exactly into such events or a quantity is longer
// than 4 bytes.
std::optional<std::vector<midi_event>> parse_midi(std::span<const std::byte> track) {
  namespace nm = nanom;

  // One event: a VLQ delta (at most 4 bytes, most significant group first) then exactly 3 message bytes.
  // nm::vlq<U>(max_bytes) rejects a fifth continuation byte; nm::take(3) fails on a short tail.
  const auto event = nm::map(
      nm::seq(nm::vlq<std::uint32_t>(4), nm::take(3)),
      [](auto&& t) {
        midi_event e{std::get<0>(t), {}};
        const std::byte* p = std::get<1>(t).data();
        for (std::size_t i = 0; i < e.msg.size(); ++i) e.msg[i] = std::to_integer<std::uint8_t>(p[i]);
        return e;
      });

  // try_parse runs many0(event) and then requires the whole input to be consumed (all_consuming),
  // so a trailing partial event or a bad quantity makes the whole parse fail -> std::nullopt.
  return nm::try_parse(nm::many0(event), track);
}
