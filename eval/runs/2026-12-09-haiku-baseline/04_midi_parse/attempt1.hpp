#pragma once
// Parse the body of a simplified MIDI track: repeated (delta-time, 3-byte message) pairs.
// Built on nanom's parser-only layer: nanom::vlq<> reads the big-endian base-128 delta-time
// (1 to 4 bytes), nanom::take(3) reads the message, and nanom::input carries the cursor.

#include <nanom/nom.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

struct midi_event { std::uint32_t delta; std::array<std::uint8_t, 3> msg; };

// A simplified MIDI track body: repeated (delta-time, 3-byte message) until the end of the input.
// delta-time is a MIDI variable-length quantity: 1 to 4 bytes, big-endian groups of 7 bits, the high
// bit set on every byte except the last (00 -> 0, 81 00 -> 128, FF FF FF 7F -> 0x0FFFFFFF).
// Return std::nullopt if the input does not split exactly into such events or a quantity is longer
// than 4 bytes.
//
// Note: nanom::many0 is not used here on purpose. At the end of input, vlq reports "incomplete"
// rather than "no match", and many0 only stops on a plain error, so a loop that runs until the
// input is empty is clearer and avoids that edge case.
inline std::optional<std::vector<midi_event>> parse_midi(std::span<const std::byte> track) {
  const auto delta_p = nanom::vlq<std::uint32_t>(4);   // at most 4 bytes, 28 significant bits
  const auto msg_p   = nanom::take(3);                 // exactly 3 bytes, zero-copy

  std::vector<midi_event> events;
  nanom::input in = nanom::from(track);
  while (!in.empty()) {
    auto d = delta_p(in);
    if (!d) return std::nullopt;

    auto m = msg_p(d->rest);
    if (!m) return std::nullopt;

    midi_event ev{d->value, {}};
    const std::byte* p = m->value.data();
    for (std::size_t i = 0; i < ev.msg.size(); ++i)
      ev.msg[i] = static_cast<std::uint8_t>(p[i]);
    events.push_back(ev);

    in = m->rest;
  }
  return events;
}
