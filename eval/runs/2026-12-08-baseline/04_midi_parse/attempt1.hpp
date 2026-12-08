#pragma once
#include <nanom/nanom.hpp>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

struct midi_event { std::uint32_t delta; std::array<std::uint8_t, 3> msg; };

namespace midi_detail {
namespace nm = nanom;

// MIDI variable-length quantity: 1..4 bytes, 7 bits each, big-endian, high bit = continue.
inline nm::result<std::uint32_t> vlq(nm::input in) {
  std::uint32_t v = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    if (i >= in.size()) return nm::make_err(in, "variable-length quantity");
    const std::uint8_t b = in[i];
    v = (v << 7) | (b & 0x7fu);
    if (!(b & 0x80u)) return nm::done{v, in.advance(i + 1)};
  }
  return nm::make_err(in, "variable-length quantity of at most 4 bytes");
}

inline nm::result<midi_event> event(nm::input in) {
  auto d = vlq(in);
  if (!d) return nm::unexp(d.error());
  if (d->rest.size() < 3) return nm::make_err(d->rest, "3-byte message");
  midi_event e{d->value, {d->rest[0], d->rest[1], d->rest[2]}};
  return nm::done{e, d->rest.advance(3)};
}
}  // namespace midi_detail

inline std::optional<std::vector<midi_event>> parse_midi(std::span<const std::byte> track) {
  namespace nm = nanom;
  nm::input in = nm::from(track);
  auto r = nm::all_consuming(nm::many0(midi_detail::event))(in);
  if (!r) return std::nullopt;
  return std::move(r->value);
}
