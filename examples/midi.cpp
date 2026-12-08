// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft): a Standard MIDI File.
//   parse: the "MThd" header as a described struct; each "MTrk" chunk as events, each a delta time
//          (VLQ: 7-bit groups, most significant first, unlike LEB128) and a note or a meta event,
//          which alt maps into one std::variant.
//   craft: put_vlq for times and lengths; put_variant writes whichever alternative an event holds.
// Checked against the MIDI 1.0 spec's VLQ table and a file written by Python's mido.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <variant>

#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;

struct mthd { nm::be<std::uint16_t> format, tracks, division; };
NANOM_DESCRIBE(mthd, format, tracks, division);

struct note { std::uint8_t status, key, velocity; };           // 0x8n off / 0x9n on, channel n
struct meta { std::uint8_t type; std::vector<std::byte> data; };     // 0xFF type len data
using body_t = std::variant<note, meta>;
struct event { std::uint32_t delta; body_t body; };
auto status = nm::verify(nm::u8, [](std::uint8_t s) { return s >= 0x80 && s < 0xA0; });  // note off / on
auto note_p = nm::map(nm::seq(status, nm::u8, nm::u8), [](auto t) {
  return body_t{note{std::get<0>(t), std::get<1>(t), std::get<2>(t)}};
});
auto meta_p = nm::map(nm::preceded(nm::tag("\xFF"), nm::pair(nm::u8, nm::length_data(nm::vlq()))),
                      [](const auto& p) {
                        return body_t{meta{p.first, {p.second.begin(), p.second.end()}}};
                      });
auto event_p = nm::map(nm::pair(nm::vlq(), nm::alt(note_p, meta_p)),
                       [](auto p) { return event{p.first, p.second}; });
auto events_p = nm::all_consuming(nm::many0(event_p));
auto track_p = nm::preceded(nm::tag("MTrk"), nm::length_value(nm::be_u32, events_p));
auto midi_p = nm::pair(nm::preceded(nm::tag("MThd"), nm::length_value(nm::be_u32, nm::strct<mthd>())),
                       nm::all_consuming(nm::many0(track_p)));

auto write_event(const event& e) {
  return nc::put_vlq(e.delta) + nc::put_variant(e.body, [](const auto& b) {
    if constexpr (std::is_same_v<std::decay_t<decltype(b)>, note>)
      return nc::put_u8(b.status) + nc::put_u8(b.key) + nc::put_u8(b.velocity);
    else
      return nc::put_u8(0xFF) + nc::put_u8(b.type) +
             (nc::put_bytes(b.data) | nc::prefixed_with(nc::put_vlq));
  });
}
auto write_chunk(std::string_view id, auto body) {     // "MThd" / "MTrk" + be32 size + body
  return nc::put_lit(id) + (std::move(body) | nc::prefixed_with(nc::put_be32));
}
auto write_midi(const mthd& h, const std::vector<std::vector<event>>& tracks) {
  auto track = [](const auto& t) { return write_chunk("MTrk", nc::each(t, write_event)); };
  return nc::to_vector(write_chunk("MThd", nc::put_struct(h)) + nc::each(tracks, track));
}

int main() {
  // MIDI 1.0 spec, "variable-length quantity" table
  for (auto [v, hex] : {std::pair{0x0u, "00"}, {0x7Fu, "7f"}, {0x80u, "8100"}, {0x3FFFu, "ff7f"},
                        {0x4000u, "818000"}, {0x1FFFFFu, "ffff7f"}, {0x200000u, "81808000"},
                        {0xFFFFFFFu, "ffffff7f"}}) {
    auto bytes = unhex(hex);
    auto w = nc::to_vector(nc::put_vlq(v));
    auto r = nm::vlq()(nm::from(bytes));
    EXPECT(w && same_bytes(*w, bytes) && r && r->value == v);
  }
  // mido: type 0, 96 ticks per beat; tempo, C on, C off after 200, G on after 20000, G off, end of track
  const auto golden = unhex("4d54686400000006000000010060 4d54726b0000001e"
                            "00ff510307a120 00903c40 8148803c00 819c20904364 60804300 00ff2f00");
  auto r = midi_p(nm::from(golden));
  EXPECT(r && r->value.first.division == 96 && r->value.second.size() == 1);
  const auto& events = r->value.second[0];
  EXPECT(events.size() == 6 && events[3].delta == 20000 && std::get<note>(events[3].body).key == 67);
  EXPECT(same_bytes(std::get<meta>(events[0].body).data, unhex("07a120")));   // tempo: 500000 us

  auto again = write_midi(r->value.first, r->value.second);   // parse -> craft: the same bytes
  EXPECT(again && same_bytes(*again, golden));
  std::puts("midi OK");
  return 0;
}
