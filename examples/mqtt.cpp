// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft): MQTT 3.1.1 CONNECT and PUBLISH packets.
//   [type:4 flags:4][remaining length: 7-bit groups, least significant first = LEB128][body]
//   parse: alt over the two packet kinds into a std::variant; connect flags are bit fields;
//          username, password and the packet id exist only when a flag says so (cond).
//   craft: put_bits for flag bytes, prefixed_with(put_uleb128) for the remaining length, when()
//          for the optional fields, put_variant to write either packet.
// Checked against packets built by scapy's MQTT layer: parse -> craft gives the same bytes.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <optional>
#include <string>
#include <variant>
#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;

struct connect { std::string client; std::uint16_t keep_alive; bool clean;
                 std::optional<std::string> user, pass; };
struct publish { std::uint8_t qos; std::string topic; std::uint16_t id; std::string payload; };
using packet = std::variant<connect, publish>;

auto to_string = [](nm::bytes b) { return std::string(nm::as_str(b)); };
auto str = nm::map(nm::length_data(nm::be_u16), to_string);
auto rem_len = nm::verify(nm::uleb128<std::uint32_t>(), [](std::uint32_t n) { return n < (1u << 28); });
auto body = [](auto p) { return nm::length_value(rem_len, nm::all_consuming(p)); };

// connect flags: username, password, will retain + will QoS + will (4), clean session, reserved
auto flags = nm::bits(nm::bseq(nm::bool_bit(), nm::bool_bit(), nm::take_bits<int>(4), nm::bool_bit(),
                               nm::take_bits<int>(1)));
auto connect_p = nm::preceded(nm::tag("\x10"), body(nm::flat_map(
    nm::preceded(nm::pair(str, nm::u8), nm::pair(flags, nm::be_u16)), [](auto f) {  // "MQTT", level 4
      auto [user, pass, will, clean, reserved] = f.first;
      return nm::map(nm::seq(str, nm::cond(user, str), nm::cond(pass, str)), [f, clean](auto t) {
        return packet{connect{std::get<0>(t), f.second, clean, std::get<1>(t), std::get<2>(t)}};
      });
    })));
auto is_publish = [](std::uint8_t h) { return h >> 4 == 3; };
auto publish_p = nm::flat_map(nm::verify(nm::u8, is_publish), [](std::uint8_t h) {
  std::uint8_t qos = (h >> 1) & 3;
  auto fields = nm::seq(str, nm::cond(qos > 0, nm::be_u16), nm::map(nm::rest, to_string));  // id: QoS > 0
  return body(nm::map(fields, [qos](auto t) {
    return packet{publish{qos, std::get<0>(t), std::get<1>(t).value_or(0), std::get<2>(t)}};
  }));
});
auto packet_p = nm::alt(connect_p, publish_p);

auto put_str = [](std::string_view s) { return nc::put_lit(s) | nc::prefixed_with(nc::put_be16); };
// crafters keep views: view into the optional itself, never into a temporary such as value_or("")
std::string_view view(const std::optional<std::string>& s) { return s ? std::string_view(*s) : ""; }

auto craft(const connect& m) {
  auto flags = nc::put_bits<1, 1, 4, 1, 1>(bool(m.user), bool(m.pass), 0, m.clean, 0);
  auto b = put_str("MQTT") + nc::put_u8(4) + flags + nc::put_be16(m.keep_alive) + put_str(m.client) +
           nc::when(bool(m.user), put_str(view(m.user))) + nc::when(bool(m.pass), put_str(view(m.pass)));
  return nc::put_u8(0x10) + (b | nc::prefixed_with(nc::put_uleb128));
}
auto craft(const publish& m) {
  auto b = put_str(m.topic) + nc::when(m.qos > 0, nc::put_be16(m.id)) + nc::put_lit(m.payload);
  return nc::put_bits<4, 1, 2, 1>(3, 0, m.qos, 0) + (b | nc::prefixed_with(nc::put_uleb128));
}
auto write_packet(const packet& p) {
  return nc::to_vector(nc::put_variant(p, [](const auto& m) { return craft(m); }));
}

int main() {
  const auto conn = unhex("1020 00044d515454 04 c2 003c 00056e616e6f6d 0003616461 00086c6f76656c616365");
  const auto pub = unhex("3211 000973656e736f72732f74 0007 32312e35");
  auto c = packet_p(nm::from(conn)), p = packet_p(nm::from(pub));
  EXPECT(c && p && std::holds_alternative<connect>(c->value) && std::holds_alternative<publish>(p->value));
  auto [client, keep_alive, clean, user, pass] = std::get<connect>(c->value);
  EXPECT(client == "nanom" && keep_alive == 60 && clean && user == "ada" && pass == "lovelace");
  EXPECT(std::get<publish>(p->value).topic == "sensors/t" && std::get<publish>(p->value).id == 7);
  auto c2 = write_packet(c->value), p2 = write_packet(p->value);   // parse -> craft: the same bytes
  EXPECT(c2 && same_bytes(*c2, conn) && p2 && same_bytes(*p2, pub));

  // 200 payload bytes: the remaining length takes two bytes (cb 01), as scapy writes it
  auto big = write_packet(publish{0, "x", 0, std::string(200, 'A')});
  EXPECT(big && big->size() == 206 && same_bytes(std::span(*big).first(6), unhex("30cb01000178")));
  EXPECT(std::get<publish>(packet_p(nm::from(*big))->value).payload.size() == 200);
  std::puts("mqtt OK");
  return 0;
}
