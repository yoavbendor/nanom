// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft): a DNS response with name compression (RFC 1035 4.1.4).
//   A name is labels ending in a 0 byte or in a 2-byte pointer (top bits 11) to an earlier name.
//   parse: a hand-written parser (any input -> result<T> callable) follows pointers from the start
//          of the message, with a hop limit against loops; the fixed parts are described structs.
//   craft: compression needs the offset of each name written so far: the message is written piece
//          by piece into one vector, with a suffix -> offset table.
// Checked against a response rendered by dnspython: parse -> craft gives the same bytes.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <map>
#include <string>
#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;
using u16 = std::uint16_t;

struct dns_hdr { nm::be<u16> id, flags, qdcount, ancount, nscount, arcount; };
NANOM_DESCRIBE(dns_hdr, id, flags, qdcount, ancount, nscount, arcount);
struct q_fixed { nm::be<u16> type, cls; };                                   // after a question's name
NANOM_DESCRIBE(q_fixed, type, cls);
struct rr_fixed { nm::be<u16> type, cls; nm::be<std::uint32_t> ttl; };      // after a record's name
NANOM_DESCRIBE(rr_fixed, type, cls, ttl);
struct question { std::string name; q_fixed fixed; };
struct record { std::string name; rr_fixed fixed; std::vector<std::byte> rdata; };
struct message { dns_hdr hdr; std::vector<question> qs; std::vector<record> answers; };

auto name_in(nm::input whole) {   // whole: the message, for pointers
  return [whole](nm::input in) -> nm::result<std::string> {
    std::string name;
    nm::input at = in, after = in;  // after: where the next field starts (after the first pointer)
    for (int hops = 0; hops <= 16;) {
      auto len = nm::u8(at);
      if (!len) return nm::unexp(len.error());
      if (len->value >= 0xC0) {                              // pointer: 14-bit offset from the start
        auto ptr = nm::be_u16(at);
        if (!ptr || (ptr->value & 0x3FFF) >= whole.size()) return nm::make_err(at, "name pointer");
        if (hops++ == 0) after = ptr->rest;
        at = whole.advance(ptr->value & 0x3FFF);
        continue;
      }
      if (len->value == 0) return nm::done{name, hops ? after : len->rest};
      auto label = nm::take(len->value)(len->rest);
      if (!label) return nm::unexp(label.error());
      name += (name.empty() ? "" : ".") + std::string(nm::as_str(label->value));
      at = label->rest;
    }
    return nm::make_err(in, "name pointer loop");
  };
}

auto message_p(nm::input whole) {
  auto name = name_in(whole);
  auto q = nm::map(nm::pair(name, nm::strct<q_fixed>()), [](auto p) { return question{p.first, p.second}; });
  auto rr = nm::map(nm::seq(name, nm::strct<rr_fixed>(), nm::length_data(nm::be_u16)), [](auto t) {
    auto& d = std::get<2>(t);
    return record{std::get<0>(t), std::get<1>(t), {d.begin(), d.end()}};
  });
  return nm::flat_map(nm::strct<dns_hdr>(), [=](dns_hdr h) {
    return nm::map(nm::pair(nm::count(q, h.qdcount), nm::count(rr, h.ancount)),
                   [h](auto p) { return message{h, p.first, p.second}; });
  });
}

struct dns_writer {   // compression needs the offset of every name already written
  std::vector<std::byte> out;
  std::map<std::string, u16, std::less<>> seen;          // name suffix -> its offset
  void put(const auto& crafter) {
    nm::vector_sink sink{&out};
    (void)nc::write(crafter, sink);                      // a vector_sink never refuses bytes
  }
  void name(std::string_view n) {
    for (; !n.empty(); n = n.find('.') == n.npos ? "" : n.substr(n.find('.') + 1)) {
      if (auto it = seen.find(n); it != seen.end()) return put(nc::put_be16(0xC000 | it->second));
      if (out.size() < 0x4000) seen.emplace(n, u16(out.size()));
      put(nc::put_lit(n.substr(0, n.find('.'))) | nc::prefixed_with(nc::put_u8));   // one label
    }
    put(nc::put_u8(0));
  }
};
std::vector<std::byte> write_message(const message& m) {
  dns_writer w;
  w.put(nc::put_struct(m.hdr));                  // counts as given; a real writer would set them
  for (auto& q : m.qs) w.name(q.name), w.put(nc::put_struct(q.fixed));
  for (auto& r : m.answers) {
    w.name(r.name);
    w.put(nc::put_struct(r.fixed) + (nc::put_bytes(r.rdata) | nc::prefixed_with(nc::put_be16)));
  }
  return w.out;
}

int main() {
  // dnspython: make_response(make_query("www.example.com", "A", id=0x1234)) + RA, two A records for
  // www.example.com (ttl 300) and one for mail.example.com (ttl 60); r.to_wire()
  const auto golden = unhex("123481800001000300000000 03777777076578616d706c6503636f6d00 00010001"
                            "c00c 000100010000012c 0004 5db8d823  c00c 000100010000012c 0004 5db8d822"
                            "046d61696cc010 000100010000003c 0004 0a000019");
  auto in = nm::from(golden);
  auto r = message_p(in)(in);
  EXPECT(r && r->value.qs[0].name == "www.example.com" && r->value.answers.size() == 3);
  const auto& mail = r->value.answers[2];                  // "mail" + pointer to offset 16
  EXPECT(mail.name == "mail.example.com" && mail.fixed.ttl == 60u && mail.rdata.size() == 4);
  EXPECT(same_bytes(write_message(r->value), golden));     // the same pointers, at the same offsets

  auto loop = unhex("0000 0000 0001 0000 0000 0000 c00c");   // a name pointing at itself
  auto bad = nm::from(loop);
  auto err = message_p(bad)(bad);
  EXPECT(!err && err.error().render(bad).find("name pointer loop") != std::string::npos);
  std::puts("dns OK");
  return 0;
}
