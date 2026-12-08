// SPDX-License-Identifier: Apache-2.0
// nanom example (negative testing): IPv4/UDP packets with exactly one thing wrong, and a reader
// that rejects each with an error naming the field and pointing at its byte.
//   craft: lengths and checksums are computed fields; nm::keep<"field">() writes the value you put
//          in the struct instead, so one field is wrong and every other one is still right.
//   parse: a reader is just a function input -> result<T>; make_err(at, "what") puts the error at
//          the offending field, and render() shows it with a hex excerpt.
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom_shark/protocols.hpp>

#include <string>
#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;
using bspan = std::span<const std::byte>;
using nmproto::Ipv4, nmproto::Udp;

template <> struct nm::computed<Ipv4> {
  static constexpr auto fields = std::tuple{
      nm::calc<"total_length">([](const Ipv4&, const nm::emit_ctx& c) { return 20 + c.payload.size(); }),
      nm::checksum<"checksum">([](bspan hdr, const nm::emit_ctx&) { return nm::inet::checksum(hdr); })};
};
template <> struct nm::computed<Udp> {
  static constexpr auto fields =
      std::tuple{nm::calc<"length">([](const Udp&, const nm::emit_ctx& c) { return 8 + c.payload.size(); })};
};

nm::result<bspan> read_udp_payload(nm::input in) {     // checks every field the writer computes
  auto ip = nm::strct<Ipv4>()(in);
  if (!ip) return nm::unexp(ip.error());
  if (ip->value.version != 4 || ip->value.ihl != 5) return nm::make_err(in, "IPv4 version 4, IHL 5");
  if (nm::inet::checksum(bspan(in.take_span(20))) != 0)    // a valid header sums to 0
    return nm::make_err(in.advance(10), "IPv4 header checksum");
  if (ip->value.total_length != in.size()) return nm::make_err(in.advance(2), "IPv4 total length = size");
  auto udp = nm::strct<Udp>()(ip->rest);
  if (!udp) return nm::unexp(udp.error());
  if (udp->value.length != ip->rest.size()) return nm::make_err(ip->rest.advance(4), "UDP length = size");
  return nm::done{bspan(udp->rest.take_span(udp->rest.size())), udp->rest.advance(udp->rest.size())};
}

int main() {
  const std::string_view hello = "hello";
  const Ipv4 ip{4, 5, 0, 0, 0, 1, 0, 0, 64, 17, 0, {10, 0, 0, 1}, {10, 0, 0, 2}};
  const Udp udp{1000, 2000, 0, 0};
  auto send = [&](const Ipv4& i, auto ip_ctx, const Udp& u, auto udp_ctx) {
    return *nc::to_vector(nc::put_lit(hello) | nc::framed_by(u, udp_ctx) | nc::framed_by(i, ip_ctx));
  };
  auto good = send(ip, nm::emit_ctx{}, udp, nm::emit_ctx{});
  auto r = read_udp_payload(nm::from(good));
  EXPECT(r && r->value.size() == 5);

  Ipv4 wrong_sum = ip, wrong_len = ip;
  wrong_sum.checksum = 0xBEEF;
  wrong_len.total_length = 999;
  Udp wrong_udp = udp;
  wrong_udp.length = 4;
  struct { const char* what; std::vector<std::byte> wire; std::size_t at; } cases[] = {
      {"IPv4 header checksum", send(wrong_sum, nm::keep<"checksum">(), udp, nm::emit_ctx{}), 10},
      {"IPv4 total length", send(wrong_len, nm::keep<"total_length">(), udp, nm::emit_ctx{}), 2},
      {"UDP length", send(ip, nm::emit_ctx{}, wrong_udp, nm::keep<"length">()), 24},
  };
  for (auto& c : cases) {
    auto in = nm::from(c.wire);
    auto err = read_udp_payload(in);
    EXPECT(!err && err.error().offset == c.at);
    const std::string text = err.error().render(in);
    std::printf("%s\n", text.c_str());
    EXPECT(text.find(c.what) != std::string::npos);
  }
  auto cut_short = nm::from(bspan(good).first(12));      // a truncated header
  EXPECT(!read_udp_payload(cut_short));
  std::puts("bad_packets OK");
  return 0;
}
