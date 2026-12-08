#pragma once
#include <nanom/nanom.hpp>
#include <optional>
#include <string>
#include <vector>
namespace nm = nanom;

struct dns_question { std::string name; std::uint16_t qtype, qclass; };
struct dns_message  { std::uint16_t id, flags; std::vector<dns_question> questions; };

struct dns_hdr { nm::be<std::uint16_t> id, flags, qdcount, ancount, nscount, arcount; };
NANOM_DESCRIBE(dns_hdr, id, flags, qdcount, ancount, nscount, arcount);

inline std::optional<dns_message> parse_dns(std::span<const std::byte> msg) {
  auto label = nm::flat_map(nm::verify(nm::u8, [](std::uint8_t n) { return n >= 1 && n <= 63; }),
                            [](std::uint8_t n) { return nm::take(n); });
  auto name = nm::map(nm::terminated(nm::many0(label), nm::tag(std::string_view("\0", 1))),
                      [](const std::vector<nm::bytes>& labels) {
                        std::string s;
                        for (auto& l : labels) s += (s.empty() ? "" : ".") + std::string(nm::as_str(l));
                        return s;
                      });
  auto question = nm::map(nm::seq(name, nm::be_u16, nm::be_u16), [](auto t) {
    return dns_question{std::get<0>(t), std::get<1>(t), std::get<2>(t)};
  });
  auto message = nm::flat_map(nm::strct<dns_hdr>(), [question](dns_hdr h) {
    return nm::map(nm::count(question, h.qdcount), [h](std::vector<dns_question> qs) {
      return dns_message{h.id, h.flags, std::move(qs)};
    });
  });
  auto r = message(nm::from(msg));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
