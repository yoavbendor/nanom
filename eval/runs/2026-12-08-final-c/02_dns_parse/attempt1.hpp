#pragma once
#include <nanom/nanom.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

struct dns_question { std::string name; std::uint16_t qtype, qclass; };
struct dns_message  { std::uint16_t id, flags; std::vector<dns_question> questions; };

namespace dns_detail {
namespace nm = nanom;

struct dns_hdr { nm::be<std::uint16_t> id, flags, qdcount, ancount, nscount, arcount; };
NANOM_DESCRIBE(dns_hdr, id, flags, qdcount, ancount, nscount, arcount);
struct q_fixed { nm::be<std::uint16_t> qtype, qclass; };
NANOM_DESCRIBE(q_fixed, qtype, qclass);

inline nm::result<std::string> name_p(nm::input in) {
  std::string name;
  for (;;) {
    auto len = nm::u8(in);
    if (!len) return nm::unexp(len.error());
    if (len->value > 63) return nm::make_err(in, "label length");
    if (len->value == 0) return nm::done{std::move(name), len->rest};
    auto label = nm::take(len->value)(len->rest);
    if (!label) return nm::unexp(label.error());
    if (!name.empty()) name += '.';
    name += std::string(nm::as_str(label->value));
    in = label->rest;
  }
}
}  // namespace dns_detail

inline std::optional<dns_message> parse_dns(std::span<const std::byte> msg) {
  namespace nm = nanom;
  using namespace dns_detail;
  auto question_p = nm::map(nm::pair(name_p, nm::strct<q_fixed>()), [](auto p) {
    return dns_question{p.first, p.second.qtype, p.second.qclass};
  });
  auto p = nm::flat_map(nm::strct<dns_hdr>(), [=](dns_hdr h) {
    return nm::map(nm::count(question_p, std::size_t(h.qdcount)), [h](auto qs) {
      return dns_message{h.id, h.flags, std::move(qs)};
    });
  });
  auto r = p(nm::from(msg));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
