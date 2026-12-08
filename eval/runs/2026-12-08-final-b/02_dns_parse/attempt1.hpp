#pragma once
#include <nanom/nanom.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

struct dns_question { std::string name; std::uint16_t qtype, qclass; };
struct dns_message  { std::uint16_t id, flags; std::vector<dns_question> questions; };

namespace dns_detail {
namespace nm = nanom;

struct hdr { nm::be<std::uint16_t> id, flags, qdcount, ancount, nscount, arcount; };
struct qfixed { nm::be<std::uint16_t> type, cls; };
}  // namespace dns_detail
NANOM_DESCRIBE(dns_detail::hdr, id, flags, qdcount, ancount, nscount, arcount);
NANOM_DESCRIBE(dns_detail::qfixed, type, cls);

namespace dns_detail {

// Labels of 1..63 bytes ending in a zero byte; anything >= 64 (incl. pointers) is an error.
inline nm::result<std::string> name_p(nm::input in) {
  std::string name;
  for (;;) {
    auto len = nm::u8(in);
    if (!len) return nm::unexp(len.error());
    if (len->value > 63) return nm::make_err(in, "label length over 63");
    if (len->value == 0) return nm::done{std::move(name), len->rest};
    auto label = nm::take(len->value)(len->rest);
    if (!label) return nm::unexp(label.error());
    if (!name.empty()) name += '.';
    name += std::string(nm::as_str(label->value));
    in = label->rest;
  }
}

inline nm::result<dns_question> question_p(nm::input in) {
  auto n = name_p(in);
  if (!n) return nm::unexp(n.error());
  auto f = nm::strct<qfixed>()(n->rest);
  if (!f) return nm::unexp(f.error());
  return nm::done{dns_question{std::move(n->value), f->value.type, f->value.cls}, f->rest};
}
}  // namespace dns_detail

inline std::optional<dns_message> parse_dns(std::span<const std::byte> msg) {
  namespace nm = nanom;
  nm::input in = nm::from(msg);
  auto h = nm::strct<dns_detail::hdr>()(in);
  if (!h) return std::nullopt;
  auto qs = nm::count(dns_detail::question_p, h->value.qdcount)(h->rest);
  if (!qs) return std::nullopt;
  dns_message m{h->value.id, h->value.flags, {}};
  m.questions.assign(qs->value.begin(), qs->value.end());
  return m;
}
