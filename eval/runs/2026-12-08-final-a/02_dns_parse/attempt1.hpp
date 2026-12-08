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

// Custom parser: length-prefixed labels ending in a zero byte -> dotted name.
inline nm::result<std::string> dns_name(nm::input in) {
  std::string name;
  for (;;) {
    auto len = in.safe_at(0);
    if (!len) return nm::make_err(in, "dns label length");
    if (*len > 63) return nm::make_err(in, "label length <= 63");
    in = in.advance(1);
    if (*len == 0) return nm::done<std::string>{std::move(name), in};
    if (in.size() < *len) return nm::make_err(in, "dns label bytes");
    if (!name.empty()) name.push_back('.');
    name.append(reinterpret_cast<const char*>(in.first), *len);
    in = in.advance(*len);
  }
}

inline nm::result<dns_question> dns_q(nm::input in) {
  auto n = dns_name(in);
  if (!n) return nm::unexp(n.error());
  auto t = nm::be_u16(n->rest);
  if (!t) return nm::unexp(t.error());
  auto c = nm::be_u16(t->rest);
  if (!c) return nm::unexp(c.error());
  return nm::done<dns_question>{
      dns_question{std::move(n->value), std::uint16_t(t->value), std::uint16_t(c->value)}, c->rest};
}
}  // namespace dns_detail

inline std::optional<dns_message> parse_dns(std::span<const std::byte> msg) {
  namespace nm = nanom;
  nm::input in = nm::from(msg);
  auto id = nm::be_u16(in);
  if (!id) return std::nullopt;
  auto fl = nm::be_u16(id->rest);
  if (!fl) return std::nullopt;
  auto qd = nm::be_u16(fl->rest);
  if (!qd) return std::nullopt;
  auto an = nm::be_u16(qd->rest);
  if (!an) return std::nullopt;
  auto ns = nm::be_u16(an->rest);
  if (!ns) return std::nullopt;
  auto ar = nm::be_u16(ns->rest);
  if (!ar) return std::nullopt;

  dns_message m{std::uint16_t(id->value), std::uint16_t(fl->value), {}};
  nm::input cur = ar->rest;
  const unsigned count = qd->value;
  for (unsigned i = 0; i < count; ++i) {
    auto q = dns_detail::dns_q(cur);
    if (!q) return std::nullopt;
    m.questions.push_back(std::move(q->value));
    cur = q->rest;
  }
  return m;
}
