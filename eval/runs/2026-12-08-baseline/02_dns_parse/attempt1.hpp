#pragma once
#include <nanom/nanom.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <vector>

struct dns_question { std::string name; std::uint16_t qtype, qclass; };
struct dns_message  { std::uint16_t id, flags; std::vector<dns_question> questions; };

namespace dns_detail {
namespace nm = nanom;

// name: length-prefixed labels (1..63 bytes) ending with a zero byte -> "a.b.c"
inline nm::result<std::string> name_parser(nm::input in) {
  std::string out;
  nm::input cur = in;
  for (;;) {
    auto len = nm::u8(cur);
    if (!len) return nm::unexp(len.error());
    cur = len->rest;
    const std::size_t n = len->value;
    if (n == 0) return nm::done{std::move(out), cur};
    if (n > 63) return nm::make_err(cur, "label length over 63");
    auto lab = nm::take(n)(cur);
    if (!lab) return nm::unexp(lab.error());
    if (!out.empty()) out.push_back('.');
    out.append(nm::as_str(lab->value));
    cur = lab->rest;
  }
}

inline auto question_parser() {
  return nm::map(nm::seq(name_parser, nm::be_u16, nm::be_u16), [](auto t) {
    return dns_question{std::move(std::get<0>(t)), std::get<1>(t), std::get<2>(t)};
  });
}

inline auto message_parser() {
  auto header = nm::seq(nm::be_u16, nm::be_u16, nm::be_u16, nm::be_u16, nm::be_u16, nm::be_u16);
  return nm::flat_map(header, [](auto h) {
    const std::uint16_t id = std::get<0>(h), flags = std::get<1>(h);
    const std::size_t qd = std::get<2>(h);
    return nm::map(nm::count(question_parser(), qd), [id, flags](auto qs) {
      return dns_message{id, flags, std::move(qs)};
    });
  });
}
}  // namespace dns_detail

inline std::optional<dns_message> parse_dns(std::span<const std::byte> msg) {
  auto r = dns_detail::message_parser()(nanom::from(msg));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
