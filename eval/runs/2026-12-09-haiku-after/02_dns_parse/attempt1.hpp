// DNS query parser (RFC 1035 section 4.1), built on nanom's nom layer.
#pragma once

#include <nanom/nom.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

struct dns_question { std::string name; std::uint16_t qtype, qclass; };
struct dns_message  { std::uint16_t id, flags; std::vector<dns_question> questions; };

namespace dns_detail {

namespace nm = nanom;

// A name is length-prefixed labels (1..63 bytes each) ending with a zero byte. The root name is a
// lone zero byte, which yields "". Compression pointers (length bytes >= 0xC0) are rejected here
// because they are over 63.
inline constexpr auto dns_name = [](nm::input in) -> nm::result<std::string> {
  std::string name;
  for (;;) {
    auto len = nm::u8(in);
    if (!len) return nm::unexp(len.error());
    in = len->rest;
    const std::uint8_t n = len->value;
    if (n == 0) return nm::done{std::move(name), in};
    if (n > 63) return nm::make_err(in, "DNS label length over 63");
    auto label = nm::take(n)(in);
    if (!label) return nm::unexp(label.error());
    if (!name.empty()) name.push_back('.');   // labels are never empty, so this only skips the first
    name += nm::as_str(label->value);
    in = label->rest;
  }
};

// qname, qtype (be16), qclass (be16)
inline constexpr auto dns_question_parser = [](nm::input in) -> nm::result<dns_question> {
  auto r = nm::seq(dns_name, nm::be_u16, nm::be_u16)(in);
  if (!r) return nm::unexp(r.error());
  return nm::done{dns_question{std::get<0>(r->value), std::get<1>(r->value), std::get<2>(r->value)},
                  r->rest};
};

// id, flags, qdcount, ancount, nscount, arcount: six big-endian u16
inline constexpr auto dns_header_parser = nm::seq(nm::be_u16, nm::be_u16, nm::be_u16, nm::be_u16,
                                                  nm::be_u16, nm::be_u16);

// Header, then qdcount questions. Anything after the questions is left unread.
inline constexpr auto dns_message_parser = [](nm::input in) -> nm::result<dns_message> {
  auto hdr = dns_header_parser(in);
  if (!hdr) return nm::unexp(hdr.error());
  const std::uint16_t qdcount = std::get<2>(hdr->value);
  // count() caps its pre-reservation by the input size, so a hostile qdcount cannot force a huge
  // allocation; it fails cleanly once the input runs out.
  auto qs = nm::count(dns_question_parser, qdcount)(hdr->rest);
  if (!qs) return nm::unexp(qs.error());
  return nm::done{dns_message{std::get<0>(hdr->value), std::get<1>(hdr->value), std::move(qs->value)},
                  qs->rest};
};

}  // namespace dns_detail

std::optional<dns_message> parse_dns(std::span<const std::byte> msg) {
  auto r = dns_detail::dns_message_parser(nanom::from(msg));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
