#pragma once

#include <nanom/nom.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace nm = nanom;

struct dns_question { std::string name; std::uint16_t qtype, qclass; };
struct dns_message  { std::uint16_t id, flags; std::vector<dns_question> questions; };

namespace dns_detail {

// One big-endian u16 from the cursor (nom's be_u16), advancing it. Empty on truncation.
inline std::optional<std::uint16_t> read_u16(nm::input& in) {
  auto r = nm::be_u16(in);
  if (!r) return std::nullopt;
  in = r->rest;
  return static_cast<std::uint16_t>(r->value);
}

// A name as length-prefixed labels (1..63 bytes each) ending with a zero byte.
// Compression pointers are not supported: a length byte above 63 is an error.
inline std::optional<std::string> read_name(nm::input& in) {
  std::string name;
  for (;;) {
    if (in.empty()) return std::nullopt;
    const std::size_t len = in[0];
    if (len == 0) {
      in = in.advance(1);
      return name;                      // root name is ""
    }
    if (len > 63) return std::nullopt;
    in = in.advance(1);
    if (in.size() < len) return std::nullopt;
    auto label = nm::take(len)(in);     // zero-copy slice of the label bytes
    if (!label) return std::nullopt;
    if (!name.empty()) name += '.';
    name += nm::as_str(label->value);
    in = label->rest;
  }
}

}  // namespace dns_detail

// Parses the header and the question section of a DNS message. Answer, authority and
// additional records (and anything after the questions) are ignored.
inline std::optional<dns_message> parse_dns(std::span<const std::byte> msg) {
  nm::input in = nm::from(msg);

  // Header: id, flags, qdcount, ancount, nscount, arcount.
  std::optional<std::uint16_t> hdr[6];
  for (auto& field : hdr) {
    field = dns_detail::read_u16(in);
    if (!field) return std::nullopt;
  }
  const std::uint16_t qdcount = *hdr[2];

  // Each question is at least 5 bytes (root name + qtype + qclass); reject counts that
  // cannot fit before reserving memory for them.
  if (!nm::count_fits(in, qdcount, 5)) return std::nullopt;

  dns_message out{*hdr[0], *hdr[1], {}};
  out.questions.reserve(qdcount);
  for (std::size_t i = 0; i < qdcount; ++i) {
    auto name = dns_detail::read_name(in);
    if (!name) return std::nullopt;
    auto qtype = dns_detail::read_u16(in);
    if (!qtype) return std::nullopt;
    auto qclass = dns_detail::read_u16(in);
    if (!qclass) return std::nullopt;
    out.questions.push_back(dns_question{std::move(*name), *qtype, *qclass});
  }
  return out;
}
