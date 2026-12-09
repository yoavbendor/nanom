// SPDX-License-Identifier: Apache-2.0
// nanom/debug.hpp — wire layout explainer (Wireshark-style field-by-field breakdown) and
// zero-overhead combinator tracing for debugging complex parsers and mismatched sensor captures.
//
//   // 1. Field-by-field wire breakdown (byte/bit offsets, decoded value, hex, raw bytes):
//   std::puts(nm::explain<ipv4_hdr>(wire_bytes).c_str());
//
//   // 2. Dynamic combinator trace into a string (always available, thread-safe):
//   std::string log;
//   auto r = nm::traced("packet", parser, log)(in);
//
//   // 3. Compile-time gated trace: identity no-op when NANOM_TRACE == 0 (default):
//   auto p = nm::trace("ipv4", nm::strct<ipv4_hdr>());
//
// Opt-in header (depends on reflect.hpp; never included by read-only nanom.hpp).
#ifndef NANOM_DEBUG_HPP_INCLUDED
#define NANOM_DEBUG_HPP_INCLUDED

#include "reflect.hpp"

#include <charconv>
#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>

#ifndef NANOM_TRACE
#define NANOM_TRACE 0
#endif

namespace nanom {

namespace detail {

inline std::string debug_hex(const std::byte* p, std::size_t n) {
  static constexpr char d[] = "0123456789abcdef";
  std::string s;
  s.reserve(n * 3);
  for (std::size_t i = 0; i < n; ++i) {
    if (i) s.push_back(' ');
    const auto u = std::uint8_t(p[i]);
    s.push_back(d[u >> 4]);
    s.push_back(d[u & 15]);
  }
  return s;
}

inline std::string debug_u64_hex(std::uint64_t v) {
  char buf[24];
  auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), v, 16);
  (void)ec;
  return "0x" + std::string(buf, end);
}

template <class V>
std::string format_decoded_value(const V& v) {
  if constexpr (std::is_floating_point_v<V>) {
    char buf[32];
    auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), double(v));
    (void)ec;
    return std::string(buf, end);
  } else if constexpr (std::is_enum_v<V>) {
    using U = std::underlying_type_t<V>;
    const auto u = static_cast<U>(v);
    return std::to_string(u) + " (" + debug_u64_hex(static_cast<std::uint64_t>(u)) + ")";
  } else if constexpr (std::is_integral_v<V>) {
    if constexpr (std::is_signed_v<V>) {
      const auto s = static_cast<std::int64_t>(v);
      return std::to_string(s) + " (" + debug_u64_hex(static_cast<std::uint64_t>(s)) + ")";
    } else {
      const auto u = static_cast<std::uint64_t>(v);
      return std::to_string(u) + " (" + debug_u64_hex(u) + ")";
    }
  } else if constexpr (CustomWireCodec<V>) {
    using C = wire_codec<std::remove_cvref_t<V>>;
    if constexpr (requires { C::to_arrow(v); }) {
      return format_decoded_value(C::to_arrow(v));
    } else if constexpr (requires { C::encode(v); }) {
      auto enc = C::encode(v);
      if constexpr (requires { enc.has_value(); *enc; }) {
        return enc ? format_decoded_value(*enc) : std::string("<invalid>");
      } else {
        return format_decoded_value(enc);
      }
    } else {
      return "<custom>";
    }
  } else {
    return "<value>";
  }
}

// `region` points at the first byte of the enclosing struct or array element, whose first bit is
// at absolute bit `region_bit` (a multiple of 8: layout_ok puts every non-bit field on a byte
// boundary). The field's compile-time bit offset inside that region is Off, so every leaf is
// decoded by decode_field_at<F, Off> and no runtime bit offset is needed.
template <class F, std::size_t Off>
void explain_field(std::string_view prefix, std::string_view name, const std::byte* region,
                   std::size_t region_bit, std::endian dflt, int indent, std::string& out);

template <Described T>
void explain_struct(std::string_view prefix, const std::byte* region, std::size_t region_bit,
                    std::endian dflt, int indent, std::string& out) {
  for_each_field_with_offset<T>([&](auto f, auto off) {
    using F = member_t<decltype(f)::mem_ptr>;
    explain_field<F, decltype(off)::value>(prefix, decltype(f)::name.sv(), region, region_bit, dflt,
                                           indent, out);
  });
}

template <class F, std::size_t Off>
void explain_field(std::string_view prefix, std::string_view name, const std::byte* region,
                   std::size_t region_bit, std::endian dflt, int indent, std::string& out) {
  const std::size_t bits = wire<F>::bits;
  const std::size_t bitoff = region_bit + Off;
  const std::size_t first_byte = bitoff / 8;
  const std::size_t last_byte = bits ? (bitoff + bits - 1) / 8 : first_byte;
  const std::byte* field = region + Off / 8;
  const std::string ind(static_cast<std::size_t>(indent) * 2, ' ');

  if constexpr (Described<F> && !CustomWireCodec<F>) {
    out += ind + "[bytes " + std::to_string(first_byte) + ".." + std::to_string(last_byte) + "] " +
           std::string(prefix) + std::string(name) + " (" + std::string(describe<F>::name()) + "):\n";
    explain_struct<F>("", field, bitoff, dflt, indent + 1, out);
  } else if constexpr (is_byte_array_v<F>) {
    const std::size_t n = std::tuple_size_v<F>;
    out += ind + "[bytes " + std::to_string(first_byte) + ".." + std::to_string(last_byte) + "] " +
           std::string(prefix) + std::string(name) + " = " + debug_hex(field, n) + "\n";
  } else if constexpr (is_std_array_v<F>) {
    using E = typename F::value_type;
    constexpr std::size_t eb = wire<E>::bits;
    out += ind + "[bytes " + std::to_string(first_byte) + ".." + std::to_string(last_byte) + "] " +
           std::string(prefix) + std::string(name) + "[" + std::to_string(std::tuple_size_v<F>) + "]:\n";
    for (std::size_t k = 0; k < std::tuple_size_v<F>; ++k) {
      explain_field<E, 0>("", "[" + std::to_string(k) + "]", field + k * (eb / 8), bitoff + k * eb,
                           dflt, indent + 1, out);
    }
  } else {
    const auto val = decode_field_at<F, Off>(region, dflt);
    std::string loc;
    if constexpr (wire<F>::is_bits) {
      loc = "[byte " + std::to_string(first_byte) + ", bit " + std::to_string(bitoff % 8) +
            "+" + std::to_string(bits) + "b]";
    } else if (first_byte == last_byte) {
      loc = "[byte " + std::to_string(first_byte) + "]";
    } else {
      loc = "[bytes " + std::to_string(first_byte) + ".." + std::to_string(last_byte) + "]";
    }
    const std::size_t span_bytes = last_byte - first_byte + 1;
    out += ind + loc + " " + std::string(prefix) + std::string(name) + " = " +
           format_decoded_value(val) + "  | raw: " + debug_hex(field, span_bytes) + "\n";
  }
}

inline thread_local int trace_depth = 0;

}  // namespace detail

/// Produce a Wireshark-style field-by-field breakdown of `wire` interpreted as Described struct T.
template <Described T>
std::string explain(std::span<const std::byte> wire, std::endian dflt = std::endian::native) {
  static_assert(detail::layout_ok<T>(),
                "nanom::explain requires a valid fixed-layout Described struct");
  constexpr std::size_t W = wire_size_v<T>;
  std::string out;
  out += std::string(describe<T>::name()) + " (" + std::to_string(W) + " bytes):\n";
  if (wire.size() < W) {
    out += "  <truncated: have " + std::to_string(wire.size()) + " bytes, need " +
           std::to_string(W) + ">\n";
    return out;
  }
  detail::explain_struct<T>("", wire.data(), 0, dflt, 1, out);
  return out;
}

/// Dynamic combinator tracer: wraps any Parser and appends an indented trace tree to `log`.
template <Parser P>
auto traced(std::string_view label, P p, std::string& log) {
  return [label, p = std::move(p), &log](input in) -> result<parsed_t<P>> {
    const int d = detail::trace_depth++;
    const std::string ind(static_cast<std::size_t>(d) * 2, ' ');
    log += ind + "-> " + std::string(label) + " @ offset " + std::to_string(in.offset()) +
           " (rem=" + std::to_string(in.size()) + ")\n";
    auto r = p(in);
    --detail::trace_depth;
    if (r) {
      const std::size_t consumed = r->rest.offset() - in.offset();
      log += ind + "<- " + std::string(label) + " OK (consumed " + std::to_string(consumed) +
             " B -> offset " + std::to_string(r->rest.offset()) + ")\n";
    } else {
      const char* kind_s = r.error().kind == errk::incomplete ? "INCOMPLETE"
                         : r.error().kind == errk::fail       ? "FAILURE"
                                                              : "ERROR";
      log += ind + "<- " + std::string(label) + " " + kind_s + " @ offset " +
             std::to_string(r.error().offset) + ": " + std::string(r.error().expected) + "\n";
    }
    return r;
  };
}

/// Compile-time-gated combinator tracer: zero-overhead identity pass-through when NANOM_TRACE == 0;
/// logs to stderr when compiled with -DNANOM_TRACE=1.
template <Parser P>
constexpr auto trace(std::string_view label, P p) {
#if NANOM_TRACE
  return [label, p = std::move(p)](input in) -> result<parsed_t<P>> {
    std::string entry;
    auto r = traced(label, p, entry)(in);
    std::fwrite(entry.data(), 1, entry.size(), stderr);
    return r;
  };
#else
  (void)label;
  return p;
#endif
}

}  // namespace nanom

#endif  // NANOM_DEBUG_HPP_INCLUDED
