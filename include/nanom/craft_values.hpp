// SPDX-License-Identifier: Apache-2.0
// nanom/craft_values.hpp — the remaining leaf writers, each the mirror of a parser:
//
//   put_be_f32 / put_le_f32 / put_be_f64 / put_le_f64   be_f32, le_f32, be_f64, le_f64
//   put_sleb128(v), put_zigzag(v), put_vlq(v)            sleb128<S>(), zigzag_varint<S>(), vlq<U>()
//   put_bits<3, 1, 12>(a, b, c), put_bits_lsb0<...>      bits(seq(take_bits(3), ...)) msb0 / lsb0
//   put_dec(v), put_hex(v [, min_digits]), put_float(v)  dec<T>(), hex<T>(), double_
//   put_cstr("text")                                     terminated(take_until("\0"), tag("\0"))
//   each_counted(nc::put_u8, items, fn)                  length_count(u8, p)
//   put_variant(v, fn)                                   alt(...) mapped into a std::variant
//
// Included by nanom/craft.hpp, so `#include <nanom/craft.hpp>` is all you need. Write side only
// (Rule Zero: no read header includes this).
#ifndef NANOM_CRAFT_VALUES_HPP_INCLUDED
#define NANOM_CRAFT_VALUES_HPP_INCLUDED

#include "craft.hpp"

#include <array>
#include <charconv>
#include <variant>

namespace nanom::craft {
namespace detail {

/// A value encoded up front into at most 40 bytes (varints, text numbers): writing is one put().
struct small_bytes_crafter : crafter_tag {
  std::array<std::byte, 40> buf{};
  std::uint8_t              n = 0;
  const char*               bad = nullptr;   // set when the value cannot be encoded

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if (bad) return unexpected<encode_error>(encode_error{bad, "craft", {}});
    if (!sink.put(buf.data(), n)) return sink_refused("craft");
    return std::size_t{n};
  }
};

constexpr small_bytes_crafter from_chars_buf(const char* b, const char* e) {
  small_bytes_crafter c;
  for (const char* p = b; p != e; ++p) c.buf[c.n++] = std::byte(*p);
  return c;
}

template <class F, std::endian Order>
struct put_float_fn {
  static constexpr std::size_t fixed_size = sizeof(F);
  constexpr put_uint_crafter<sizeof(F), Order> operator()(F v) const noexcept {
    using U = std::conditional_t<sizeof(F) == 4, std::uint32_t, std::uint64_t>;
    return {{}, std::uint64_t(std::bit_cast<U>(v))};   // [adv:bit-cast] docs/ADVANCED_CPP.md#bit-cast
  }
};

struct put_sleb128_fn {
  constexpr small_bytes_crafter operator()(std::int64_t v) const noexcept {
    small_bytes_crafter c;
    for (bool more = true; more;) {
      const auto b = std::uint8_t(std::uint64_t(v) & 0x7fu);
      v >>= 7;                                           // arithmetic: keeps the sign
      more = !((v == 0 && !(b & 0x40u)) || (v == -1 && (b & 0x40u)));
      c.buf[c.n++] = std::byte(more ? b | 0x80u : b);
    }
    return c;
  }
};

struct put_zigzag_fn {
  constexpr small_bytes_crafter operator()(std::int64_t v) const noexcept {
    small_bytes_crafter c;
    c.n = std::uint8_t(::nanom::uleb128_encode(::nanom::zigzag_encode(v), c.buf.data()));
    return c;
  }
};

struct put_vlq_fn {
  constexpr small_bytes_crafter operator()(std::uint64_t v) const noexcept {
    std::array<std::uint8_t, 10> groups{};
    std::size_t g = 0;
    do {
      groups[g++] = std::uint8_t(v & 0x7fu);
      v >>= 7;
    } while (v);
    small_bytes_crafter c;
    while (g) {
      --g;
      c.buf[c.n++] = std::byte(g ? groups[g] | 0x80u : groups[g]);   // most significant first
    }
    return c;
  }
};

/// Packed bit fields, widths fixed at compile time, filled in the order a bit_input reads them.
template <bit_order Ord, std::size_t... W>
struct put_bits_crafter : crafter_tag {
  static constexpr std::size_t total = (W + ...);
  static_assert(total % 8 == 0,
                "nanom::craft::put_bits: the field widths must add up to whole bytes "
                "(add a 0-valued padding field, e.g. put_bits<3, 5>(flags, 0))");
  static constexpr std::size_t fixed_size = total / 8;
  std::array<std::uint64_t, sizeof...(W)> vals{};

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    static constexpr std::array<std::size_t, sizeof...(W)> widths{W...};
    std::array<std::byte, fixed_size> out{};
    std::size_t pos = 0;
    for (std::size_t f = 0; f < widths.size(); ++f) {
      const std::size_t w = widths[f];
      if (w < 64 && (vals[f] >> w) != 0)
        return unexpected<encode_error>(encode_error{"a bit-field value wider than its width", "craft::put_bits", {}});
      for (std::size_t i = 0; i < w; ++i, ++pos) {
        const bool bit = Ord == bit_order::msb0 ? (vals[f] >> (w - 1 - i)) & 1u : (vals[f] >> i) & 1u;
        const unsigned shift = Ord == bit_order::msb0 ? 7 - pos % 8 : pos % 8;
        if (bit) out[pos / 8] |= std::byte(1u << shift);
      }
    }
    if (!sink.put(out.data(), out.size())) return sink_refused("craft::put_bits");
    return fixed_size;
  }
};

template <std::size_t W, class T>
constexpr std::uint64_t field_bits(const T& v) {
  if constexpr (std::integral<T>) return wire_bits<W>(v);
  else return std::uint64_t(v);                   // be<>, le<>, ubits<>, enums with a conversion
}

struct cstr_crafter : crafter_tag {
  std::string_view s;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if (s.find('\0') != std::string_view::npos)
      return unexpected<encode_error>(encode_error{"a C string containing a NUL byte", "craft::put_cstr", {}});
    const std::byte nul{0};
    if ((!s.empty() && !sink.put(reinterpret_cast<const std::byte*>(s.data()), s.size())) || !sink.put(&nul, 1))
      return sink_refused("craft::put_cstr");
    return s.size() + 1;
  }
};

template <class Prefix, class Body>
struct counted_crafter : crafter_tag {
  expected<Prefix, encode_error> prefix;
  Body                           body;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if (!prefix) return unexpected<encode_error>(prefix.error());
    auto pn = prefix->write(sink);
    if (!pn) return pn;
    auto bn = body.write(sink);
    if (!bn) return bn;
    return *pn + *bn;
  }
};

template <class... Cs>
struct variant_crafter : crafter_tag {
  std::variant<Cs...> alt;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    return std::visit([&](const auto& c) { return c.write(sink); }, alt);
  }
};

template <class V, class Fn, std::size_t... I>
constexpr auto visit_to_crafter(const V& v, const Fn& fn, std::index_sequence<I...>) {
  using Out = variant_crafter<std::decay_t<decltype(fn(std::get<I>(v)))>...>;
  static_assert((Crafter<std::decay_t<decltype(fn(std::get<I>(v)))>> && ...),
                "nanom::craft::put_variant: fn must return a Crafter for every alternative");
  constexpr std::array<Out (*)(const V&, const Fn&), sizeof...(I)> make{
      +[](const V& x, const Fn& f) { return Out{{}, decltype(Out::alt){std::in_place_index<I>, f(std::get<I>(x))}}; }...};
  return make[v.index()](v, fn);
}

}  // namespace detail

// ---------------------------------------------------------------------------
// 49. More leaf writers
// ---------------------------------------------------------------------------

inline constexpr detail::put_float_fn<float, std::endian::big>     put_be_f32{};
inline constexpr detail::put_float_fn<float, std::endian::little>  put_le_f32{};
inline constexpr detail::put_float_fn<double, std::endian::big>    put_be_f64{};
inline constexpr detail::put_float_fn<double, std::endian::little> put_le_f64{};
inline constexpr detail::put_sleb128_fn                            put_sleb128{};
inline constexpr detail::put_zigzag_fn                             put_zigzag{};
inline constexpr detail::put_vlq_fn                                put_vlq{};

/// Bit fields, most significant bit first (network order): `put_bits<3, 1, 12>(pcp, dei, vid)`.
/// A value wider than its field is an encode_error; negative values are two's complement.
template <std::size_t... W, class... T>
  requires(sizeof...(W) == sizeof...(T) && sizeof...(W) > 0)
constexpr detail::put_bits_crafter<bit_order::msb0, W...> put_bits(const T&... v) {
  return {{}, {detail::field_bits<W>(v)...}};
}
/// Bit fields filled from the least significant bit of each byte (hardware registers, lsb0).
template <std::size_t... W, class... T>
  requires(sizeof...(W) == sizeof...(T) && sizeof...(W) > 0)
constexpr detail::put_bits_crafter<bit_order::lsb0, W...> put_bits_lsb0(const T&... v) {
  return {{}, {detail::field_bits<W>(v)...}};
}

/// Decimal text ("42", "-7"); read back with dec<T>().
template <std::integral T>
constexpr detail::small_bytes_crafter put_dec(T v) {
  char buf[24];
  auto r = std::to_chars(buf, buf + sizeof buf, v);
  return detail::from_chars_buf(buf, r.ptr);
}
/// Lower-case hex text without prefix, zero-padded to min_digits ("00ff"); read back with hex<T>().
template <std::unsigned_integral T>
constexpr detail::small_bytes_crafter put_hex(T v, std::size_t min_digits = 1) {
  char buf[40];
  auto r = std::to_chars(buf, buf + sizeof buf, v, 16);
  const auto n = std::size_t(r.ptr - buf);
  if (min_digits > 32) return {{}, {}, 0, "a hex width over 32 digits"};
  detail::small_bytes_crafter c;
  for (std::size_t i = n; i < min_digits; ++i) c.buf[c.n++] = std::byte('0');
  for (std::size_t i = 0; i < n; ++i) c.buf[c.n++] = std::byte(buf[i]);
  return c;
}
/// Shortest text that reads back to exactly `v` with double_ ("0.1", "1e+300").
inline detail::small_bytes_crafter put_float(double v) {
  char buf[40];
  auto r = std::to_chars(buf, buf + sizeof buf, v);
  if (r.ec != std::errc{}) return {{}, {}, 0, "a floating-point value to_chars could not format"};
  return detail::from_chars_buf(buf, r.ptr);
}

/// The text followed by a NUL byte. Text containing NUL is an encode_error.
constexpr detail::cstr_crafter put_cstr(std::string_view s) noexcept { return {{}, s}; }

/// A count prefix, then one crafter per element: the mirror of length_count(count_parser, p).
/// `nc::each_counted(nc::put_u8, items, [](const item& i) { return ...; })`; a count too large
/// for the prefix is an encode_error.
template <class CountFn, std::ranges::sized_range R, class Fn>
constexpr auto each_counted(CountFn count_fn, R&& range, Fn fn) {
  const auto n = std::size_t(std::ranges::size(range));
  auto body = each(std::forward<R>(range), std::move(fn));
  if constexpr (requires { CountFn::from_size(n); }) {
    return detail::counted_crafter<std::decay_t<decltype(*CountFn::from_size(n))>, decltype(body)>{
        {}, CountFn::from_size(n), std::move(body)};
  } else {
    return detail::counted_crafter<decltype(count_fn(n)), decltype(body)>{{}, count_fn(n), std::move(body)};
  }
}

/// The write side of alt: `fn` is called with the active alternative and may return a different
/// crafter type for each, e.g. an overloaded lambda per message kind.
template <class... Ts, class Fn>
constexpr auto put_variant(const std::variant<Ts...>& v, Fn fn) {
  return detail::visit_to_crafter(v, fn, std::index_sequence_for<Ts...>{});
}

}  // namespace nanom::craft

#endif  // NANOM_CRAFT_VALUES_HPP_INCLUDED
