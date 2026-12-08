// SPDX-License-Identifier: Apache-2.0
// nanom/testing.hpp — reflection-driven round-trip property testing & boundary verification for
// any NANOM_DESCRIBE / C++26-reflected struct T.
//
//   auto rep = nm::test::check_roundtrip<my_sensor_hdr>();
//   assert(rep.ok);   // or print rep.summary() on failure
//
// Automatically checks across randomized values:
//   1. emit(x) -> strct<T>() -> emit() byte-identical round-trip (and overlay<T>() parity)
//   2. Every too-small span_sink (0..wire_size-1) fails cleanly without writing past the end
//   3. Every truncated wire prefix (0..wire_size-1) yields errk::incomplete under nm::streaming
//   4. If nanom::computed<T> is specialized, verify_computed<T>() passes on emitted bytes
//
// Opt-in test header (depends on reflect.hpp + emit.hpp; never included by read-only nanom.hpp).
#ifndef NANOM_TESTING_HPP_INCLUDED
#define NANOM_TESTING_HPP_INCLUDED

#include "emit.hpp"
#include "reflect.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

namespace nanom::test {

/// Fast deterministic xorshift64* PRNG for reproducible property tests.
struct rng {
  std::uint64_t state = 0x9E3779B97F4A7C15ull;

  constexpr explicit rng(std::uint64_t seed = 0x9E3779B97F4A7C15ull) noexcept
      : state(seed ? seed : 0x9E3779B97F4A7C15ull) {}

  constexpr std::uint64_t next_u64() noexcept {
    std::uint64_t x = state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state = x;
    return x * 0x2545F4914F6CDD1Dull;
  }
};

namespace detail {

inline std::string hex_of(std::span<const std::byte> b) {
  static constexpr char d[] = "0123456789abcdef";
  std::string s;
  s.reserve(b.size() * 2);
  for (std::byte x : b) {
    const auto u = std::uint8_t(x);
    s.push_back(d[u >> 4]);
    s.push_back(d[u & 15]);
  }
  return s;
}

template <class F>
F random_field(rng& r) {
  if constexpr (CustomWireCodec<F>) {
    using W = typename wire_codec<std::remove_cvref_t<F>>::wire_type;
    W raw_w = random_field<W>(r);
    if constexpr (requires(const W& x) { x.get(); }) {
      return wire_codec<std::remove_cvref_t<F>>::decode(raw_w.get());
    } else if constexpr (requires(const W& x) { x.v; }) {
      return wire_codec<std::remove_cvref_t<F>>::decode(raw_w.v);
    } else {
      return wire_codec<std::remove_cvref_t<F>>::decode(raw_w);
    }
  } else if constexpr (Described<F>) {
    F out{};
    ::nanom::detail::for_each_field<F>([&](auto f) {
      using M = ::nanom::detail::member_t<decltype(f)::mem_ptr>;
      out.*(decltype(f)::mem_ptr) = random_field<M>(r);
    });
    return out;
  } else if constexpr (::nanom::detail::is_std_array_v<F>) {
    F out{};
    for (auto& e : out) e = random_field<typename F::value_type>(r);
    return out;
  } else if constexpr (requires { F::order; F::bits; }) {  // ubits / ibits
    using VT = typename F::value_type;
    constexpr unsigned N = F::bits;
    const std::uint64_t mask = (N == 64) ? ~std::uint64_t(0) : ((std::uint64_t(1) << N) - 1);
    const std::uint64_t raw = r.next_u64() & mask;
    if constexpr (std::is_signed_v<VT>) {
      using UV = std::make_unsigned_t<VT>;
      UV u = UV(raw);
      const UV sign = UV(1) << (N - 1);
      if (u & sign) u |= ~((sign << 1) - 1);
      return F{std::bit_cast<VT>(u)};
    } else {
      return F{VT(raw)};
    }
  } else if constexpr (requires { F::wire_bytes; F::order; typename F::value_type; }) {  // be_uint / le_uint
    using U = typename F::value_type;
    constexpr unsigned bits = unsigned(F::wire_bytes * 8);
    const std::uint64_t mask = (bits == 64) ? ~std::uint64_t(0) : ((std::uint64_t(1) << bits) - 1);
    return F{U(r.next_u64() & mask)};
  } else if constexpr (requires { F::order; typename F::value_type; }) {  // be / le
    return F{random_field<typename F::value_type>(r)};
  } else if constexpr (std::floating_point<F>) {
    // Finite floats so round-trip equality avoids NaN != NaN ambiguity.
    const std::int32_t whole = std::int32_t(r.next_u64() & 0xFFFFu) - 32768;
    const std::int32_t frac = std::int32_t((r.next_u64() >> 16) & 0xFFu);
    return static_cast<F>(whole) + static_cast<F>(frac) / static_cast<F>(256);
  } else if constexpr (std::is_same_v<F, bool>) {
    return (r.next_u64() & 1u) != 0;
  } else if constexpr (std::is_same_v<F, std::byte>) {
    return std::byte(std::uint8_t(r.next_u64() & 0xFFu));
  } else {
    return static_cast<F>(r.next_u64());
  }
}

}  // namespace detail

/// Generate a deterministic random valid instance of any Described struct T.
template <Described T>
T random_value(rng& r) {
  return detail::random_field<T>(r);
}

struct roundtrip_options {
  std::size_t trials = 256;
  std::uint64_t seed = 0x5EED1234CAFEBABEull;
  std::endian order = std::endian::native;
  bool check_truncations = true;
  bool check_small_sinks = true;
  bool check_computed = true;
};

struct roundtrip_report {
  bool ok = true;
  std::size_t trials_passed = 0;
  std::uint64_t seed = 0;
  std::string failure;

  explicit operator bool() const noexcept { return ok; }
};

namespace detail {
template <class T>
using wire_buf = std::array<std::byte, wire_size_v<T>>;

// Steps 1-4 of one trial: emit, parse + re-emit, overlay + re-emit, computed fields. "" or what failed.
template <class T, class Ctx>
std::string roundtrip_once(const T& orig, const roundtrip_options& opts, const Ctx& ctx, wire_buf<T>& wire1,
                           wire_buf<T>& wire2, wire_buf<T>& wire3) {
  constexpr std::size_t W = wire_size_v<T>;
  // 1. Emit into exact-size span
  auto e1 = emit(orig, std::span<std::byte>(wire1), ctx, opts.order);
  if (!e1 || *e1 != W) return "emit() failed: " + (e1 ? "wrong size" : std::string(e1.error().what));
  // 2. Parse back with strct<T>() and re-emit -> must be byte-identical
  auto p = strct<T>(opts.order)(from(std::span<const std::byte>(wire1)));
  if (!p || !p->rest.empty()) return "strct<T>() failed on emitted wire " + hex_of(wire1);
  auto e2 = emit(p->value, std::span<std::byte>(wire2), ctx, opts.order);
  if (!e2 || wire1 != wire2)
    return "emit(strct(emit(x))) mismatch:\n  wire1=" + hex_of(wire1) + "\n  wire2=" + hex_of(wire2);
  // 3. Zero-copy overlay<T>() -> to_struct() -> emit() must also be byte-identical
  auto ov = overlay<T>(opts.order)(from(std::span<const std::byte>(wire1)));
  if (!ov || !ov->rest.empty()) return "overlay<T>() failed on emitted wire";
  auto e3 = emit(ov->value.to_struct(), std::span<std::byte>(wire3), ctx, opts.order);
  if (!e3 || wire1 != wire3) return "overlay<T>().to_struct() round-trip mismatch";
  // 4. Computed fields check
  if (opts.check_computed && ::nanom::detail::has_computed_v<T> &&
      !verify_computed<T>(std::span<const std::byte>(wire1), ctx, opts.order))
    return "verify_computed<T>() rejected emitted wire";
  return {};
}

// Step 5a: every span_sink smaller than the wire size must make emit fail. "" or what failed.
template <class T, class Ctx>
std::string check_small_sinks(const T& orig, const roundtrip_options& opts, const Ctx& ctx, wire_buf<T>& scratch) {
  for (std::size_t sz = 0; sz < wire_size_v<T>; ++sz) {
    span_sink ss{std::span<std::byte>(scratch).first(sz)};
    if (emit_to(orig, ss, ctx, opts.order).has_value())
      return "too-small span_sink of size " + std::to_string(sz) + " unexpectedly succeeded";
  }
  return {};
}

// Step 5b: every truncated prefix is incomplete(needed = the rest) when streaming, an error when not.
template <class T>
std::string check_truncations(const roundtrip_options& opts, const wire_buf<T>& wire) {
  constexpr std::size_t W = wire_size_v<T>;
  for (std::size_t sz = 0; sz < W; ++sz) {
    const auto prefix = std::span<const std::byte>(wire).first(sz);
    auto sp = strct<T>(opts.order)(streaming(from(prefix)));
    if (sp.has_value() || sp.error().kind != errk::incomplete || sp.error().needed != (W - sz))
      return "streaming truncation at size " + std::to_string(sz) + " did not report incomplete(needed=" +
             std::to_string(W - sz) + ")";
    if (strct<T>(opts.order)(from(prefix)).has_value())
      return "complete truncation at size " + std::to_string(sz) + " unexpectedly succeeded";
  }
  return {};
}
}  // namespace detail

/// Run reflection-driven round-trip, overlay parity, sink-bounds, and streaming-truncation
/// property checks on any fixed-layout Described struct T.
template <Described T, class Ctx = emit_ctx>
roundtrip_report check_roundtrip(roundtrip_options opts = {}, const Ctx& ctx = Ctx{}) {
  static_assert(::nanom::detail::layout_ok<T>(),
                "nanom::test::check_roundtrip requires a valid fixed-layout Described struct");
  roundtrip_report rep;
  rep.seed = opts.seed;
  rng r(opts.seed);
  detail::wire_buf<T> wire1{}, wire2{}, wire3{};
  auto fail = [&](std::string why) {
    rep.ok = false;
    rep.failure = std::move(why);
    return rep;
  };
  for (std::size_t t = 0; t < opts.trials; ++t) {
    const T orig = random_value<T>(r);
    if (auto why = detail::roundtrip_once(orig, opts, ctx, wire1, wire2, wire3); !why.empty())
      return fail("trial " + std::to_string(t) + ": " + why);
    // 5. On trial 0, exhaustively verify every too-small sink & every truncated prefix
    if (t == 0 && opts.check_small_sinks)
      if (auto why = detail::check_small_sinks(orig, opts, ctx, wire2); !why.empty()) return fail(why);
    if (t == 0 && opts.check_truncations)
      if (auto why = detail::check_truncations<T>(opts, wire1); !why.empty()) return fail(why);
    ++rep.trials_passed;
  }
  return rep;
}

}  // namespace nanom::test

#endif  // NANOM_TESTING_HPP_INCLUDED
