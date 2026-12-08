// SPDX-License-Identifier: Apache-2.0
// nanom/emit.hpp — WRITE fixed-layout described structs: the inverse of strct<T>() / overlay<T>().
//
// The same description that parses a header writes it, field by field and bit by bit:
//
//   struct udp_hdr { nm::be<u16> src_port, dst_port, length, checksum; };
//   NANOM_DESCRIBE(udp_hdr, src_port, dst_port, length, checksum);
//
//   auto bytes = nm::to_bytes(hdr);                    // std::array<std::byte, 8>, constexpr
//   auto n = nm::emit(hdr, out_span);                  // into a buffer (never written past)
//   auto m = nm::emit_frame(hdr, payload, sink);       // header + payload into any byte_sink
//
// Fields are written exactly as strct<T>() reads them: be<> / le<> keep their wire bytes, plain
// scalars use the `dflt` byte order, ubits / ibits are packed msb0 or lsb0 at their compile-time
// bit offsets, arrays and nested described structs recurse. So strct(emit(x)) == x, and for any
// byte string b of the right size, emit(strct(b)) == b.
//
// Computed fields (binrw's `calc`): specialize nm::computed<T> to derive fields while writing —
// lengths from the payload, checksums over the encoded bytes:
//
//   template <> struct nm::computed<udp_hdr> {
//     static constexpr auto fields = std::tuple{
//       nm::calc<"length">([](const udp_hdr&, const nm::emit_ctx& c) { return 8 + c.payload.size(); }),
//       nm::checksum<"checksum">([](std::span<const std::byte> hdr, const nm::emit_ctx& c) { ... }),
//     };
//   };
//
//   calc<"f">(fn(const T&, const emit_ctx&))        runs before encoding (in order);
//   checksum<"f">(fn(bytes, const emit_ctx&))       runs after, over the encoded struct with field
//                                                   f zeroed, then f is written in place.
// A computed value is range-checked into its field (a length that does not fit a be<u16> is an
// error, never a truncation). verify_computed(bytes, ctx) checks stored values on the read side.
//
// Errors (encode_error, see nanom/sink.hpp): a ubits / ibits value outside its N bits, a computed
// value that does not fit its field, an output buffer smaller than wire_size_v<T>, a sink that
// refuses bytes. Reading code never includes this header.
#ifndef NANOM_EMIT_HPP_INCLUDED
#define NANOM_EMIT_HPP_INCLUDED

#include "reflect.hpp"
#include "sink.hpp"

#include <tuple>

namespace nanom {

// ---------------------------------------------------------------------------
// 43. computed fields
// ---------------------------------------------------------------------------

/// What computed fields may look at: the bytes written after the struct (a frame's payload).
struct emit_ctx {
  std::span<const std::byte> payload{};
};

/// A context that writes the struct's own value for the named computed fields instead of computing
/// them: `nm::keep<"checksum">()` or `nm::keep<"length">(my_ctx)`. For negative tests (a wrong
/// length or checksum on purpose); every other computed field is still computed, so a checksum
/// covers the deliberately wrong length. Derives from Ctx, so calc / checksum functions written
/// for Ctx accept it unchanged.
template <class Ctx, fixed_string... Names>
struct keep_ctx : Ctx {};

template <fixed_string... Names, class Ctx = emit_ctx>
constexpr keep_ctx<Ctx, Names...> keep(const Ctx& ctx = Ctx{}) {
  return {ctx};
}

template <fixed_string Name, class Fn>
struct calc_t {
  static constexpr auto name = Name;
  Fn fn;
};
template <fixed_string Name, class Fn>
struct checksum_t {
  static constexpr auto name = Name;
  Fn fn;
};
/// A field computed from the value and the context before encoding: fn(const T&, const emit_ctx&).
template <fixed_string Name, class Fn>
constexpr calc_t<Name, Fn> calc(Fn fn) { return {fn}; }
/// A field computed from the encoded struct (with this field zeroed) and the context:
/// fn(std::span<const std::byte>, const emit_ctx&).
template <fixed_string Name, class Fn>
constexpr checksum_t<Name, Fn> checksum(Fn fn) { return {fn}; }

/// Specialize with `static constexpr auto fields = std::tuple{calc<"…">(…), checksum<"…">(…)};`.
template <class T>
struct computed {
  static constexpr auto fields = std::tuple<>{};
};

namespace detail {

template <class T> struct is_calc : std::false_type {};
template <fixed_string N, class F> struct is_calc<calc_t<N, F>> : std::true_type {};
template <class T> struct is_checksum : std::false_type {};
template <fixed_string N, class F> struct is_checksum<checksum_t<N, F>> : std::true_type {};

/// Does context type Ctx ask to keep (not compute) the field called Name?
template <class Ctx, fixed_string Name> inline constexpr bool kept_v = false;
template <class Ctx, fixed_string... Names, fixed_string Name>
inline constexpr bool kept_v<keep_ctx<Ctx, Names...>, Name> = ((Names.sv() == Name.sv()) || ...);

// ---- bit writing: the exact inverse of read_bits ------------------------------------------------
constexpr void write_bits(std::byte* p, std::size_t bitoff, unsigned n, std::uint64_t v, bit_order ord) {
  std::byte* q = p + bitoff / 8;
  std::size_t bit = bitoff % 8;
  for (unsigned got = 0; got < n;) {
    const unsigned avail = unsigned(8 - bit);
    const unsigned use = std::min(avail, n - got);
    const unsigned mask = (1u << use) - 1;
    unsigned piece, shift;
    if (ord == bit_order::msb0) {
      piece = unsigned(v >> (n - got - use)) & mask;  // the next `use` bits from the top
      shift = avail - use;
    } else {
      piece = unsigned(v >> got) & mask;              // the next `use` bits from the bottom
      shift = unsigned(bit);
    }
    const unsigned keep = ~(mask << shift) & 0xffu;
    *q = std::byte((unsigned(std::uint8_t(*q)) & keep) | (piece << shift));
    got += use;
    bit += use;
    if (bit == 8) {
      bit = 0;
      ++q;
    }
  }
}

template <class U>
NANOM_ALWAYS_INLINE constexpr void store_uint(std::byte* q, U u, std::size_t nbytes, std::endian order) {
  if consteval {
    for (std::size_t i = 0; i < nbytes; ++i) {
      const std::size_t sh = order == std::endian::big ? 8 * (nbytes - 1 - i) : 8 * i;
      q[i] = std::byte(std::uint8_t(u >> sh));
    }
  } else {
    if (nbytes == sizeof(U)) {
      if constexpr (sizeof(U) > 1) {
        if (order != std::endian::native) u = std::byteswap(u);
      }
      std::memcpy(q, &u, sizeof(U));
    } else {
      for (std::size_t i = 0; i < nbytes; ++i) {
        const std::size_t sh = order == std::endian::big ? 8 * (nbytes - 1 - i) : 8 * i;
        q[i] = std::byte(std::uint8_t(u >> sh));
      }
    }
  }
}

template <class T>
inline constexpr bool has_computed_v =
    std::tuple_size_v<std::remove_cvref_t<decltype(computed<T>::fields)>> > 0;

// [adv:requires-expression] docs/ADVANCED_CPP.md#requires-expression
template <class F>
consteval bool has_bitfields_v() {
  if constexpr (CustomWireCodec<F>) {
    return has_bitfields_v<typename wire_codec<std::remove_cvref_t<F>>::wire_type>();
  } else if constexpr (requires { F::order; F::bits; }) {
    return true;
  } else if constexpr (Described<F>) {
    bool any = false;
    for_each_field<F>([&](auto f) {
      if (has_bitfields_v<member_t<decltype(f)::mem_ptr>>()) any = true;
    });
    return any;
  } else if constexpr (is_std_array_v<F>) {
    return has_bitfields_v<typename F::value_type>();
  } else {
    return false;
  }
}

template <class R>
struct is_codec_expected : std::false_type {};
template <class T, class E>
struct is_codec_expected<expected<T, E>> : std::true_type {};

template <class F>
consteval bool field_emit_can_fail() {
  if constexpr (CustomWireCodec<F>) {
    using C = wire_codec<std::remove_cvref_t<F>>;
    using R = decltype(C::encode(std::declval<const F&>()));
    return is_codec_expected<std::remove_cvref_t<R>>::value || field_emit_can_fail<typename C::wire_type>();
  } else if constexpr (requires { F::order; F::bits; }) {
    return F::bits < 64;
  } else if constexpr (Described<F>) {
    bool any = false;
    for_each_field<F>([&](auto f) {
      if (field_emit_can_fail<member_t<decltype(f)::mem_ptr>>()) any = true;
    });
    return any;
  } else if constexpr (is_std_array_v<F>) {
    return field_emit_can_fail<typename F::value_type>();
  } else {
    return false;
  }
}

template <Described T>
inline constexpr bool emit_can_fail_v = has_computed_v<T> || field_emit_can_fail<T>();

template <Described T, std::size_t BaseBitOff>
NANOM_ALWAYS_INLINE constexpr void zero_struct_bitfields(std::byte* p);

template <class F, std::size_t BitOff>
NANOM_ALWAYS_INLINE constexpr void zero_field_bitfields(std::byte* p) {
  if constexpr (CustomWireCodec<F>) {
    zero_field_bitfields<typename wire_codec<std::remove_cvref_t<F>>::wire_type, BitOff>(p);
  } else if constexpr (requires { F::order; F::bits; }) {
    constexpr std::size_t first_byte = BitOff / 8;
    constexpr std::size_t last_byte = (BitOff + F::bits - 1) / 8;
    for (std::size_t b = first_byte; b <= last_byte; ++b) p[b] = std::byte{0};
  } else if constexpr (Described<F>) {
    if constexpr (has_bitfields_v<F>()) zero_struct_bitfields<F, BitOff>(p);
  } else if constexpr (is_std_array_v<F>) {
    if constexpr (has_bitfields_v<typename F::value_type>()) {
      constexpr std::size_t eb = wire<typename F::value_type>::bits;
      [&]<std::size_t... J>(std::index_sequence<J...>) {
        (zero_field_bitfields<typename F::value_type, BitOff + J * eb>(p), ...);
      }(std::make_index_sequence<std::tuple_size_v<F>>{});
    }
  }
}

template <Described T, std::size_t BaseBitOff, std::size_t... I>
NANOM_ALWAYS_INLINE constexpr void zero_struct_bitfields_impl(std::byte* p,
                                                              std::index_sequence<I...>) {
  constexpr auto fs = describe<T>::fields();
  constexpr auto offs = field_bit_offsets<T>();
  (zero_field_bitfields<member_t<std::tuple_element_t<I, decltype(fs)>::mem_ptr>,
                        BaseBitOff + offs[I]>(p),
   ...);
}

template <Described T, std::size_t BaseBitOff>
NANOM_ALWAYS_INLINE constexpr void zero_struct_bitfields(std::byte* p) {
  zero_struct_bitfields_impl<T, BaseBitOff>(p, std::make_index_sequence<field_count_v<T>>{});
}

template <std::size_t BitOff, unsigned N, bit_order Ord, bool AssumeZero>
NANOM_ALWAYS_INLINE constexpr void write_bits_at(std::byte* p, std::uint64_t raw) {
  if constexpr (Ord == bit_order::msb0 && ((BitOff % 8) + N) <= 64u) {
    constexpr unsigned startbit = unsigned(BitOff % 8);
    constexpr unsigned nbytes = (startbit + N + 7) / 8;
    constexpr unsigned shift = nbytes * 8 - startbit - N;
    std::byte* q = p + BitOff / 8;
    const std::uint64_t shifted = raw << shift;
    if constexpr (AssumeZero) {
      for (unsigned i = 0; i < nbytes; ++i)
        q[i] = std::byte(std::uint8_t(q[i]) | std::uint8_t(shifted >> (8 * (nbytes - 1 - i))));
    } else {
      constexpr std::uint64_t mask =
          (N == 64 ? ~std::uint64_t(0) : ((std::uint64_t(1) << N) - 1)) << shift;
      for (unsigned i = 0; i < nbytes; ++i) {
        const std::uint8_t m = std::uint8_t(mask >> (8 * (nbytes - 1 - i)));
        const std::uint8_t s = std::uint8_t(shifted >> (8 * (nbytes - 1 - i)));
        q[i] = std::byte((std::uint8_t(q[i]) & ~m) | s);
      }
    }
  } else if constexpr (Ord == bit_order::lsb0 && ((BitOff % 8) + N) <= 64u) {
    constexpr unsigned startbit = unsigned(BitOff % 8);
    constexpr unsigned nbytes = (startbit + N + 7) / 8;
    std::byte* q = p + BitOff / 8;
    const std::uint64_t shifted = raw << startbit;
    if constexpr (AssumeZero) {
      for (unsigned i = 0; i < nbytes; ++i)
        q[i] = std::byte(std::uint8_t(q[i]) | std::uint8_t(shifted >> (8 * i)));
    } else {
      constexpr std::uint64_t mask =
          (N == 64 ? ~std::uint64_t(0) : ((std::uint64_t(1) << N) - 1)) << startbit;
      for (unsigned i = 0; i < nbytes; ++i) {
        const std::uint8_t m = std::uint8_t(mask >> (8 * i));
        const std::uint8_t s = std::uint8_t(shifted >> (8 * i));
        q[i] = std::byte((std::uint8_t(q[i]) & ~m) | s);
      }
    }
  } else {
    write_bits(p, BitOff, N, raw, Ord);
  }
}

template <class F>
constexpr const char* emit_field(const F& v, std::byte* p, std::size_t bitoff, std::endian dflt);

template <Described T, std::size_t BaseBitOff, bool AssumeZero>
NANOM_ALWAYS_INLINE constexpr bool emit_fields_at(const T& v, std::byte* p, std::endian dflt,
                                                  const char*& err, std::string_view& bad_field);

/// Write one field value at compile-time bit offset BitOff (inverse of assign_field_at).
template <class F, std::size_t BitOff, bool AssumeZero = false>
NANOM_ALWAYS_INLINE constexpr const char* emit_field_at(const F& v, std::byte* p, std::endian dflt,
                                                        std::string_view& bad_field) {
  if constexpr (CustomWireCodec<F>) {
    using C = wire_codec<std::remove_cvref_t<F>>;
    using W = typename C::wire_type;
    auto enc = C::encode(v);
    if constexpr (is_codec_expected<std::remove_cvref_t<decltype(enc)>>::value) {
      if (!enc) [[unlikely]] return enc.error();
      W w = W(*enc);
      return emit_field_at<W, BitOff, AssumeZero>(w, p, dflt, bad_field);
    } else {
      W w = W(enc);
      return emit_field_at<W, BitOff, AssumeZero>(w, p, dflt, bad_field);
    }
  } else if constexpr (requires { v.raw; typename F::value_type; F::order; }) {  // be / le: wire bytes
    if consteval {
      for (std::size_t i = 0; i < v.raw.size(); ++i) p[BitOff / 8 + i] = v.raw[i];
    } else {
      std::memcpy(p + BitOff / 8, v.raw.data(), v.raw.size());
    }
    return nullptr;
  } else if constexpr (requires { F::order; F::bits; }) {  // ubits / ibits
    using VT = typename F::value_type;
    constexpr unsigned N = F::bits;
    std::uint64_t raw;
    if constexpr (std::is_signed_v<VT>) {
      const std::int64_t s = std::int64_t(v.v);
      raw = std::uint64_t(s);
      if constexpr (N < 64) {
        constexpr std::int64_t lo = -(std::int64_t(1) << (N - 1)),
                               hi = (std::int64_t(1) << (N - 1)) - 1;
        if (s < lo || s > hi) [[unlikely]] return "a value outside its signed bit field";
        raw &= (std::uint64_t(1) << N) - 1;
      }
    } else {
      raw = std::uint64_t(v.v);
      if constexpr (N < 64)
        if ((raw >> N) != 0) [[unlikely]] return "a value wider than its bit field";
    }
    write_bits_at<BitOff, N, F::order, AssumeZero>(p, raw);
    return nullptr;
  } else if constexpr (is_byte_array_v<F>) {
    if consteval {
      for (std::size_t i = 0; i < v.size(); ++i) p[BitOff / 8 + i] = std::byte(v[i]);
    } else {
      std::memcpy(p + BitOff / 8, v.data(), v.size());
    }
    return nullptr;
  } else if constexpr (is_std_array_v<F>) {
    using E = typename F::value_type;
    constexpr std::size_t eb = wire<E>::bits;
    for (std::size_t i = 0; i < v.size(); ++i)
      if (const char* e = emit_field<E>(v[i], p, BitOff + i * eb, dflt)) [[unlikely]] return e;
    return nullptr;
  } else if constexpr (std::integral<F> || std::floating_point<F>) {
    using U = uint_for_bytes<sizeof(F)>;
    store_uint(p + BitOff / 8, std::bit_cast<U>(v), sizeof(F), dflt);
    return nullptr;
  } else {  // nested described struct
    const char* err = nullptr;
    if (!emit_fields_at<F, BitOff, AssumeZero>(v, p, dflt, err, bad_field)) [[unlikely]] return err;
    return nullptr;
  }
}

/// Write one field value at runtime bitoff (used for non-byte std::array elements).
template <class F>
constexpr const char* emit_field(const F& v, std::byte* p, std::size_t bitoff, std::endian dflt) {
  if constexpr (CustomWireCodec<F>) {
    using C = wire_codec<std::remove_cvref_t<F>>;
    using W = typename C::wire_type;
    auto enc = C::encode(v);
    if constexpr (is_codec_expected<std::remove_cvref_t<decltype(enc)>>::value) {
      if (!enc) [[unlikely]] return enc.error();
      W w = W(*enc);
      return emit_field<W>(w, p, bitoff, dflt);
    } else {
      W w = W(enc);
      return emit_field<W>(w, p, bitoff, dflt);
    }
  } else if constexpr (requires { v.raw; typename F::value_type; F::order; }) {  // be / le: wire bytes
    if consteval {
      for (std::size_t i = 0; i < v.raw.size(); ++i) p[bitoff / 8 + i] = v.raw[i];
    } else {
      std::memcpy(p + bitoff / 8, v.raw.data(), v.raw.size());
    }
    return nullptr;
  } else if constexpr (requires { F::order; F::bits; }) {  // ubits / ibits
    using VT = typename F::value_type;
    constexpr unsigned N = F::bits;
    std::uint64_t raw;
    if constexpr (std::is_signed_v<VT>) {
      const std::int64_t s = std::int64_t(v.v);
      raw = std::uint64_t(s);
      if constexpr (N < 64) {
        constexpr std::int64_t lo = -(std::int64_t(1) << (N - 1)),
                               hi = (std::int64_t(1) << (N - 1)) - 1;
        if (s < lo || s > hi) [[unlikely]] return "a value outside its signed bit field";
        raw &= (std::uint64_t(1) << N) - 1;
      }
    } else {
      raw = std::uint64_t(v.v);
      if constexpr (N < 64)
        if ((raw >> N) != 0) [[unlikely]] return "a value wider than its bit field";
    }
    write_bits(p, bitoff, N, raw, F::order);
    return nullptr;
  } else if constexpr (is_byte_array_v<F>) {
    if consteval {
      for (std::size_t i = 0; i < v.size(); ++i) p[bitoff / 8 + i] = std::byte(v[i]);
    } else {
      std::memcpy(p + bitoff / 8, v.data(), v.size());
    }
    return nullptr;
  } else if constexpr (is_std_array_v<F>) {
    using E = typename F::value_type;
    constexpr std::size_t eb = wire<E>::bits;
    for (std::size_t i = 0; i < v.size(); ++i)
      if (const char* e = emit_field<E>(v[i], p, bitoff + i * eb, dflt)) [[unlikely]] return e;
    return nullptr;
  } else if constexpr (std::integral<F> || std::floating_point<F>) {
    using U = uint_for_bytes<sizeof(F)>;
    store_uint(p + bitoff / 8, std::bit_cast<U>(v), sizeof(F), dflt);
    return nullptr;
  } else {  // nested described struct
    const char* err = nullptr;
    std::string_view unused_bad;
    if (!emit_fields_at<F, 0, false>(v, p + bitoff / 8, dflt, err, unused_bad)) [[unlikely]] return err;
    return nullptr;
  }
}

template <class Fld, std::size_t BitOff, bool AssumeZero, class T>
NANOM_ALWAYS_INLINE constexpr bool emit_one_fld(const T& v, std::byte* p, std::endian dflt,
                                                const char*& err, std::string_view& bad_field) {
  using F = member_t<Fld::mem_ptr>;
  if (const char* e = emit_field_at<F, BitOff, AssumeZero>(v.*(Fld::mem_ptr), p, dflt, bad_field)) [[unlikely]] {
    err = e;
    if (bad_field.empty()) bad_field = Fld::name.sv();
    return false;
  }
  return true;
}

template <Described T, std::size_t BaseBitOff, bool AssumeZero, std::size_t... I>
NANOM_ALWAYS_INLINE constexpr bool emit_fields_impl(const T& v, std::byte* p, std::endian dflt,
                                                    const char*& err, std::string_view& bad_field,
                                                    std::index_sequence<I...>) {
  constexpr auto fs = describe<T>::fields();
  constexpr auto offs = field_bit_offsets<T>();
  return (emit_one_fld<std::tuple_element_t<I, decltype(fs)>, BaseBitOff + offs[I], AssumeZero>(
              v, p, dflt, err, bad_field) &&
          ...);
}

template <Described T, std::size_t BaseBitOff, bool AssumeZero>
NANOM_ALWAYS_INLINE constexpr bool emit_fields_at(const T& v, std::byte* p, std::endian dflt,
                                                  const char*& err, std::string_view& bad_field) {
  return emit_fields_impl<T, BaseBitOff, AssumeZero>(
      v, p, dflt, err, bad_field, std::make_index_sequence<field_count_v<T>>{});
}

/// Store an integer result into field type F, refusing a value that does not fit.
template <class F, class V>
constexpr bool set_computed(F& field, V value) {
  if constexpr (requires { field.raw; F::wire_bytes; typename F::value_type; F::order; }) {  // be_uint / le_uint
    using T = typename F::value_type;
    if (!std::in_range<std::uint64_t>(value)) return false;
    const auto u = std::uint64_t(value);
    if constexpr (F::wire_bytes < 8) {
      if ((u >> (8 * F::wire_bytes)) != 0) return false;
    }
    field.set(T(u));
    return true;
  } else if constexpr (requires { field.raw; typename F::value_type; F::order; }) {  // be / le
    using T = typename F::value_type;
    if (!std::in_range<T>(value)) return false;
    field.set(T(value));
    return true;
  } else if constexpr (requires { F::order; F::bits; }) {  // ubits / ibits
    using VT = typename F::value_type;
    constexpr unsigned N = F::bits;
    if constexpr (std::is_signed_v<VT>) {
      if (!std::in_range<std::int64_t>(value)) return false;
      if constexpr (N < 64) {
        const auto s = std::int64_t(value);
        if (s < -(std::int64_t(1) << (N - 1)) || s > (std::int64_t(1) << (N - 1)) - 1) return false;
      }
    } else {
      if (!std::in_range<std::uint64_t>(value)) return false;
      if constexpr (N < 64)
        if ((std::uint64_t(value) >> N) != 0) return false;
    }
    field.v = VT(value);
    return true;
  } else if constexpr (std::integral<F>) {
    if (!std::in_range<F>(value)) return false;
    field = F(value);
    return true;
  } else {
    static_assert(sizeof(F) == 0, "nanom: a computed field must be an integer, be<>/le<> or bit field");
  }
}

template <class T, fixed_string Name>
constexpr auto& field_ref(T& v) {
  constexpr std::size_t I = field_index<T, Name>();
  static_assert(I != std::size_t(-1), "nanom: computed<T> names a field T does not have");
  using FD = std::remove_cvref_t<decltype(std::get<I>(describe<T>::fields()))>;
  return v.*(FD::mem_ptr);
}

template <class Fn, class T, class Ctx>
NANOM_ALWAYS_INLINE constexpr auto invoke_calc(const Fn& fn, const T& v, const Ctx& ctx) {
  if constexpr (std::invocable<const Fn&, const T&, const Ctx&>) return fn(v, ctx);
  else return fn(v);
}

template <class Fn, class Ctx>
NANOM_ALWAYS_INLINE constexpr auto invoke_checksum(const Fn& fn, std::span<const std::byte> wire,
                                                   const Ctx& ctx) {
  if constexpr (std::invocable<const Fn&, std::span<const std::byte>, const Ctx&>) return fn(wire, ctx);
  else return fn(wire);
}

/// emit_struct step 1: apply the calc<> fields of computed<T> to v, in order (fields named in a
/// keep<...>() ctx keep their value). Returns the first field whose value does not fit, or "".
template <class T, class Ctx>
NANOM_ALWAYS_INLINE constexpr std::string_view apply_calcs(T& v, const Ctx& ctx) {
  std::string_view bad;
  std::apply(
      [&](const auto&... spec) {
        (
            [&] {
              using S = std::remove_cvref_t<decltype(spec)>;
              if constexpr (is_calc<S>::value && !kept_v<Ctx, S::name>) {
                if (bad.empty() &&
                    !set_computed(field_ref<T, S::name>(v), invoke_calc(spec.fn, std::as_const(v), ctx)))
                  bad = S::name.sv();
              }
            }(),
            ...);
      },
      computed<T>::fields);
  return bad;
}

/// emit_struct step 3: each checksum<> field is computed over the encoding p[0, size) with that
/// field zeroed, then written in place. Returns the first field that does not fit, or "".
template <class T, class Ctx>
NANOM_ALWAYS_INLINE constexpr std::string_view apply_checksums(T& v, std::byte* p, std::endian dflt,
                                                               const Ctx& ctx) {
  constexpr auto offs = field_bit_offsets<T>();
  std::string_view bad;
  std::apply(
      [&](const auto&... spec) {
        (
            [&] {
              using S = std::remove_cvref_t<decltype(spec)>;
              if constexpr (is_checksum<S>::value && !kept_v<Ctx, S::name>) {
                if (!bad.empty()) return;
                constexpr std::size_t I = field_index<T, S::name>();
                static_assert(I != std::size_t(-1), "nanom: computed<T> names a field T does not have");
                using F = field_type_at<T, I>;
                auto& fld = field_ref<T, S::name>(v);
                F zero{};
                std::string_view unused_bad;
                (void)emit_field_at<F, offs[I], false>(zero, p, dflt, unused_bad);
                auto sum = invoke_checksum(spec.fn, std::span<const std::byte>(p, wire_size_v<T>), ctx);
                if (!set_computed(fld, sum) || emit_field_at<F, offs[I], false>(fld, p, dflt, unused_bad))
                  bad = S::name.sv();
              }
            }(),
            ...);
      },
      computed<T>::fields);
  return bad;
}

/// emit_struct step 2: encode every field of v at p, as it is.
template <class T>
NANOM_ALWAYS_INLINE constexpr expected<std::size_t, encode_error> emit_fields(const T& v, std::byte* p,
                                                                             std::endian dflt) {
  if constexpr (has_bitfields_v<T>()) zero_struct_bitfields<T, 0>(p);
  const char* err = nullptr;
  std::string_view bad_field;
  if (!emit_fields_at<T, 0, true>(v, p, dflt, err, bad_field)) [[unlikely]]
    return unexpected<encode_error>(encode_error{err, describe<T>::name(), bad_field});
  return wire_size_v<T>;
}

/// Encode v (computed fields applied) into exactly wire_size_v<T> bytes at p.
template <Described T, class Ctx = emit_ctx>
NANOM_ALWAYS_INLINE constexpr expected<std::size_t, encode_error> emit_struct(
    const T& value, std::byte* p, std::endian dflt, const Ctx& ctx) {
  static_assert(layout_ok<T>(),
                "nanom: bit fields must pack to byte boundaries, every non-bit field must start byte-aligned, "
                "and msb0 / lsb0 runs must not share a byte");
  if constexpr (!has_computed_v<T>) {
    (void)ctx;
    return emit_fields(value, p, dflt);
  } else {
    constexpr const char* too_wide = "a computed value that does not fit its field";
    T v = value;
    if (auto bad = apply_calcs(v, ctx); !bad.empty()) [[unlikely]]            // 1. lengths, counts...
      return unexpected<encode_error>(encode_error{too_wide, describe<T>::name(), bad});
    if (auto r = emit_fields(v, p, dflt); !r) [[unlikely]] return r;            // 2. every field
    if (auto bad = apply_checksums(v, p, dflt, ctx); !bad.empty()) [[unlikely]]  // 3. checksums
      return unexpected<encode_error>(encode_error{too_wide, describe<T>::name(), bad});
    return wire_size_v<T>;
  }
}

/// Reset computed field K of v to its zero value (zero fits every field).
template <class T, std::size_t K>
constexpr void zero_computed_field(T& v) {
  using S = std::remove_cvref_t<std::tuple_element_t<K, std::remove_cvref_t<decltype(computed<T>::fields)>>>;
  constexpr std::size_t I = field_index<T, S::name>();
  static_assert(I != std::size_t(-1), "nanom: computed<T> names a field T does not have");
  field_ref<T, S::name>(v) = field_type_at<T, I>{};
}
template <class T, std::size_t... Ks>
constexpr void zero_computed_fields(T& v, std::index_sequence<Ks...>) {
  (zero_computed_field<T, Ks>(v), ...);
}

/// Validate every field of v that is not computed, without a payload: the computed fields are
/// zeroed first and the rest are encoded into a scratch buffer exactly as emit_struct would. Used
/// where the size of an encoding is needed before its payload exists (craft::size_of on a frame
/// whose header has computed fields), so that sizing refuses the same out-of-range values that
/// writing does. (Plain index recursion rather than std::apply over the computed specs: clang 18
/// crashes computing std::apply's noexcept over those generic lambdas.)
template <Described T>
constexpr expected<std::size_t, encode_error> check_noncomputed_fields(const T& value,
                                                                       std::endian dflt) {
  T v = value;
  if constexpr (has_computed_v<T>)
    zero_computed_fields(
        v, std::make_index_sequence<std::tuple_size_v<std::remove_cvref_t<decltype(computed<T>::fields)>>>{});
  std::array<std::byte, wire_size_v<T>> tmp{};
  if constexpr (has_bitfields_v<T>()) zero_struct_bitfields<T, 0>(tmp.data());
  const char* err = nullptr;
  std::string_view bad_field;
  if (!emit_fields_at<T, 0, true>(v, tmp.data(), dflt, err, bad_field)) [[unlikely]]
    return unexpected<encode_error>(encode_error{err, describe<T>::name(), bad_field});
  return wire_size_v<T>;
}

}  // namespace detail

// ---------------------------------------------------------------------------
// 44. emit / to_bytes / to_bytes_exact / emit_frame / verify_computed / mut_view
// ---------------------------------------------------------------------------

/// The wire bytes of v (computed fields applied). Usable in constant expressions.
template <Described T, class Ctx = emit_ctx>
constexpr expected<std::array<std::byte, wire_size_v<T>>, encode_error> to_bytes(
    const T& v, const Ctx& ctx = Ctx{}, std::endian dflt = std::endian::native) {
  std::array<std::byte, wire_size_v<T>> out{};
  auto r = detail::emit_struct(v, out.data(), dflt, ctx);
  if (!r) return unexpected<encode_error>(r.error());
  return out;
}

/// Infallible constexpr wire bytes for structs with no computed fields and no narrow (<64-bit)
/// bit fields — returns std::array<std::byte, wire_size_v<T>> directly with no expected wrapper.
template <Described T>
  requires(!detail::emit_can_fail_v<T>)
constexpr std::array<std::byte, wire_size_v<T>> to_bytes_exact(
    const T& v, std::endian dflt = std::endian::native) {
  static_assert(detail::layout_ok<T>(),
                "nanom: bit fields must pack to byte boundaries, every non-bit field must start byte-aligned, "
                "and msb0 / lsb0 runs must not share a byte");
  std::array<std::byte, wire_size_v<T>> out{};
  const char* err = nullptr;
  std::string_view bad;
  if constexpr (detail::has_bitfields_v<T>()) detail::zero_struct_bitfields<T, 0>(out.data());
  (void)detail::emit_fields_at<T, 0, true>(v, out.data(), dflt, err, bad);
  return out;
}

/// Encode v into the start of `out` (which must hold wire_size_v<T> bytes); returns the size.
template <Described T, class Ctx = emit_ctx>
constexpr expected<std::size_t, encode_error> emit(const T& v, std::span<std::byte> out,
                                                   const Ctx& ctx = Ctx{},
                                                   std::endian dflt = std::endian::native) {
  if (out.size() < wire_size_v<T>)
    return unexpected<encode_error>(encode_error{"an output buffer smaller than the struct", describe<T>::name(), {}});
  return detail::emit_struct(v, out.data(), dflt, ctx);
}

/// Encode v into any byte sink. Encodes directly into span_sink's buffer without an intermediate copy.
template <Described T, byte_sink S, class Ctx = emit_ctx>
expected<std::size_t, encode_error> emit_to(const T& v, S& sink, const Ctx& ctx = Ctx{},
                                            std::endian dflt = std::endian::native) {
  constexpr std::size_t need = wire_size_v<T>;
  if constexpr (std::is_same_v<S, span_sink>) {
    if (need > sink.out.size() - sink.used)
      return unexpected<encode_error>(encode_error{"the sink refused the bytes (full or failed)", describe<T>::name(), {}});
    auto r = detail::emit_struct(v, sink.out.data() + sink.used, dflt, ctx);
    if (!r) return r;
    sink.used += need;
    return need;
  } else {
    std::array<std::byte, need> buf;
    auto r = detail::emit_struct(v, buf.data(), dflt, ctx);
    if (!r) return r;
    if (!sink.put(buf.data(), need))
      return unexpected<encode_error>(encode_error{"the sink refused the bytes (full or failed)", describe<T>::name(), {}});
    return need;
  }
}

/// A frame: v (with computed fields seeing `payload`), then the payload itself, passed to the sink
/// as is (no copy). Returns the total bytes written.
template <Described T, byte_sink S>
expected<std::size_t, encode_error> emit_frame(const T& v, std::span<const std::byte> payload, S& sink,
                                               std::endian dflt = std::endian::native) {
  auto n = emit_to(v, sink, emit_ctx{payload}, dflt);
  if (!n) return n;
  if (!payload.empty() && !sink.put(payload.data(), payload.size()))
    return unexpected<encode_error>(encode_error{"the sink refused the bytes (full or failed)", describe<T>::name(), {}});
  return *n + payload.size();
}

/// Read side: do the computed fields stored in `wire` (wire_size_v<T> bytes) match what writing the
/// decoded value would compute? (A received IPv4 header's checksum and total length, say.)
template <Described T, class Ctx = emit_ctx>
constexpr bool verify_computed(std::span<const std::byte> wire, const Ctx& ctx = Ctx{},
                               std::endian dflt = std::endian::native) {
  if (wire.size() < wire_size_v<T>) return false;
  auto v = strct<T>(dflt)(from(wire));
  if (!v) return false;
  auto again = to_bytes(v->value, ctx, dflt);
  if (!again) return false;
  for (std::size_t i = 0; i < wire_size_v<T>; ++i)
    if ((*again)[i] != wire[i]) return false;
  return true;
}

/// Zero-copy mutable overlay over an existing wire buffer — the write-side twin of view<T>.
/// Supports single-field in-place patching via set<"field">(val) at compile-time BitOff
/// and in-place recompute(ctx) for computed<T> calc & checksum fields.
template <Described T>
struct mut_view {
  std::byte*  p    = nullptr;
  std::endian dflt = std::endian::native;

  constexpr bool valid() const noexcept { return p != nullptr; }
  constexpr std::span<std::byte> raw() const noexcept { return {p, wire_size_v<T>}; }
  constexpr view<T> as_view() const noexcept { return view<T>{p, dflt}; }

  /// Read a field by name; nested Described structs return mut_view<Inner>, byte arrays return mutable span.
  template <fixed_string Name>
  constexpr auto get() const {
    detail::guard_view_pointer(p);
    constexpr std::size_t I = detail::field_index<T, Name>();
    if constexpr (I == std::size_t(-1)) {
      detail::diagnose_unknown_field<Name>(describe<T>::fields());
    } else {
      using F = detail::field_type_at<T, I>;
      constexpr std::size_t off = detail::field_bit_offsets<T>()[I];
      if constexpr (Described<F> && !CustomWireCodec<F>) {
        return mut_view<F>{p + off / 8, dflt};
      } else if constexpr (detail::is_byte_array_v<F>) {
        return std::span<typename F::value_type, std::tuple_size_v<F>>(
            reinterpret_cast<typename F::value_type*>(p + off / 8), std::tuple_size_v<F>);
      } else {
        return detail::decode_field_at<F, off>(p, dflt);
      }
    }
  }

  /// Patch ONLY the named field in place at its compile-time BitOff (range-checked).
  template <fixed_string Name, class V>
  constexpr expected<unit, encode_error> set(const V& val) const {
    detail::guard_view_pointer(p);
    constexpr std::size_t I = detail::field_index<T, Name>();
    if constexpr (I == std::size_t(-1)) {
      detail::diagnose_unknown_field<Name>(describe<T>::fields());
      return unit{};
    } else {
      using F = detail::field_type_at<T, I>;
      using RV = std::remove_cvref_t<V>;
      constexpr std::size_t off = detail::field_bit_offsets<T>()[I];
      std::string_view bad_field;
      const char* err = nullptr;
      if constexpr (std::same_as<RV, F>) {
        err = detail::emit_field_at<F, off, false>(val, p, dflt, bad_field);
      } else if constexpr (requires { F::order; F::bits; }) {
        using VT = typename F::value_type;
        constexpr unsigned N = F::bits;
        if constexpr (std::same_as<RV, bool>) {
          F tmp{VT(val ? 1 : 0)};
          err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
        } else if constexpr (std::is_signed_v<VT>) {
          if (!std::in_range<std::int64_t>(val)) {
            err = "a value outside its signed bit field";
          } else {
            const auto s = std::int64_t(val);
            if constexpr (N < 64) {
              constexpr std::int64_t lo = -(std::int64_t(1) << (N - 1)),
                                     hi = (std::int64_t(1) << (N - 1)) - 1;
              if (s < lo || s > hi) err = "a value outside its signed bit field";
            }
            if (!err) {
              F tmp{VT(s)};
              err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
            }
          }
        } else {
          if (!std::in_range<std::uint64_t>(val)) {
            err = "a value wider than its bit field";
          } else {
            const auto u = std::uint64_t(val);
            if constexpr (N < 64) {
              if ((u >> N) != 0) err = "a value wider than its bit field";
            }
            if (!err) {
              F tmp{VT(u)};
              err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
            }
          }
        }
      } else if constexpr (requires { typename F::value_type; F::wire_bytes; F::order; }) {
        F tmp{};
        if constexpr (std::same_as<RV, bool>) {
          tmp.set(typename F::value_type(val ? 1 : 0));
          err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
        } else if (!detail::set_computed(tmp, val)) {
          err = "a value that does not fit its wire integer field";
        } else {
          err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
        }
      } else if constexpr (requires { typename F::value_type; F::order; }) {
        using VT = typename F::value_type;
        if constexpr (std::integral<VT> && std::integral<RV> && !std::same_as<VT, bool> && !std::same_as<RV, bool>) {
          if (!std::in_range<VT>(val)) {
            err = "a value that does not fit its wire integer field";
          } else {
            F tmp{VT(val)};
            err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
          }
        } else {
          F tmp{VT(val)};
          err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
        }
      } else if constexpr (std::integral<F> && std::integral<RV> && !std::same_as<F, bool> && !std::same_as<RV, bool>) {
        if (!std::in_range<F>(val)) {
          err = "a value that does not fit its integer field";
        } else {
          F tmp = static_cast<F>(val);
          err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
        }
      } else {
        F tmp = static_cast<F>(val);
        err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
      }
      if (err) [[unlikely]]
        return unexpected<encode_error>(
            encode_error{err, describe<T>::name(), bad_field.empty() ? Name.sv() : bad_field});
      return unit{};
    }
  }

  /// Re-run computed<T> calc and checksum fields directly on the buffer in place.
  template <class Ctx = emit_ctx>
  constexpr expected<unit, encode_error> recompute(const Ctx& ctx = Ctx{}) const {
    detail::guard_view_pointer(p);
    if constexpr (!detail::has_computed_v<T>) {
      (void)ctx;
      return unit{};
    } else {
      constexpr std::size_t size = wire_size_v<T>;
      constexpr auto offs = detail::field_bit_offsets<T>();
      const auto& specs = computed<T>::fields;
      constexpr bool has_calc = []<class... Ss>(std::tuple<Ss...>) {
        return (detail::is_calc<Ss>::value || ...);
      }(specs);
      std::string_view bad;
      if constexpr (has_calc) {
        T v = detail::decode_struct_at<T, 0>(p, dflt);
        std::apply(
            [&](const auto&... spec) {
              (
                  [&] {
                    using S = std::remove_cvref_t<decltype(spec)>;
                    if constexpr (detail::is_calc<S>::value) {
                      if (!bad.empty()) return;
                      constexpr std::size_t I = detail::field_index<T, S::name>();
                      static_assert(I != std::size_t(-1), "nanom: computed<T> names a field T does not have");
                      using F = detail::field_type_at<T, I>;
                      auto& fld = detail::field_ref<T, S::name>(v);
                      std::string_view unused;
                      if (!detail::set_computed(fld, detail::invoke_calc(spec.fn, std::as_const(v), ctx)) ||
                          detail::emit_field_at<F, offs[I], false>(fld, p, dflt, unused))
                        bad = S::name.sv();
                    }
                  }(),
                  ...);
            },
            specs);
        if (!bad.empty()) [[unlikely]]
          return unexpected<encode_error>(
              encode_error{"a computed value that does not fit its field", describe<T>::name(), bad});
      }
      std::apply(
          [&](const auto&... spec) {
            (
                [&] {
                  using S = std::remove_cvref_t<decltype(spec)>;
                  if constexpr (detail::is_checksum<S>::value) {
                    if (!bad.empty()) return;
                    constexpr std::size_t I = detail::field_index<T, S::name>();
                    static_assert(I != std::size_t(-1), "nanom: computed<T> names a field T does not have");
                    using F = detail::field_type_at<T, I>;
                    F fld{};
                    std::string_view unused;
                    (void)detail::emit_field_at<F, offs[I], false>(fld, p, dflt, unused);
                    if (!detail::set_computed(fld, detail::invoke_checksum(spec.fn, std::span<const std::byte>(p, size), ctx)) ||
                        detail::emit_field_at<F, offs[I], false>(fld, p, dflt, unused))
                      bad = S::name.sv();
                  }
                }(),
                ...);
          },
          specs);
      if (!bad.empty()) [[unlikely]]
        return unexpected<encode_error>(
            encode_error{"a computed value that does not fit its field", describe<T>::name(), bad});
      return unit{};
    }
  }
};

/// Bounds-checked entry into a zero-copy mutable overlay over `out`.
template <Described T>
constexpr expected<mut_view<T>, encode_error> overlay_mut(
    std::span<std::byte> out, std::endian dflt = std::endian::native) {
  static_assert(detail::layout_ok<T>(),
                "nanom: bit fields must pack to byte boundaries, every non-bit field must start byte-aligned, "
                "and msb0 / lsb0 runs must not share a byte");
  if (out.size() < wire_size_v<T>)
    return unexpected<encode_error>(
        encode_error{"an output buffer smaller than the struct", describe<T>::name(), {}});
  return mut_view<T>{out.data(), dflt};
}

}  // namespace nanom

#endif  // NANOM_EMIT_HPP_INCLUDED
