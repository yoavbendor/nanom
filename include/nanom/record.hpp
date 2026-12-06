// SPDX-License-Identifier: Apache-2.0
// nanom/record.hpp — declarative two-way (parse + craft) variable-length & conditional structs.
//
// Fixed-size headers use strct<T>() / overlay<T>() / emit(). When a protocol message also has
// magic tags, length-prefixed payloads, counted arrays, or flag-gated optional extensions, define
// ONE NANOM_DESCRIBE struct and specialize nanom::record_rules<T>:
//
//   struct sensor_pkt {
//     std::array<std::uint8_t, 2> sync;
//     std::uint8_t                flags;
//     nm::be<std::uint16_t>       payload_len;
//     std::optional<ext_hdr>      ext;
//     std::vector<std::byte>      payload;
//   };
//   NANOM_DESCRIBE(sensor_pkt, sync, flags, payload_len, ext, payload);
//
//   template <> struct nm::record_rules<sensor_pkt> {
//     static constexpr auto rules = std::tuple{
//       nm::magic<"sync">(std::array<std::uint8_t, 2>{0xAA, 0x55}),
//       nm::present_if<"ext">([](const sensor_pkt& p) { return (p.flags & 1u) != 0; }),
//       nm::sized_by<"payload", "payload_len">(),
//     };
//   };
//
//   auto r  = nm::parse_record<sensor_pkt>()(in);   // real nanom::Parser, streaming-safe
//   auto n  = nm::emit_record(pkt, sink);           // auto-fills magic & length/count fields
//   auto sz = nm::record_size(pkt);                 // exact encoded byte size
//
// Opt-in header (depends on reflect.hpp + emit.hpp; never included by read-only nanom.hpp).
#ifndef NANOM_RECORD_HPP_INCLUDED
#define NANOM_RECORD_HPP_INCLUDED

#include "emit.hpp"
#include "reflect.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace nanom {

// ---------------------------------------------------------------------------
// Rule descriptors for nanom::record_rules<T>
// ---------------------------------------------------------------------------

template <fixed_string Field, class Val>
struct magic_rule {
  static constexpr auto field = Field;
  Val expected;
};

template <fixed_string Field, fixed_string LenField, class FromLen, class ToLen>
struct sized_by_rule {
  static constexpr auto field = Field;
  static constexpr auto len_field = LenField;
  FromLen from_len;
  ToLen to_len;
};

template <fixed_string Field, fixed_string CountField>
struct counted_by_rule {
  static constexpr auto field = Field;
  static constexpr auto count_field = CountField;
};

template <fixed_string Field, class Pred>
struct present_if_rule {
  static constexpr auto field = Field;
  Pred pred;
};

namespace detail {
struct identity_size_fn {
  constexpr std::size_t operator()(std::size_t n) const noexcept { return n; }
};
}  // namespace detail

/// Verify `Field == expected` on parse; auto-populate `Field = expected` on emit.
template <fixed_string Field, class Val>
constexpr magic_rule<Field, std::decay_t<Val>> magic(Val&& expected) {
  return {std::forward<Val>(expected)};
}

/// Bind byte-payload `Field` (std::vector<std::byte> or nm::bytes) to length field `LenField`.
template <fixed_string Field, fixed_string LenField>
constexpr sized_by_rule<Field, LenField, detail::identity_size_fn, detail::identity_size_fn> sized_by() {
  return {{}, {}};
}
/// Custom length mapping: `from_len(len_field_val) -> payload_bytes`, `to_len(payload_bytes) -> len_field_val`.
template <fixed_string Field, fixed_string LenField, class FromLen, class ToLen>
constexpr sized_by_rule<Field, LenField, std::decay_t<FromLen>, std::decay_t<ToLen>> sized_by(
    FromLen&& from_len, ToLen&& to_len) {
  return {std::forward<FromLen>(from_len), std::forward<ToLen>(to_len)};
}

/// Bind repeated field `Field` (std::vector<Elem>) to integer count field `CountField`.
template <fixed_string Field, fixed_string CountField>
constexpr counted_by_rule<Field, CountField> counted_by() {
  return {};
}

/// Gate `std::optional<Sub>` field `Field` on predicate `pred(const T&) -> bool`.
template <fixed_string Field, class Pred>
constexpr present_if_rule<Field, std::decay_t<Pred>> present_if(Pred&& pred) {
  return {std::forward<Pred>(pred)};
}

/// Specialize with `static constexpr auto rules = std::tuple{ ... };`.
template <class T>
struct record_rules {
  static constexpr auto rules = std::tuple<>{};
};

namespace detail {

template <class T> struct is_std_vector : std::false_type {};
template <class U, class A> struct is_std_vector<std::vector<U, A>> : std::true_type {};
template <class T> inline constexpr bool is_std_vector_v = is_std_vector<std::remove_cvref_t<T>>::value;

template <class T> struct is_std_optional : std::false_type {};
template <class U> struct is_std_optional<std::optional<U>> : std::true_type {};
template <class T> inline constexpr bool is_std_optional_v = is_std_optional<std::remove_cvref_t<T>>::value;

template <class T>
inline constexpr bool is_byte_vec_v =
    std::is_same_v<std::remove_cvref_t<T>, std::vector<std::byte>> ||
    std::is_same_v<std::remove_cvref_t<T>, std::vector<std::uint8_t>>;

template <class T>
inline constexpr bool is_bytes_view_v = std::is_same_v<std::remove_cvref_t<T>, bytes>;

template <class R> struct is_magic_rule : std::false_type {};
template <fixed_string F, class V> struct is_magic_rule<magic_rule<F, V>> : std::true_type {};

template <class R> struct is_sized_by_rule : std::false_type {};
template <fixed_string F, fixed_string L, class A, class B>
struct is_sized_by_rule<sized_by_rule<F, L, A, B>> : std::true_type {};

template <class R> struct is_counted_by_rule : std::false_type {};
template <fixed_string F, fixed_string C>
struct is_counted_by_rule<counted_by_rule<F, C>> : std::true_type {};

template <class R> struct is_present_if_rule : std::false_type {};
template <fixed_string F, class P>
struct is_present_if_rule<present_if_rule<F, P>> : std::true_type {};

template <Described T, fixed_string Name>
consteval bool record_has_field() {
  bool found = false;
  for_each_field<T>([&](auto f) {
    if (decltype(f)::name.sv() == Name.sv()) found = true;
  });
  return found;
}

template <Described T, class R>
consteval void validate_one_rule() {
  static_assert(record_has_field<T, R::field>(),
                "nanom::record_rules: rule references an unknown field name");
  if constexpr (is_sized_by_rule<R>::value) {
    static_assert(record_has_field<T, R::len_field>(),
                  "nanom::record_rules: sized_by references an unknown length field");
  } else if constexpr (is_counted_by_rule<R>::value) {
    static_assert(record_has_field<T, R::count_field>(),
                  "nanom::record_rules: counted_by references an unknown count field");
  }
}

template <Described T, class Tuple, std::size_t... I>
consteval void validate_record_rules_impl(std::index_sequence<I...>) {
  (validate_one_rule<T, std::remove_cvref_t<std::tuple_element_t<I, Tuple>>>(), ...);
}

template <Described T>
consteval void validate_record_rules() {
  using Tuple = std::remove_cvref_t<decltype(record_rules<T>::rules)>;
  validate_record_rules_impl<T, Tuple>(std::make_index_sequence<std::tuple_size_v<Tuple>>{});
}

template <Described T, fixed_string Name>
constexpr std::uint64_t read_uint_field(const T& obj) {
  std::uint64_t out = 0;
  for_each_field<T>([&](auto f) {
    if constexpr (decltype(f)::name.sv() == Name.sv()) {
      using F = member_t<decltype(f)::mem_ptr>;
      if constexpr (requires(const F& x) { x.get(); }) {
        out = static_cast<std::uint64_t>( (obj.*(decltype(f)::mem_ptr)).get() );
      } else if constexpr (requires(const F& x) { x.v; }) {
        out = static_cast<std::uint64_t>( (obj.*(decltype(f)::mem_ptr)).v );
      } else {
        out = static_cast<std::uint64_t>(obj.*(decltype(f)::mem_ptr));
      }
    }
  });
  return out;
}

template <Described T, fixed_string Name>
constexpr bool write_uint_field(T& obj, std::size_t val) {
  bool ok = false;
  for_each_field<T>([&](auto f) {
    if constexpr (decltype(f)::name.sv() == Name.sv()) {
      ok = set_computed(obj.*(decltype(f)::mem_ptr), val);
    }
  });
  return ok;
}

// Parse one fixed-size wire value (scalar, be/le, array, or fixed Described struct).
template <class F>
result<F> parse_fixed_elem(input in, std::endian dflt) {
  if constexpr (Described<F> && !CustomWireCodec<F>) {
    return strct<F>(dflt)(in);
  } else {
    static_assert(wire<F>::bits % 8 == 0, "record field must be byte-aligned");
    constexpr std::size_t n = wire<F>::bits / 8;
    if (in.size() < n) return make_incomplete(in, n - in.size());
#if NANOM_GENERATION
    check_wire_access(in.arena, in.gen, in.first, n, "parse_record");
#endif
    return done{assign_field_at<F, 0>(in.first, dflt), in.advance(n)};
  }
}

// Emit one fixed-size wire value into sink.
template <class F, byte_sink S>
expected<std::size_t, encode_error> emit_fixed_elem(const F& v, S& sink, std::endian dflt,
                                                    std::string_view field_name) {
  if constexpr (Described<F> && !CustomWireCodec<F>) {
    return emit_to(v, sink, emit_ctx{}, dflt);
  } else {
    static_assert(wire<F>::bits % 8 == 0, "record field must be byte-aligned");
    constexpr std::size_t n = wire<F>::bits / 8;
    std::array<std::byte, n> buf{};
    std::string_view bad;
    if (const char* err = emit_field_at<F, 0, true>(v, buf.data(), dflt, bad)) {
      return unexpected<encode_error>(encode_error{err, bad.empty() ? field_name : bad, {}});
    }
    if (!sink.put(buf.data(), n)) {
      return unexpected<encode_error>(encode_error{"sink refused bytes", field_name, {}});
    }
    return n;
  }
}

}  // namespace detail

namespace detail {

template <Described T, fixed_string FName, class R>
void eval_present_if(const R& r, const T& obj, bool& has_rule, bool& present) {
  if constexpr (is_present_if_rule<R>::value && R::field.sv() == FName.sv()) {
    has_rule = true;
    present = static_cast<bool>(r.pred(obj));
  }
}

template <Described T, fixed_string FName, class R>
void eval_sized_by(const R& r, const T& obj, bool& has_rule, std::size_t& nbytes) {
  if constexpr (is_sized_by_rule<R>::value && R::field.sv() == FName.sv()) {
    has_rule = true;
    const auto raw_len = read_uint_field<T, R::len_field>(obj);
    nbytes = r.from_len(static_cast<std::size_t>(raw_len));
  }
}

template <Described T, fixed_string FName, class R>
void eval_counted_by(const R&, const T& obj, bool& has_rule, std::size_t& cnt) {
  if constexpr (is_counted_by_rule<R>::value && R::field.sv() == FName.sv()) {
    has_rule = true;
    cnt = static_cast<std::size_t>(read_uint_field<T, R::count_field>(obj));
  }
}

template <Described T, fixed_string FName, class FVal, class R>
void eval_magic(const R& r, const FVal& v, std::size_t off, std::optional<error>& fail) {
  if constexpr (is_magic_rule<R>::value && R::field.sv() == FName.sv()) {
    if (!(v == r.expected)) {
      fail = error{"record: magic field mismatch", std::uint32_t(off), 0, errk::err};
    }
  }
}

}  // namespace detail

/// Parse a declarative variable-length / conditional struct T (satisfies nanom::Parser).
template <Described T>
constexpr auto parse_record(std::endian dflt = std::endian::native) {
  detail::validate_record_rules<T>();
  return [dflt](input in) -> result<T> {
    T out{};
    input cur = in;
    std::optional<error> fail;

    detail::for_each_field<T>([&](auto f) {
      if (fail) return;
      using Fld = decltype(f);
      using F = detail::member_t<Fld::mem_ptr>;
      constexpr auto fname = Fld::name;

      if constexpr (detail::is_std_optional_v<F>) {
        using Sub = typename F::value_type;
        bool present = false;
        bool has_rule = false;
        std::apply([&](const auto&... r) { (detail::eval_present_if<T, fname>(r, out, has_rule, present), ...); },
                   record_rules<T>::rules);
        if (!has_rule) {
          fail = error{"record: std::optional field missing present_if rule", std::uint32_t(cur.offset()), 0, errk::err};
          return;
        }
        if (present) {
          auto sub = detail::parse_fixed_elem<Sub>(cur, dflt);
          if (!sub) { fail = sub.error(); return; }
          out.*(Fld::mem_ptr) = std::move(sub->value);
          cur = sub->rest;
        } else {
          out.*(Fld::mem_ptr) = std::nullopt;
        }
      } else if constexpr (detail::is_byte_vec_v<F> || detail::is_bytes_view_v<F>) {
        std::size_t nbytes = 0;
        bool has_rule = false;
        std::apply([&](const auto&... r) { (detail::eval_sized_by<T, fname>(r, out, has_rule, nbytes), ...); },
                   record_rules<T>::rules);
        if (!has_rule) {
          fail = error{"record: byte payload field missing sized_by rule", std::uint32_t(cur.offset()), 0, errk::err};
          return;
        }
        if (cur.size() < nbytes) {
          fail = make_incomplete(cur, nbytes - cur.size()).error();
          return;
        }
        auto tok = take(nbytes)(cur);
        if (!tok) { fail = tok.error(); return; }
        if constexpr (detail::is_bytes_view_v<F>) {
          out.*(Fld::mem_ptr) = tok->value;
        } else if constexpr (std::is_same_v<F, std::vector<std::byte>>) {
          const std::span<const std::byte> sp = tok->value;
          (out.*(Fld::mem_ptr)).assign(sp.begin(), sp.end());
        } else {
          const std::span<const std::byte> sp = tok->value;
          auto& dst = out.*(Fld::mem_ptr);
          dst.resize(sp.size());
          if (!sp.empty()) std::memcpy(dst.data(), sp.data(), sp.size());
        }
        cur = tok->rest;
      } else if constexpr (detail::is_std_vector_v<F>) {
        using Elem = typename F::value_type;
        std::size_t cnt = 0;
        bool has_rule = false;
        std::apply([&](const auto&... r) { (detail::eval_counted_by<T, fname>(r, out, has_rule, cnt), ...); },
                   record_rules<T>::rules);
        if (!has_rule) {
          fail = error{"record: vector field missing counted_by rule", std::uint32_t(cur.offset()), 0, errk::err};
          return;
        }
        constexpr std::size_t min_elem = detail::wire<Elem>::bits / 8;
        if (min_elem > 0 && cnt > cur.size() / min_elem) {
          const std::size_t need = (cnt > cur.size() / min_elem + 65536) ? 65536 : (cnt * min_elem - cur.size());
          fail = make_incomplete(cur, need).error();
          return;
        }
        auto& vec = out.*(Fld::mem_ptr);
        vec.clear();
        vec.reserve(cnt);
        for (std::size_t i = 0; i < cnt; ++i) {
          auto er = detail::parse_fixed_elem<Elem>(cur, dflt);
          if (!er) { fail = er.error(); return; }
          vec.push_back(std::move(er->value));
          cur = er->rest;
        }
      } else {
        auto fr = detail::parse_fixed_elem<F>(cur, dflt);
        if (!fr) { fail = fr.error(); return; }
        out.*(Fld::mem_ptr) = std::move(fr->value);
        std::apply([&](const auto&... r) { (detail::eval_magic<T, fname>(r, out.*(Fld::mem_ptr), cur.offset(), fail), ...); },
                   record_rules<T>::rules);
        cur = fr->rest;
      }
    });

    if (fail) return unexp(*fail);
    return done{std::move(out), cur};
  };
}

namespace detail {
template <Described T, class R>
void apply_emit_rule(const R& r, T& work, std::optional<encode_error>& err) {
  if (err) return;
  if constexpr (is_magic_rule<R>::value) {
    for_each_field<T>([&](auto f) {
      if constexpr (decltype(f)::name.sv() == R::field.sv()) {
        work.*(decltype(f)::mem_ptr) = r.expected;
      }
    });
  } else if constexpr (is_sized_by_rule<R>::value) {
    std::size_t pay_n = 0;
    for_each_field<T>([&](auto f) {
      if constexpr (decltype(f)::name.sv() == R::field.sv()) {
        pay_n = (work.*(decltype(f)::mem_ptr)).size();
      }
    });
    const std::size_t encoded_len = r.to_len(pay_n);
    if (!write_uint_field<T, R::len_field>(work, encoded_len)) {
      err = encode_error{"sized_by length does not fit length field", describe<T>::name(), R::len_field.sv()};
    }
  } else if constexpr (is_counted_by_rule<R>::value) {
    std::size_t cnt = 0;
    for_each_field<T>([&](auto f) {
      if constexpr (decltype(f)::name.sv() == R::field.sv()) {
        cnt = (work.*(decltype(f)::mem_ptr)).size();
      }
    });
    if (!write_uint_field<T, R::count_field>(work, cnt)) {
      err = encode_error{"counted_by size does not fit count field", describe<T>::name(), R::count_field.sv()};
    }
  }
}
}  // namespace detail

/// Emit a declarative variable-length / conditional struct T into `sink`, automatically
/// populating `magic`, `sized_by`, and `counted_by` fields and verifying `present_if` consistency.
template <Described T, byte_sink S>
expected<std::size_t, encode_error> emit_record(const T& val, S& sink,
                                                std::endian dflt = std::endian::native) {
  detail::validate_record_rules<T>();
  T work = val;
  std::optional<encode_error> err;

  // Pass 1: apply magic, sized_by, and counted_by rules to `work`.
  std::apply([&](const auto&... r) { (detail::apply_emit_rule(r, work, err), ...); },
             record_rules<T>::rules);
  if (err) return unexpected<encode_error>(*err);

  // Pass 2: validate present_if consistency and stream every field into `sink`.
  std::size_t total = 0;
  detail::for_each_field<T>([&](auto f) {
    if (err) return;
    using Fld = decltype(f);
    using F = detail::member_t<Fld::mem_ptr>;
    constexpr auto fname = Fld::name;

    if constexpr (detail::is_std_optional_v<F>) {
      using Sub = typename F::value_type;
      bool want = false;
      bool has_rule = false;
      std::apply([&](const auto&... r) { (detail::eval_present_if<T, fname>(r, work, has_rule, want), ...); },
                 record_rules<T>::rules);
      const auto& opt = work.*(Fld::mem_ptr);
      if (has_rule && opt.has_value() != want) {
        err = encode_error{"optional field presence disagrees with present_if predicate", describe<T>::name(), fname.sv()};
        return;
      }
      if (opt.has_value()) {
        auto n = detail::emit_fixed_elem<Sub>(*opt, sink, dflt, fname.sv());
        if (!n) { err = n.error(); return; }
        total += *n;
      }
    } else if constexpr (detail::is_byte_vec_v<F> || detail::is_bytes_view_v<F>) {
      const auto& buf = work.*(Fld::mem_ptr);
      if (!buf.empty()) {
        const std::byte* ptr = nullptr;
        if constexpr (detail::is_bytes_view_v<F>) {
          const std::span<const std::byte> sp = buf;
          ptr = sp.data();
        } else {
          ptr = reinterpret_cast<const std::byte*>(buf.data());
        }
        if (!sink.put(ptr, buf.size())) {
          err = encode_error{"sink refused payload bytes", describe<T>::name(), fname.sv()};
          return;
        }
        total += buf.size();
      }
    } else if constexpr (detail::is_std_vector_v<F>) {
      using Elem = typename F::value_type;
      for (const auto& elem : work.*(Fld::mem_ptr)) {
        auto n = detail::emit_fixed_elem<Elem>(elem, sink, dflt, fname.sv());
        if (!n) { err = n.error(); return; }
        total += *n;
      }
    } else {
      auto n = detail::emit_fixed_elem<F>(work.*(Fld::mem_ptr), sink, dflt, fname.sv());
      if (!n) { err = n.error(); return; }
      total += *n;
    }
  });

  if (err) return unexpected<encode_error>(*err);
  return total;
}

/// Exact encoded byte size of a declarative record (via counting_sink, nothing stored).
template <Described T>
expected<std::size_t, encode_error> record_size(const T& val,
                                                std::endian dflt = std::endian::native) {
  counting_sink cs;
  return emit_record(val, cs, dflt);
}

}  // namespace nanom

#endif  // NANOM_RECORD_HPP_INCLUDED
