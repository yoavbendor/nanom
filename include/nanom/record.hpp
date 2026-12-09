// SPDX-License-Identifier: Apache-2.0
// nanom/record.hpp — declarative two-way (parse + craft) variable-length & conditional structs.
//
// Fixed-size headers use strct<T>() / overlay<T>() / emit(). When a message also has magic tags,
// length-prefixed payloads, counted or terminated lists, flag-gated optional parts, tagged unions
// or offset fields, define ONE described struct and specialize nanom::record_rules<T>. The same
// rules drive both directions: parse_record<T>() reads, emit_record(v, sink) writes and fills in
// every length, count, tag and offset field.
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
//       nm::present_if_flag<"ext", "flags">(0x01),      // emit sets / clears bit 0 from ext
//       nm::sized_by<"payload", "payload_len">(),
//     };
//   };
//
//   auto r  = nm::parse_record<sensor_pkt>()(in);   // a nanom::Parser, streaming-safe
//   auto n  = nm::emit_record(pkt, sink);           // fills magic, flag, length, count, tag, offset fields
//   auto c  = nc::put_record(pkt);                  // the same as a crafter: + framed_by with_crc ...
//   auto sz = nm::record_size(pkt);                 // exact encoded size
//
// The rules (each names a field, then the integer field it is tied to, which must come earlier):
//   magic<"f">(value)                f always holds value
//   sized_by<"f", "len">([from, to]) f takes len bytes: a byte payload (std::vector<std::byte>,
//                                    std::vector<std::uint8_t>, std::string, nm::bytes), a list of
//                                    elements, a tagged union or a nested record, read in that window
//   counted_by<"f", "count">()       std::vector f has count elements
//   until<"f">("\0") / until<"f">()  a byte payload or a list runs to a terminator / to the end
//   present_if<"f">(pred)            std::optional f is there when pred(record) is true
//   present_if_flag<"f", "flags">(m) std::optional f is there when (flags & m) != 0; emit sets the bits
//   variant_on<"f", "tag">(t0, t1..) std::variant f holds alternative i when tag == ti; a last
//                                    byte-payload alternative takes any other tag (unknown kinds)
//   offset_of<"f", "off">([from, to]) f starts off bytes after the start of the record
// List elements, optional parts and union alternatives are fixed-size values or records themselves.
//
// Opt-in header (depends on reflect.hpp + emit.hpp; never included by read-only nanom.hpp).
#ifndef NANOM_RECORD_HPP_INCLUDED
#define NANOM_RECORD_HPP_INCLUDED

#include "craft.hpp"
#include "emit.hpp"
#include "reflect.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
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

template <fixed_string Field, fixed_string TagField, std::size_t N>
struct variant_on_rule {
  static constexpr auto field = Field;
  static constexpr auto tag_field = TagField;
  std::array<std::uint64_t, N> tags;  // tags[i] selects alternative i
};

template <fixed_string Field, std::size_t N>
struct until_rule {
  static constexpr auto field = Field;
  std::array<std::byte, N> terminator;  // N == 0: up to the end of the input (or of the window)
};

template <fixed_string Field, fixed_string OffField, class FromOff, class ToOff>
struct offset_of_rule {
  static constexpr auto field = Field;
  static constexpr auto off_field = OffField;
  FromOff from_off;
  ToOff to_off;
};

namespace detail {
struct identity_size_fn {
  constexpr std::size_t operator()(std::size_t n) const noexcept { return n; }
};
}  // namespace detail

/// Verify `Field == expected` on parse; set `Field = expected` on emit.
template <fixed_string Field, class Val>
constexpr magic_rule<Field, std::decay_t<Val>> magic(Val&& expected) {
  return {std::forward<Val>(expected)};
}

/// `Field` occupies the number of bytes in `LenField`.
template <fixed_string Field, fixed_string LenField>
constexpr sized_by_rule<Field, LenField, detail::identity_size_fn, detail::identity_size_fn> sized_by() {
  return {{}, {}};
}
/// Custom length mapping: `from_len(len_field_val) -> bytes`, `to_len(bytes) -> len_field_val`.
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

/// `std::variant` field `Field` holds alternative i when `TagField == tags[i]`; emit sets the tag.
template <fixed_string Field, fixed_string TagField, class... Tags>
  requires(std::integral<Tags> && ...)
constexpr variant_on_rule<Field, TagField, sizeof...(Tags)> variant_on(Tags... tags) {
  return {{static_cast<std::uint64_t>(tags)...}};
}

/// A byte payload or list that runs up to the end of the input (or of its sized_by window).
template <fixed_string Field>
constexpr until_rule<Field, 0> until() {
  return {};
}
/// ... or up to a terminator, given as a string literal ("\0" is one zero byte), consumed on read
/// and written after the field.
template <fixed_string Field, std::size_t N>
constexpr until_rule<Field, N - 1> until(const char (&terminator)[N]) {
  until_rule<Field, N - 1> r{};
  for (std::size_t i = 0; i + 1 < N; ++i) r.terminator[i] = std::byte(terminator[i]);
  return r;
}

/// `Field` starts `OffField` bytes after the start of the record; bytes before it are skipped on
/// read and not written.
template <fixed_string Field, fixed_string OffField>
constexpr offset_of_rule<Field, OffField, detail::identity_size_fn, detail::identity_size_fn> offset_of() {
  return {{}, {}};
}
/// Custom mapping: `from_off(off_field_val) -> bytes`, `to_off(bytes) -> off_field_val`.
template <fixed_string Field, fixed_string OffField, class FromOff, class ToOff>
constexpr offset_of_rule<Field, OffField, std::decay_t<FromOff>, std::decay_t<ToOff>> offset_of(
    FromOff&& from_off, ToOff&& to_off) {
  return {std::forward<FromOff>(from_off), std::forward<ToOff>(to_off)};
}

/// Specialize with `static constexpr auto rules = std::tuple{ ... };`.
template <class T>
struct record_rules {
  static constexpr auto rules = std::tuple<>{};
};

namespace detail {

// ---- field and rule classification ---------------------------------------------------------

template <class T> struct is_std_vector : std::false_type {};
template <class U, class A> struct is_std_vector<std::vector<U, A>> : std::true_type {};
template <class T> inline constexpr bool is_std_vector_v = is_std_vector<std::remove_cvref_t<T>>::value;

template <class T> struct is_std_optional : std::false_type {};
template <class U> struct is_std_optional<std::optional<U>> : std::true_type {};
template <class T> inline constexpr bool is_std_optional_v = is_std_optional<std::remove_cvref_t<T>>::value;

template <class T> struct is_std_variant : std::false_type {};
template <class... U> struct is_std_variant<std::variant<U...>> : std::true_type {};
template <class T> inline constexpr bool is_std_variant_v = is_std_variant<std::remove_cvref_t<T>>::value;

template <class T>
inline constexpr bool is_byte_vec_v =
    std::is_same_v<std::remove_cvref_t<T>, std::vector<std::byte>> ||
    std::is_same_v<std::remove_cvref_t<T>, std::vector<std::uint8_t>>;

template <class T>
inline constexpr bool is_bytes_view_v = std::is_same_v<std::remove_cvref_t<T>, bytes>;

/// Fields that hold raw bytes: a payload, not a list of elements.
template <class T>
inline constexpr bool is_byte_payload_v =
    is_byte_vec_v<T> || is_bytes_view_v<T> || std::is_same_v<std::remove_cvref_t<T>, std::string>;

template <class R> struct is_magic_rule : std::false_type {};
template <fixed_string F, class V> struct is_magic_rule<magic_rule<F, V>> : std::true_type {};
template <class R> struct is_sized_by_rule : std::false_type {};
template <fixed_string F, fixed_string L, class A, class B>
struct is_sized_by_rule<sized_by_rule<F, L, A, B>> : std::true_type {};
template <class R> struct is_counted_by_rule : std::false_type {};
template <fixed_string F, fixed_string C> struct is_counted_by_rule<counted_by_rule<F, C>> : std::true_type {};
template <class R> struct is_present_if_rule : std::false_type {};
template <fixed_string F, class P> struct is_present_if_rule<present_if_rule<F, P>> : std::true_type {};
template <class R> struct is_variant_on_rule : std::false_type {};
template <fixed_string F, fixed_string G, std::size_t N>
struct is_variant_on_rule<variant_on_rule<F, G, N>> : std::true_type {};
template <class R> struct is_until_rule : std::false_type {};
template <fixed_string F, std::size_t N> struct is_until_rule<until_rule<F, N>> : std::true_type {};
template <class R> struct is_offset_of_rule : std::false_type {};
template <fixed_string F, fixed_string O, class A, class B>
struct is_offset_of_rule<offset_of_rule<F, O, A, B>> : std::true_type {};

template <fixed_string FlagField> struct flag_mask_pred;
template <class P> struct is_flag_mask_pred : std::false_type {};
template <fixed_string F> struct is_flag_mask_pred<flag_mask_pred<F>> : std::true_type {};

template <class T> using rules_t = std::remove_cvref_t<decltype(record_rules<T>::rules)>;
inline constexpr std::size_t no_rule = std::size_t(-1);

/// Index in record_rules<T>::rules of the first rule of kind `Is` for field `Name`, or no_rule.
template <class T, template <class> class Is, fixed_string Name>
consteval std::size_t rule_for() {
  using Tup = rules_t<T>;
  std::size_t found = no_rule;
  [&]<std::size_t... I>(std::index_sequence<I...>) {  // [adv:index-sequence-fold]
    ((Is<std::tuple_element_t<I, Tup>>::value && found == no_rule &&
              std::tuple_element_t<I, Tup>::field.sv() == Name.sv()
          ? void(found = I)
          : void()),
     ...);
  }(std::make_index_sequence<std::tuple_size_v<Tup>>{});
  return found;
}
template <class T, std::size_t I>
constexpr const auto& rule_at() {
  return std::get<I>(record_rules<T>::rules);
}

/// A record: a described struct with rules (its size is known only at run time).
template <class E> inline constexpr bool is_record_v = false;
template <Described E> inline constexpr bool is_record_v<E> = std::tuple_size_v<rules_t<E>> > 0;

// ---- compile-time checks of the rules --------------------------------------------------------

template <Described T, class R>
consteval void validate_one_rule() {
  constexpr std::size_t f = field_index<T, R::field>();
  static_assert(f != std::size_t(-1), "nanom::record_rules: a rule names a field the struct does not have");
  auto before = []<fixed_string Other>() {
    constexpr std::size_t o = field_index<T, Other>();
    static_assert(o != std::size_t(-1), "nanom::record_rules: a rule names an integer field the struct does not have");
    static_assert(o < f, "nanom::record_rules: the length / count / tag / offset field must come before the "
                         "field it describes (it is read first)");
  };
  if constexpr (is_sized_by_rule<R>::value) before.template operator()<R::len_field>();
  if constexpr (is_counted_by_rule<R>::value) before.template operator()<R::count_field>();
  if constexpr (is_variant_on_rule<R>::value) before.template operator()<R::tag_field>();
  if constexpr (is_offset_of_rule<R>::value) before.template operator()<R::off_field>();
  if constexpr (is_present_if_rule<R>::value) {
    if constexpr (is_flag_mask_pred<decltype(R::pred)>::value) before.template operator()<decltype(R::pred)::flag_field>();
  }
}

template <Described T>
consteval void validate_record_rules() {
  using Tup = rules_t<T>;
  [&]<std::size_t... I>(std::index_sequence<I...>) {
    (validate_one_rule<T, std::tuple_element_t<I, Tup>>(), ...);
  }(std::make_index_sequence<std::tuple_size_v<Tup>>{});
}

// ---- integer fields --------------------------------------------------------------------------

template <Described T, fixed_string Name>
constexpr std::uint64_t read_uint_field(const T& obj) {
  std::uint64_t out = 0;
  for_each_field<T>([&](auto f) {
    if constexpr (decltype(f)::name.sv() == Name.sv()) {
      using F = member_t<decltype(f)::mem_ptr>;
      const auto& v = obj.*(decltype(f)::mem_ptr);
      if constexpr (requires { v.get(); }) out = static_cast<std::uint64_t>(v.get());
      else if constexpr (requires { v.v; }) out = static_cast<std::uint64_t>(v.v);
      else out = static_cast<std::uint64_t>(v);
      (void)sizeof(F);
    }
  });
  return out;
}

template <Described T, fixed_string Name>
constexpr bool write_uint_field(T& obj, std::size_t val) {
  bool ok = false;
  for_each_field<T>([&](auto f) {
    if constexpr (decltype(f)::name.sv() == Name.sv()) ok = set_computed(obj.*(decltype(f)::mem_ptr), val);
  });
  return ok;
}


/// present_if_flag's predicate: the optional field is there when (flag field & mask) != 0.
template <fixed_string FlagField>
struct flag_mask_pred {
  static constexpr auto flag_field = FlagField;
  std::uint64_t mask;
  template <Described T>
  constexpr bool operator()(const T& rec) const { return (read_uint_field<T, FlagField>(rec) & mask) != 0; }
};

// ---- one element: a fixed-size value, a fixed described struct, or a record ------------------

template <Described T> result<T> parse_record_at(input in, std::endian dflt);
template <Described T, byte_sink S>
expected<std::size_t, encode_error> emit_record_to(const T& val, S& sink, std::endian dflt);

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

template <class E>
result<E> parse_elem(input in, std::endian dflt) {
  if constexpr (is_record_v<E>) return parse_record_at<E>(in, dflt);
  else return parse_fixed_elem<E>(in, dflt);
}

template <class E, byte_sink S>
expected<std::size_t, encode_error> emit_elem(const E& v, S& sink, std::endian dflt, std::string_view name) {
  if constexpr (is_record_v<E>) return emit_record_to(v, sink, dflt);
  else return emit_fixed_elem<E>(v, sink, dflt, name);
}

inline error record_error(input at, const char* what) { return error{what, std::uint32_t(at.offset()), 0, errk::err}; }

/// The first n bytes of `in` as an input of their own (offsets stay absolute).
inline input window(input in, std::size_t n) { return in.with_range(in.first, in.first + n); }

/// Where the terminator starts in `in`, or in.size() if it is not there.
template <std::size_t N>
std::size_t find_terminator(input in, const std::array<std::byte, N>& term) {
  const std::span<const std::byte> all(in.first, in.size());
  return std::size_t(std::search(all.begin(), all.end(), term.begin(), term.end()) - all.begin());
}

}  // namespace detail

}  // namespace nanom

namespace nanom {
namespace detail {

// ============================================================================================
// Parsing: one pass over the fields in order; each kind of field has its own small function.
// ============================================================================================

template <class T>
struct parse_state {
  T out{};
  input start;  // the start of the record, for offset_of
  input cur;
  std::endian dflt;
  std::optional<error> fail;
};

template <class T, std::size_t I>
using rule_type_t = std::tuple_element_t<I, rules_t<T>>;

/// Terminator length of an until<"Name"> rule, or no_rule.
template <class T, fixed_string Name>
consteval std::size_t until_size() {
  constexpr std::size_t u = rule_for<T, is_until_rule, Name>();
  if constexpr (u == no_rule) return no_rule;
  else return std::tuple_size_v<decltype(rule_type_t<T, u>::terminator)>;
}

template <class F>
void assign_bytes(F& dst, bytes b) {
  if constexpr (is_bytes_view_v<F>) {
    dst = b;
  } else {
    const std::span<const std::byte> sp = b;
    dst.resize(sp.size());
    if (!sp.empty()) std::memcpy(dst.data(), sp.data(), sp.size());
  }
}

/// offset_of<"Name", "off">: skip ahead to where the field starts.
template <class T, fixed_string Name>
void seek_offset(parse_state<T>& st) {
  constexpr std::size_t i = rule_for<T, is_offset_of_rule, Name>();
  if constexpr (i != no_rule) {
    const auto raw = read_uint_field<T, rule_type_t<T, i>::off_field>(st.out);
    const std::size_t want = rule_at<T, i>().from_off(std::size_t(raw));
    const std::size_t here = st.cur.offset() - st.start.offset();
    if (want < here) {
      st.fail = record_error(st.cur, "record: offset field points before the current position");
    } else if (want - here > st.cur.size()) {
      st.fail = make_incomplete(st.cur, want - here - st.cur.size()).error();
    } else {
      st.cur = st.cur.advance(want - here);
    }
  }
}

template <class T, fixed_string Name, bool Bounded, class F>
void parse_payload(parse_state<T>& st, F& dst, input& in) {
  constexpr std::size_t term = until_size<T, Name>();
  static_assert(Bounded || term != no_rule,
                "nanom::record_rules: a byte payload field needs sized_by<\"field\", \"len\">() or until<\"field\">(...)");
  std::size_t n = in.size(), skip = 0;
  if constexpr (term != no_rule && term > 0) {
    n = find_terminator(in, rule_at<T, rule_for<T, is_until_rule, Name>()>().terminator);
    if (n == in.size()) {
      st.fail = Bounded ? record_error(in, "record: terminator") : make_incomplete(in, term).error();
      return;
    }
    skip = term;
  }
  assign_bytes(dst, in.take_span(n));
  in = in.advance(n + skip);
}

template <class Elem>
consteval std::size_t fixed_elem_bits() {
  if constexpr (is_record_v<Elem>) return 0;
  else return wire<Elem>::bits;
}

/// One list element appended to `vec`; false (with st.fail set) on error.
template <class T, class Elem>
NANOM_ALWAYS_INLINE bool parse_list_elem(parse_state<T>& st, std::vector<Elem>& vec, input& in) {
  auto r = parse_elem<Elem>(in, st.dflt);
  if (!r) [[unlikely]] {
    st.fail = r.error();
    return false;
  }
  if (fixed_elem_bits<Elem>() == 0 && r->rest.first == in.first) {  // a fixed element always moves
    st.fail = record_error(in, "record: a list element that reads no bytes");
    return false;
  }
  vec.push_back(std::move(r->value));
  in = r->rest;
  return true;
}

/// counted_by: refuse an impossible count up front, so a hostile count cannot allocate.
template <class T, class Elem>
bool check_count(parse_state<T>& st, std::size_t cnt, input in) {
  if constexpr (!is_record_v<Elem>) {
    constexpr std::size_t min_elem = wire<Elem>::bits / 8;
    if (min_elem > 0 && cnt > in.size() / min_elem) {
      const std::size_t need = (cnt > in.size() / min_elem + 65536) ? 65536 : (cnt * min_elem - in.size());
      st.fail = make_incomplete(in, need).error();
      return false;
    }
  }
  return true;
}

template <class T, fixed_string Name, bool Bounded, class Elem>
void parse_list(parse_state<T>& st, std::vector<Elem>& vec, input& in) {
  vec.clear();
  constexpr std::size_t c = rule_for<T, is_counted_by_rule, Name>();
  constexpr std::size_t term = until_size<T, Name>();
  if constexpr (c != no_rule) {
    const auto cnt = std::size_t(read_uint_field<T, rule_type_t<T, c>::count_field>(st.out));
    if (!check_count<T, Elem>(st, cnt, in)) return;
    vec.reserve(cnt);
    for (std::size_t i = 0; i < cnt; ++i)
      if (!parse_list_elem(st, vec, in)) return;
  } else {
    static_assert(Bounded || term != no_rule, "nanom::record_rules: a std::vector field needs counted_by, "
                                              "sized_by (a byte length) or until (a terminator or the end)");
    for (;;) {
      if constexpr (term != no_rule && term > 0) {
        const auto& t = rule_at<T, rule_for<T, is_until_rule, Name>()>().terminator;
        if (in.size() >= term && std::memcmp(in.first, t.data(), term) == 0) {
          in = in.advance(term);
          return;
        }
      } else if (in.empty()) {
        return;
      }
      if (!parse_list_elem(st, vec, in)) return;
    }
  }
}

template <class T, fixed_string Name, std::size_t A, bool Bounded, class V>
void parse_alternative(parse_state<T>& st, V& dst, input& in) {
  using Alt = std::variant_alternative_t<A, V>;
  if constexpr (is_std_vector_v<Alt> && !is_byte_payload_v<Alt>) {  // a list: to the end of the window
    parse_list<T, Name, Bounded>(st, dst.template emplace<A>(), in);
  } else if constexpr (is_byte_payload_v<Alt>) {  // unknown tag: keep the raw bytes of the window
    static_assert(Bounded, "nanom::variant_on: a byte-payload alternative needs the field to be sized_by");
    assign_bytes(dst.template emplace<A>(), in.take_span(in.size()));
    in = in.advance(in.size());
  } else {
    auto r = parse_elem<Alt>(in, st.dflt);
    if (!r) {
      st.fail = r.error();
      return;
    }
    dst.template emplace<A>(std::move(r->value));
    in = r->rest;
  }
}

template <class T, fixed_string Name, bool Bounded, class V>
void parse_variant(parse_state<T>& st, V& dst, input& in) {
  constexpr std::size_t vi = rule_for<T, is_variant_on_rule, Name>();
  static_assert(vi != no_rule, "nanom::record_rules: a std::variant field needs variant_on<\"field\", \"tag\">(tags...)");
  constexpr std::size_t nalt = std::variant_size_v<V>, ntags = std::tuple_size_v<decltype(rule_type_t<T, vi>::tags)>;
  constexpr bool raw_last = is_byte_payload_v<std::variant_alternative_t<nalt - 1, V>>;
  static_assert(ntags == nalt || (raw_last && ntags == nalt - 1),
                "nanom::variant_on: give one tag per alternative; a last byte-payload alternative needs none");
  const auto& tags = rule_at<T, vi>().tags;
  const auto tag = read_uint_field<T, rule_type_t<T, vi>::tag_field>(st.out);
  const std::size_t i = std::size_t(std::find(tags.begin(), tags.end(), tag) - tags.begin());
  if (i == ntags && !raw_last) {
    st.fail = record_error(in, "record: a known variant_on tag");
    return;
  }
  [&]<std::size_t... A>(std::index_sequence<A...>) {  // [adv:index-sequence-fold]
    ((i == A ? parse_alternative<T, Name, A, Bounded>(st, dst, in) : void()), ...);
  }(std::make_index_sequence<nalt>{});
}

template <class T, fixed_string Name, class O>
void parse_optional(parse_state<T>& st, O& dst, input& in) {
  constexpr std::size_t p = rule_for<T, is_present_if_rule, Name>();
  static_assert(p != no_rule, "nanom::record_rules: a std::optional field needs present_if<\"field\">(pred)");
  if (!rule_at<T, p>().pred(st.out)) {
    dst.reset();
    return;
  }
  auto r = parse_elem<typename O::value_type>(in, st.dflt);
  if (!r) {
    st.fail = r.error();
    return;
  }
  dst = std::move(r->value);
  in = r->rest;
}

template <class T, fixed_string Name, class F>
void parse_plain(parse_state<T>& st, F& dst, input& in) {
  auto r = parse_elem<F>(in, st.dflt);
  if (!r) {
    st.fail = r.error();
    return;
  }
  dst = std::move(r->value);
  constexpr std::size_t m = rule_for<T, is_magic_rule, Name>();
  if constexpr (m != no_rule) {
    if (!(dst == rule_at<T, m>().expected)) {
      st.fail = record_error(in, "record: magic field mismatch");
      return;
    }
  }
  in = r->rest;
}

template <class T, fixed_string Name, bool Bounded, class F>
void parse_value(parse_state<T>& st, F& dst, input& in) {
  if constexpr (is_std_optional_v<F>) parse_optional<T, Name>(st, dst, in);
  else if constexpr (is_byte_payload_v<F>) parse_payload<T, Name, Bounded>(st, dst, in);
  else if constexpr (is_std_vector_v<F>) parse_list<T, Name, Bounded>(st, dst, in);
  else if constexpr (is_std_variant_v<F>) parse_variant<T, Name, Bounded>(st, dst, in);
  else parse_plain<T, Name>(st, dst, in);
}

/// sized_by<"Name", "len">: read the field inside its window, which it must use up.
template <class T, fixed_string Name, std::size_t S, class F>
void parse_sized(parse_state<T>& st, F& dst) {
  const auto raw = read_uint_field<T, rule_type_t<T, S>::len_field>(st.out);
  const std::size_t n = rule_at<T, S>().from_len(std::size_t(raw));
  if (st.cur.size() < n) {
    st.fail = make_incomplete(st.cur, n - st.cur.size()).error();
    return;
  }
  input w = window(st.cur, n);
  parse_value<T, Name, true>(st, dst, w);
  if (st.fail) {
    if (st.fail->kind == errk::incomplete) st.fail->kind = errk::err;  // the window is all there is
    return;
  }
  if (!w.empty()) {
    st.fail = record_error(w, "record: sized field to end at its length");
    return;
  }
  st.cur = st.cur.advance(n);
}

template <class T, class Fld>
void parse_field(parse_state<T>& st) {
  constexpr auto name = Fld::name;
  seek_offset<T, name>(st);
  if (st.fail) return;
  auto& dst = st.out.*(Fld::mem_ptr);
  constexpr std::size_t s = rule_for<T, is_sized_by_rule, name>();
  if constexpr (s != no_rule) parse_sized<T, name, s>(st, dst);
  else parse_value<T, name, false>(st, dst, st.cur);
}

template <Described T>
result<T> parse_record_at(input in, std::endian dflt) {
  parse_state<T> st{T{}, in, in, dflt, std::nullopt};
  for_each_field<T>([&](auto f) {
    if (!st.fail) parse_field<T, decltype(f)>(st);
  });
  if (st.fail) return unexp(*st.fail);
  return done{std::move(st.out), st.cur};
}

// ============================================================================================
// Emitting: fill in the rule-driven fields (magic, lengths, counts, tags, offsets) on a copy,
// then write the fields in order.
// ============================================================================================

template <class T, class S>
struct emit_state {
  const T& v;
  S& sink;
  std::endian dflt;
  std::size_t total = 0;
  std::optional<encode_error> err;
  std::array<std::size_t, field_count_v<T>>* starts = nullptr;  // where each field starts

  void add(const expected<std::size_t, encode_error>& n) {
    if (!n) err = n.error();
    else total += *n;
  }
  void put(const void* p, std::size_t n, std::string_view field) {
    if (n && !sink.put(static_cast<const std::byte*>(p), n))
      err = encode_error{"sink refused bytes", describe<T>::name(), field};
    else total += n;
  }
};

template <class T, fixed_string Name, class S, class F>
void emit_payload(emit_state<T, S>& st, const F& v) {
  const std::span<const std::byte> b = std::as_bytes(std::span(v.data(), v.size()));
  constexpr std::size_t term = until_size<T, Name>();
  if constexpr (term != no_rule && term > 0) {
    const auto& t = rule_at<T, rule_for<T, is_until_rule, Name>()>().terminator;
    if (std::search(b.begin(), b.end(), t.begin(), t.end()) != b.end()) {
      st.err = encode_error{"a payload that contains its own terminator", describe<T>::name(), Name.sv()};
      return;
    }
    st.put(b.data(), b.size(), Name.sv());
    st.put(t.data(), term, Name.sv());
  } else {
    st.put(b.data(), b.size(), Name.sv());
  }
}

template <class T, fixed_string Name, class S, class Elem>
void emit_list(emit_state<T, S>& st, const std::vector<Elem>& v) {
  for (const auto& e : v) {
    st.add(emit_elem(e, st.sink, st.dflt, Name.sv()));
    if (st.err) return;
  }
  constexpr std::size_t term = until_size<T, Name>();
  if constexpr (term != no_rule && term > 0)
    st.put(rule_at<T, rule_for<T, is_until_rule, Name>()>().terminator.data(), term, Name.sv());
}

template <class T, fixed_string Name, class S, class F>
void emit_value(emit_state<T, S>& st, const F& v) {
  if constexpr (is_std_optional_v<F>) {
    constexpr std::size_t p = rule_for<T, is_present_if_rule, Name>();
    static_assert(p != no_rule, "nanom::record_rules: a std::optional field needs present_if<\"field\">(pred)");
    if (v.has_value() != bool(rule_at<T, p>().pred(st.v))) {
      st.err = encode_error{"optional field presence disagrees with present_if predicate", describe<T>::name(), Name.sv()};
    } else if (v) {
      st.add(emit_elem(*v, st.sink, st.dflt, Name.sv()));
    }
  } else if constexpr (is_bytes_view_v<F>) {
    emit_payload<T, Name>(st, std::span<const std::byte>(v));
  } else if constexpr (is_byte_payload_v<F>) {
    emit_payload<T, Name>(st, v);
  } else if constexpr (is_std_vector_v<F>) {
    emit_list<T, Name>(st, v);
  } else if constexpr (is_std_variant_v<F>) {
    std::visit([&](const auto& alt) {
      using A = std::remove_cvref_t<decltype(alt)>;
      if constexpr (is_byte_payload_v<A>) emit_payload<T, Name>(st, alt);
      else if constexpr (is_std_vector_v<A>) emit_list<T, Name>(st, alt);
      else st.add(emit_elem(alt, st.sink, st.dflt, Name.sv()));
    }, v);
  } else {
    st.add(emit_elem(v, st.sink, st.dflt, Name.sv()));
  }
}

template <Described T, byte_sink S>
expected<std::size_t, encode_error> emit_fields(const T& work, S& sink, std::endian dflt,
                                                std::array<std::size_t, field_count_v<T>>* starts) {
  emit_state<T, S> st{work, sink, dflt, 0, std::nullopt, starts};
  for_each_field<T>([&](auto f) {
    using Fld = decltype(f);
    if (st.err) return;
    if (st.starts) (*st.starts)[field_index<T, Fld::name>()] = st.total;
    emit_value<T, Fld::name>(st, work.*(Fld::mem_ptr));
  });
  if (st.err) return unexpected<encode_error>(*st.err);
  return st.total;
}

/// The encoded size of one field of `work`.
template <Described T, fixed_string Name>
expected<std::size_t, encode_error> field_size(const T& work, std::endian dflt) {
  counting_sink cs;
  emit_state<T, counting_sink> st{work, cs, dflt, 0, std::nullopt, nullptr};
  for_each_field<T>([&](auto f) {
    if constexpr (decltype(f)::name.sv() == Name.sv()) emit_value<T, Name>(st, work.*(decltype(f)::mem_ptr));
  });
  if (st.err) return unexpected<encode_error>(*st.err);
  return st.total;
}

template <Described T, fixed_string Field>
void set_field(T& work, const auto& value) {
  for_each_field<T>([&](auto f) {
    if constexpr (decltype(f)::name.sv() == Field.sv()) work.*(decltype(f)::mem_ptr) = value;
  });
}
template <Described T, fixed_string Field>
const auto& get_field(const T& work) {
  return work.*(std::get<field_index<T, Field>()>(describe<T>::fields()).mem_ptr);
}

template <Described T, class R>
void fill_rule(const R& r, T& work, std::endian dflt, std::optional<encode_error>& err) {
  auto set_uint = [&]<fixed_string Int>(std::size_t value, const char* what) {
    if (!write_uint_field<T, Int>(work, value)) err = encode_error{what, describe<T>::name(), Int.sv()};
  };
  if constexpr (is_magic_rule<R>::value) {
    set_field<T, R::field>(work, r.expected);
  } else if constexpr (is_sized_by_rule<R>::value) {
    auto n = field_size<T, R::field>(work, dflt);
    if (!n) err = n.error();
    else set_uint.template operator()<R::len_field>(r.to_len(*n), "sized_by length does not fit length field");
  } else if constexpr (is_counted_by_rule<R>::value) {
    set_uint.template operator()<R::count_field>(get_field<T, R::field>(work).size(),
                                                  "counted_by size does not fit count field");
  } else if constexpr (is_variant_on_rule<R>::value) {
    const std::size_t i = get_field<T, R::field>(work).index();
    if (i < r.tags.size())  // a byte-payload alternative keeps the tag it was given
      set_uint.template operator()<R::tag_field>(std::size_t(r.tags[i]), "variant_on tag does not fit tag field");
  } else if constexpr (is_present_if_rule<R>::value) {
    if constexpr (is_flag_mask_pred<decltype(r.pred)>::value) {  // present_if_flag: set or clear the bits
      constexpr auto Flag = decltype(r.pred)::flag_field;
      const std::uint64_t old = read_uint_field<T, Flag>(work);
      const bool has = get_field<T, R::field>(work).has_value();
      set_uint.template operator()<Flag>(std::size_t(has ? (old | r.pred.mask) : (old & ~r.pred.mask)),
                                         "present_if_flag mask does not fit flag field");
    }
  }
}

template <Described T>
void fill_offsets(T& work, std::endian dflt, std::optional<encode_error>& err) {
  constexpr bool any = []<std::size_t... I>(std::index_sequence<I...>) {
    return (is_offset_of_rule<std::tuple_element_t<I, rules_t<T>>>::value || ...);
  }(std::make_index_sequence<std::tuple_size_v<rules_t<T>>>{});
  if constexpr (any) {
    std::array<std::size_t, field_count_v<T>> starts{};
    counting_sink cs;
    if (auto n = emit_fields(work, cs, dflt, &starts); !n) {
      err = n.error();
      return;
    }
    std::apply([&](const auto&... r) {
      ([&] {
        using R = std::remove_cvref_t<decltype(r)>;
        if constexpr (is_offset_of_rule<R>::value) {
          if (!err && !write_uint_field<T, R::off_field>(work, r.to_off(starts[field_index<T, R::field>()])))
            err = encode_error{"offset_of offset does not fit offset field", describe<T>::name(), R::off_field.sv()};
        }
      }(), ...);
    }, record_rules<T>::rules);
  }
}

template <Described T, byte_sink S>
expected<std::size_t, encode_error> emit_record_to(const T& val, S& sink, std::endian dflt) {
  validate_record_rules<T>();
  T work = val;
  std::optional<encode_error> err;
  std::apply([&](const auto&... r) { (fill_rule(r, work, dflt, err), ...); }, record_rules<T>::rules);
  if (!err) fill_offsets(work, dflt, err);
  if (err) return unexpected<encode_error>(*err);
  return emit_fields(work, sink, dflt, nullptr);
}

}  // namespace detail

/// Parse a declarative variable-length / conditional struct T (satisfies nanom::Parser).
template <Described T>
constexpr auto parse_record(std::endian dflt = std::endian::native) {
  detail::validate_record_rules<T>();
  return [dflt](input in) -> result<T> { return detail::parse_record_at<T>(in, dflt); };
}

/// Write T into `sink`, filling in every magic, length, count, tag and offset field from the
/// data, and checking that each optional part agrees with its present_if rule.
template <Described T, byte_sink S>
expected<std::size_t, encode_error> emit_record(const T& val, S& sink, std::endian dflt = std::endian::native) {
  return detail::emit_record_to(val, sink, dflt);
}

/// Gate `std::optional<Sub>` field `Field` on bits of the integer field `FlagField`: it is there when
/// `(FlagField & mask) != 0`, and emit_record sets or clears those bits from has_value() (unlike
/// present_if(pred), where you keep the flag in step yourself). FlagField must come before Field.
template <fixed_string Field, fixed_string FlagField>
constexpr present_if_rule<Field, detail::flag_mask_pred<FlagField>> present_if_flag(std::uint64_t mask) {
  return {{mask}};
}

/// Exact encoded byte size of a declarative record (via counting_sink, nothing stored).
template <Described T>
expected<std::size_t, encode_error> record_size(const T& val, std::endian dflt = std::endian::native) {
  counting_sink cs;
  return emit_record(val, cs, dflt);
}

}  // namespace nanom

namespace nanom::craft {
namespace detail {
template <Described T>
struct record_crafter : crafter_tag {
  const T*    val;
  std::endian dflt;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    return ::nanom::emit_record(*val, sink, dflt);
  }
};
}  // namespace detail

/// A declarative record (record_rules<T>) as a crafter, so it composes with `+`, framed_by,
/// prefixed_with and with_crc. Keeps a reference: `rec` must outlive the crafter.
template <Described T>
constexpr detail::record_crafter<T> put_record(const T& rec NANOM_LIFETIMEBOUND,
                                               std::endian dflt = std::endian::native) {
  return {{}, &rec, dflt};
}
template <Described T>
void put_record(const T&&, std::endian = std::endian::native) = delete;  // would dangle
}  // namespace nanom::craft

#endif  // NANOM_RECORD_HPP_INCLUDED
