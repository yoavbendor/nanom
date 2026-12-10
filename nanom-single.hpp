// ============================================================================
// nanom-single.hpp — GENERATED single-file amalgamation of the nanom headers.
// Do NOT edit: the source of truth is include/nanom/*.hpp; regenerate with
//   python3 tools/amalgamate.py --with-writers --out nanom-single.hpp
// Provided as a drop-in / Compiler-Explorer convenience. https://github.com/yoavbendor/nanom
// SPDX-License-Identifier: Apache-2.0
// ============================================================================
#ifndef NANOM_SINGLE_HPP_INCLUDED
#define NANOM_SINGLE_HPP_INCLUDED

#include <algorithm>
#include <array>
#include <cassert>
#include <bit>
#include <charconv>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <version>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>
#include <atomic>
#include <clocale>
#include <cmath>
#include <cstdlib>
#include <new>
#include <initializer_list>
#include <ranges>
#include <iterator>
#include <variant>

// ============================================================================
// nanom — a nom-inspired header-only C++23 binary parser combinator library
// with struct registration, schema generation and columnar (SoA) storage.
//
//   https://github.com/yoavbendor/nanom
//
// This is the UMBRELLA header: it includes the whole library. The code lives in
// layered headers you can also include individually (see README "Library layout"):
//
//   prelude.hpp   std includes, NANOM_HD, feature probes (shared config)
//   nom.hpp       the pure rust-nom parallel: input/result, combinators,
//                 binary + text numbers, bits            (parser-only subset)
//   reflect.hpp   fixed_string, wire types, describe<T> seam, strct<>/overlay<>
//   segmented.hpp parsing over disjoint byte ranges       (scatter-gather input)
//   schema.hpp    schemas + Arrow/Avro/JSON/CSV emission  (extra)
//   soa.hpp       columnar Struct-of-Arrays storage       (extra)
//   tagged.hpp    reflected tagged messages: Thrift compact codec (extra)
//   dyn.hpp       runtime-composed parsers: nm::dyn<T>, alt/seq/dispatch over
//                 runtime-length lists                   (extra)
//   bulk.hpp      data-parallel (GPU-ready) scatter        (separate, opt-in)
//
// Quick start (see README.md for more copy-paste examples):
//
//   #include <nanom/nanom.hpp>
//   namespace nm = nanom;
//
//   struct eth_hdr {
//     std::array<std::uint8_t,6> dst, src;
//     nm::be<std::uint16_t>      eth_type;
//   };
//   NANOM_DESCRIBE(eth_hdr, dst, src, eth_type);   // (optional under C++26 reflection)
//
//   nm::input in = nm::from(buffer);
//   auto r = nm::strct<eth_hdr>()(in);              // parse by value
//   if (!r) { std::puts(r.error().render(in).c_str()); return; }
//   std::uint16_t t = r->value.eth_type;            // decoded, host order
//   nm::input rest = r->rest;                       // zero-copy remainder
//
// Everything a rust-nom user knows exists under the same name (see
// docs/CHEATSHEET.md): tag, take, take_while1, alt, opt, many0, preceded,
// delimited, separated_list0, length_data, map, verify, cut, context, be_u16…
//
// SPDX-License-Identifier: Apache-2.0
// ============================================================================

// SPDX-License-Identifier: Apache-2.0
// nanom/prelude.hpp — shared configuration for the layered nanom headers: the standard-library
// includes, the NANOM_HD (CUDA host/device) qualifier, and the NANOM_HAS_STD_EXPECTED /
// NANOM_HAS_REFLECTION feature probes. No nanom code lives here; every other nanom header includes
// this first. (nanom.hpp is the umbrella that pulls in the whole library — see that file.)

#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
#include <expected>
#define NANOM_HAS_STD_EXPECTED 1
#else
#define NANOM_HAS_STD_EXPECTED 0
#endif

// C++26 P2996 static reflection probe (drives the macro-free describe provider, nanom26.hpp).
// The Bloomberg clang-p2996 fork defines NO __cpp feature-test macro yet, so the reliable signal
// is __has_feature(reflection) (set by -freflection / -freflection-latest); a conforming C++26
// compiler will define __cpp_impl_reflection instead. Either way <meta> must exist (today that
// means -stdlib=libc++ on the fork). Override with -DNANOM_HAS_REFLECTION=0/1.
#ifndef NANOM_HAS_REFLECTION
#if defined(__cpp_impl_reflection) && __has_include(<meta>)
#define NANOM_HAS_REFLECTION 1
#elif defined(__has_feature)
#if __has_feature(reflection) && __has_include(<meta>)
#define NANOM_HAS_REFLECTION 1
#endif
#endif
#endif
#ifndef NANOM_HAS_REFLECTION
#define NANOM_HAS_REFLECTION 0
#endif

// ---------------------------------------------------------------------------
// Safety profile
// ---------------------------------------------------------------------------
// NANOM_STRICT is the "safe routes only" profile for safety- AND speed-obsessed
// users. The idea is a *sweetened pill*: you accept compile-time restrictions,
// and in return nanom compiles OUT the runtime safety machinery those
// restrictions make unnecessary — so strict runs at the speed of the unchecked
// `minimal` profile while the compiler (not a runtime branch) enforces the
// lifetime contract.
//
// When NANOM_STRICT=1:
//   * runtime generation tracking and view guards are turned OFF by default
//     (lean input/bytes, no per-access generation branch) — see below.
//   * `[[clang::lifetimebound]]` is enforced on the zero-copy entry points, so
//     binding a view/span to a temporary buffer is a COMPILE error (the exact
//     dangling-view bug that generation tracking otherwise catches at runtime).
//   * the raw pointer+length `from()` escape hatch is removed (callers pass a
//     sized span/array/string_view instead — no unbounded provenance).
//   * the GPU/bulk data-parallel path (raw device-pointer scatter, outside the
//     bounds-checked combinator model) is unavailable: including <nanom/bulk.hpp>
//     under NANOM_STRICT is a hard error.
//   * combinator bounds checks are KEPT (defense against hostile input is not a
//     caller-discipline question) and the library stays continuously fuzzed.
//
// Everything is still individually overridable, e.g. -DNANOM_STRICT=1 with an
// explicit -DNANOM_GENERATION=1 to keep runtime tracking on top of the strict
// compile-time restrictions (paranoid belt-and-suspenders build).
#ifndef NANOM_STRICT
# define NANOM_STRICT 0
#endif

// Safety defaults (override with -D...=0/1).
// Strong defaults are chosen for reviewer-facing and production hardening;
// users can opt out per target when needed. Under NANOM_STRICT the runtime
// nets default OFF because the compile-time restrictions replace them.
#ifndef NANOM_GUARD_VIEWS
# if NANOM_STRICT
#  define NANOM_GUARD_VIEWS 0
# else
#  define NANOM_GUARD_VIEWS 1
# endif
#endif
#ifndef NANOM_GENERATION
# if NANOM_STRICT
#  define NANOM_GENERATION 0
# else
#  define NANOM_GENERATION 1
# endif
#endif
#ifndef NANOM_GENERATION_THROW
# define NANOM_GENERATION_THROW 0
#endif

// [adv:lifetimebound] docs/ADVANCED_CPP.md#lifetimebound
// NANOM_LIFETIMEBOUND — Clang's compile-time dangling-view diagnostic. Applied
// to the zero-copy entry points (from(), as_str()) so a view/span bound to a
// temporary buffer is diagnosed at compile time. Zero runtime cost; expands to
// nothing on compilers without the attribute (e.g. GCC), which still build fine.
// Under NANOM_STRICT the diagnostic is present whenever the toolchain supports
// it; outside strict it is available but unobtrusive.
#if defined(__has_cpp_attribute)
# if __has_cpp_attribute(clang::lifetimebound)
#  define NANOM_LIFETIMEBOUND [[clang::lifetimebound]]
# elif __has_cpp_attribute(msvc::lifetimebound)
#  define NANOM_LIFETIMEBOUND [[msvc::lifetimebound]]
# endif
#endif
#ifndef NANOM_LIFETIMEBOUND
# define NANOM_LIFETIMEBOUND
#endif

// NANOM_HD marks the functions on the zero-copy decode path as callable from a
// GPU kernel. On a normal host build it expands to nothing (zero cost, zero API
// change); under a CUDA/HIP compiler it becomes __host__ __device__ so the exact
// same overlay/decode code runs on the device. The failure/formatting paths
// (error::render, soa storage, the combinators that allocate) are deliberately
// NOT annotated — they stay host-only. See docs/GPU.md and include/nanom/bulk.hpp.
#ifndef NANOM_HD
#  if defined(__CUDACC__) || defined(__HIPCC__) || defined(__CUDA__)
#    define NANOM_HD __host__ __device__
#  else
#    define NANOM_HD
#  endif
#endif

// NANOM_ALWAYS_INLINE — force inlining on free helper function templates (e.g. compile-time
// BitOff struct field traversal) where compiler inline budgets otherwise emit out-of-line calls
// and stack-copied offset tables. Apply to free functions, not lambdas (Clang warns on lambdas).
#ifndef NANOM_ALWAYS_INLINE
#  if defined(__GNUC__) || defined(__clang__)
#    define NANOM_ALWAYS_INLINE __attribute__((always_inline)) inline
#  elif defined(_MSC_VER)
#    define NANOM_ALWAYS_INLINE __forceinline
#  else
#    define NANOM_ALWAYS_INLINE inline
#  endif
#endif

// SPDX-License-Identifier: Apache-2.0
// nanom/nom.hpp — the pure rust-nom parallel: everything a nom user knows, under the same name.
// input/error/result/Parser, the combinator vocabulary (bytes, character, sequence, branch, multi,
// modifiers), binary numbers (be_/le_/ne_), text numbers (dec/hex/float), and bit-level parsing.
// This layer has NO struct reflection, schema, or columnar storage — those sit on top in
// reflect.hpp / schema.hpp / soa.hpp. Include just this header for the parser-only subset.
//
// Contents (search for the "// N." banner, e.g. "// 10. repetition"):
//    0  expected                 std::expected or a stand-in
//    1  input / bytes            zero-copy cursor over your buffer; from(), streaming()
//    2  error                    24-byte POD; render() prints offset, context chain, hex caret
//    3  result<T>                nom's IResult: {value, rest} or error
//    4  Parser concept           any callable input -> result<T>   (4b: fixed_string)
//    5  bytes                    tag, take, take_while, take_until, is_a, ...
//    6  character                chr, one_of, alpha1, digit1, space0, line_ending, ...
//    7  end of input             eof, rest, rest_len
//    8  sequence                 seq, pair, separated_pair, preceded, terminated, delimited
//    9  branch                   alt, permutation
//   10  repetition               many0/1, many_m_n, many_till, count, separated_list, fold_*, length_*
//   11  modifiers                map, map_res, flat_map, opt, verify, cut, context, recognize, ...
//                                (11b: `|` pipeline adaptors)
//   12  binary numbers           be_/le_/ne_ u8..u64, i8..i64, f32/f64
//                                (12b varints, 12c hostile-count guards, 12d little-endian arrays)
//   13  text numbers             dec<T>, hex<T>, float_, double_
//   14  bits                     bits(), take_bits, tag_bits, msb0 / lsb0

#if NANOM_GENERATION
// SPDX-License-Identifier: Apache-2.0
// nanom/generation.hpp — opt-in wire-buffer generation tracking (NANOM_GENERATION).
//
// Compiled out entirely when NANOM_GENERATION=0. When enabled, register buffers with
// wire_arena and parse via from(span, arena); view::get/raw/to_struct validate that
// the arena generation is unchanged and the access lies in bounds.

#if NANOM_GENERATION

#include <cstdio>
#include <exception>
#include <string>

#if defined(__cpp_lib_source_location) && __cpp_lib_source_location >= 201907L
#include <source_location>
#define NANOM_HAS_SOURCE_LOCATION 1
#else
#define NANOM_HAS_SOURCE_LOCATION 0
#endif

namespace nanom {

enum class gen_fault_kind : std::uint8_t {
  stale_generation,
  out_of_arena,
  null_arena,
  null_pointer,
};

enum class gen_action : std::uint8_t { abort, ignore };

/// Registration for a caller-owned wire buffer. Bump generation on invalidate()
/// (free, realloc, vector::clear, scope end).
struct wire_arena {
  const std::byte* base       = nullptr;
  std::size_t      size       = 0;
  std::uint64_t    generation = 1;
#if NANOM_HAS_SOURCE_LOCATION
  std::source_location opened{};
  std::source_location last_invalidate{};
#endif

  constexpr wire_arena() = default;

  constexpr wire_arena(const void* data, std::size_t n) noexcept
      : base(static_cast<const std::byte*>(data)), size(n) {}

  void open(const void* data, std::size_t n
#if NANOM_HAS_SOURCE_LOCATION
            ,
            std::source_location loc = std::source_location::current()
#endif
  ) noexcept {
    base = static_cast<const std::byte*>(data);
    size = n;
    ++generation;
#if NANOM_HAS_SOURCE_LOCATION
    opened = loc;
#endif
  }

  void invalidate(
#if NANOM_HAS_SOURCE_LOCATION
      std::source_location loc = std::source_location::current()
#endif
  ) noexcept {
    ++generation;
    base = nullptr;
    size = 0;
#if NANOM_HAS_SOURCE_LOCATION
    last_invalidate = loc;
#endif
  }

  [[nodiscard]] constexpr bool contains(const std::byte* p, std::size_t len) const noexcept {
    if (len == 0) return true;
    if (!base || !p) return false;
    const auto* end = base + size;
    return p >= base && p + len <= end;
  }
};

struct generation_fault {
  gen_fault_kind    kind = gen_fault_kind::null_pointer;
  const wire_arena* arena = nullptr;
  std::uint64_t     expected_gen = 0;
  std::uint64_t     actual_gen   = 0;
  const std::byte*  access_ptr     = nullptr;
  std::size_t       access_len     = 0;
  std::uint32_t     offset_in_arena = 0;
  const char*       site           = "";
};

using generation_handler_fn = gen_action (*)(const generation_fault&);

/// Optional fault hook (return ignore to continue — unsafe unless testing).
inline generation_handler_fn generation_handler = nullptr;

inline std::string render_generation_fault(const generation_fault& f) {
  std::string out = "nanom generation fault: ";
  switch (f.kind) {
    case gen_fault_kind::stale_generation: out += "stale_generation"; break;
    case gen_fault_kind::out_of_arena: out += "out_of_arena"; break;
    case gen_fault_kind::null_arena: out += "null_arena"; break;
    case gen_fault_kind::null_pointer: out += "null_pointer"; break;
  }
  if (f.site && f.site[0]) {
    out += "\n  at ";
    out += f.site;
  }
  if (f.arena) {
    out += "\n  arena: base=";
    char buf[24];
    std::snprintf(buf, sizeof buf, "%p", static_cast<const void*>(f.arena->base));
    out += buf;
    out += " size=" + std::to_string(f.arena->size);
    out += " gen expected=" + std::to_string(f.expected_gen);
    out += " actual=" + std::to_string(f.actual_gen);
#if NANOM_HAS_SOURCE_LOCATION
    if (f.arena->last_invalidate.line())
      out += "\n  last invalidate: " + std::string(f.arena->last_invalidate.file_name()) + ":" +
             std::to_string(f.arena->last_invalidate.line());
    if (f.arena->opened.line())
      out += "\n  arena opened: " + std::string(f.arena->opened.file_name()) + ":" +
             std::to_string(f.arena->opened.line());
#endif
  }
  out += "\n  access: offset " + std::to_string(f.offset_in_arena);
  out += " len " + std::to_string(f.access_len);
  if (f.arena && f.arena->base && f.access_ptr) {
    const std::size_t total = f.arena->size;
    const std::size_t off   = f.offset_in_arena;
    if (off < total) {
      const std::size_t lo = off >= 8 ? off - 8 : 0;
      const std::size_t hi = std::min(off + 8, total);
      static constexpr char hexd[] = "0123456789abcdef";
      std::string line = "  hex:", caret = "      ";
      for (std::size_t i = lo; i < hi; ++i) {
        const auto b = std::uint8_t(f.arena->base[i]);
        line += ' ';
        line += hexd[b >> 4];
        line += hexd[b & 15];
        caret += (i == off) ? " ^^" : "   ";
      }
      out += "\n" + line + "\n" + caret;
    }
  }
  out += "\n  hint: keep wire_arena alive while using view/bytes; call invalidate() on free/realloc";
  return out;
}

class generation_exception : public std::exception {
 public:
  explicit generation_exception(generation_fault f) : fault_(std::move(f)) {
    msg_ = render_generation_fault(fault_);
  }
  const char* what() const noexcept override { return msg_.c_str(); }
  const generation_fault& fault() const noexcept { return fault_; }

 private:
  generation_fault fault_;
  std::string      msg_;
};

namespace detail {
inline void dispatch_generation_fault(generation_fault f);
inline void check_wire_access(const wire_arena* arena, std::uint64_t expected_gen,
                              const std::byte* p, std::size_t len, const char* site);
}  // namespace detail

/// Zero-copy byte span with optional generation attestation. When arena is null
/// (untracked parse), subscript behaves like a plain span. When arena is set,
/// operator[] / at() validate generation and bounds before access.
struct attested_bytes {
  std::span<const std::byte> span_{};
  const wire_arena*          arena_ = nullptr;
  std::uint64_t              gen_   = 0;

  constexpr attested_bytes() = default;
  constexpr attested_bytes(std::span<const std::byte> s) noexcept : span_(s) {}
  constexpr attested_bytes(std::span<const std::byte> s, const wire_arena* a,
                           std::uint64_t g) noexcept
      : span_(s), arena_(a), gen_(g) {}
  constexpr attested_bytes(const std::byte* p, std::size_t n) noexcept : span_(p, n) {}
  constexpr attested_bytes(const std::byte* p, std::size_t n, const wire_arena* a,
                           std::uint64_t g) noexcept
      : span_(p, n), arena_(a), gen_(g) {}

  [[nodiscard]] constexpr const std::byte* data() const noexcept { return span_.data(); }
  [[nodiscard]] constexpr std::size_t      size() const noexcept { return span_.size(); }
  [[nodiscard]] constexpr bool             empty() const noexcept { return span_.empty(); }
  [[nodiscard]] constexpr auto             begin() const noexcept { return span_.begin(); }
  [[nodiscard]] constexpr auto             end() const noexcept { return span_.end(); }
  [[nodiscard]] constexpr std::span<const std::byte> unchecked_span() const noexcept {
    return span_;
  }

  [[nodiscard]] constexpr attested_bytes subspan(std::size_t offset,
                                                 std::size_t count) const noexcept {
    return attested_bytes{span_.subspan(offset, count), arena_, gen_};
  }

  [[nodiscard]] constexpr attested_bytes subspan(std::size_t offset) const noexcept {
    return attested_bytes{span_.subspan(offset), arena_, gen_};
  }

  NANOM_HD std::uint8_t operator[](std::size_t i) const {
    if consteval {
      return std::uint8_t(span_[i]);
    } else {
      detail::check_wire_access(arena_, gen_, span_.data(), span_.size(),
                                "attested_bytes::operator[]");
      return std::uint8_t(span_[i]);
    }
  }

  NANOM_HD std::uint8_t at(std::size_t i) const {
    if consteval {
      return std::uint8_t(span_[i]);
    } else {
      if (i >= span_.size()) {
        generation_fault f{};
        f.kind = gen_fault_kind::out_of_arena;
        f.arena = arena_;
        f.expected_gen = gen_;
        f.actual_gen = arena_ ? arena_->generation : 0;
        f.access_ptr = span_.data();
        f.access_len = span_.size();
        f.offset_in_arena =
            span_.data() && arena_ && arena_->base && span_.data() >= arena_->base
                ? std::uint32_t(std::size_t(span_.data() - arena_->base) + i)
                : 0;
        f.site = "attested_bytes::at";
        detail::dispatch_generation_fault(std::move(f));
      }
      detail::check_wire_access(arena_, gen_, span_.data(), span_.size(), "attested_bytes::at");
      return std::uint8_t(span_[i]);
    }
  }
};

/// Gap markers for tests/docs — flip to true when the hazard is enforced.
inline constexpr bool attested_bytes_subscript_is_bounds_checked = false;
inline constexpr bool bytes_data_skips_generation_check          = true;
inline constexpr bool unchecked_span_bypasses_generation           = true;
inline constexpr bool in_place_wire_mutation_bumps_generation      = false;

namespace detail {
inline void dispatch_generation_fault(generation_fault f) {
  if (generation_handler) {
    if (generation_handler(f) == gen_action::ignore) return;
  }
  const std::string msg = render_generation_fault(f);
#if NANOM_GENERATION_THROW
  throw generation_exception(std::move(f));
#else
  std::fputs(msg.c_str(), stderr);
  std::fputc('\n', stderr);
  std::abort();
#endif
}

inline void check_wire_access(const wire_arena* arena, std::uint64_t expected_gen,
                              const std::byte* p, std::size_t len, const char* site) {
  if (!arena) return;  // untracked parse — no generation checks
  if (!p) {
    generation_fault f{};
    f.kind = gen_fault_kind::null_pointer;
    f.arena = arena;
    f.expected_gen = expected_gen;
    f.actual_gen = arena ? arena->generation : 0;
    f.access_ptr = p;
    f.access_len = len;
    f.site = site;
    dispatch_generation_fault(std::move(f));
    return;
  }
  if (arena->generation != expected_gen) {
    generation_fault f{};
    f.kind = gen_fault_kind::stale_generation;
    f.arena = arena;
    f.expected_gen = expected_gen;
    f.actual_gen = arena->generation;
    f.access_ptr = p;
    f.access_len = len;
    f.offset_in_arena =
        p >= arena->base ? std::uint32_t(std::size_t(p - arena->base)) : 0;
    f.site = site;
    dispatch_generation_fault(std::move(f));
    return;
  }
  if (!arena->contains(p, len)) {
    generation_fault f{};
    f.kind = gen_fault_kind::out_of_arena;
    f.arena = arena;
    f.expected_gen = expected_gen;
    f.actual_gen = arena->generation;
    f.access_ptr = p;
    f.access_len = len;
    f.offset_in_arena =
        p >= arena->base ? std::uint32_t(std::size_t(p - arena->base)) : 0;
    f.site = site;
    dispatch_generation_fault(std::move(f));
  }
}

}  // namespace detail
}  // namespace nanom

#endif  // NANOM_GENERATION
#endif

namespace nanom {

// ---------------------------------------------------------------------------
// 0. expected — std::expected where available, a minimal stand-in otherwise
//    (clang < 19 with libstdc++ ships the header but disables it)
// ---------------------------------------------------------------------------

// [adv:expected] docs/ADVANCED_CPP.md#expected
#if NANOM_HAS_STD_EXPECTED
template <class T, class E> using expected = std::expected<T, E>;
// A using-declaration, not an alias template: it keeps class template argument deduction, so
// `unexpected(err)` compiles everywhere (clang 18 cannot deduce through an alias template).
using std::unexpected;
#else
template <class E>
class unexpected {
 public:
  constexpr explicit unexpected(E e) : e_(std::move(e)) {}
  constexpr const E& error() const& { return e_; }
  constexpr E&&      error() &&     { return std::move(e_); }
 private:
  E e_;
};

/// Just enough of std::expected for nanom's needs. A real tagged union (value OR
/// error, never both), with the special members trivial whenever T's and E's are,
/// so result<T> has the same size and the same register/copy behaviour as
/// std::expected. (An optional<T> + E pair would make every successful return
/// also construct and copy a whole error — see docs/HOT_PATH_LAYOUT.md.)
template <class T, class E>
class expected {
  static constexpr bool triv_copy =
      std::is_trivially_copy_constructible_v<T> && std::is_trivially_copy_constructible_v<E>;
  static constexpr bool triv_move =
      std::is_trivially_move_constructible_v<T> && std::is_trivially_move_constructible_v<E>;
  static constexpr bool triv_copy_assign =
      triv_copy && std::is_trivially_copy_assignable_v<T> && std::is_trivially_copy_assignable_v<E> &&
      std::is_trivially_destructible_v<T> && std::is_trivially_destructible_v<E>;
  static constexpr bool triv_move_assign =
      triv_move && std::is_trivially_move_assignable_v<T> && std::is_trivially_move_assignable_v<E> &&
      std::is_trivially_destructible_v<T> && std::is_trivially_destructible_v<E>;
  static constexpr bool triv_dtor =
      std::is_trivially_destructible_v<T> && std::is_trivially_destructible_v<E>;

 public:
  using value_type = T;
  using error_type = E;
  template <class U>
    requires std::constructible_from<T, U&&> &&
             (!std::same_as<std::remove_cvref_t<U>, expected>) &&
             (!std::same_as<std::remove_cvref_t<U>, unexpected<E>>)
  constexpr expected(U&& u) : v_(std::forward<U>(u)), has_(true) {}
  constexpr expected(unexpected<E> u) : e_(std::move(u).error()), has_(false) {}

  constexpr expected(const expected&) requires triv_copy = default;
  constexpr expected(const expected& o) requires(!triv_copy) : has_(o.has_) {
    if (has_) std::construct_at(&v_, o.v_);
    else      std::construct_at(&e_, o.e_);
  }
  constexpr expected(expected&&) requires triv_move = default;
  constexpr expected(expected&& o) noexcept(std::is_nothrow_move_constructible_v<T> &&
                                            std::is_nothrow_move_constructible_v<E>)
    requires(!triv_move)
      : has_(o.has_) {
    if (has_) std::construct_at(&v_, std::move(o.v_));
    else      std::construct_at(&e_, std::move(o.e_));
  }
  constexpr expected& operator=(const expected&) requires triv_copy_assign = default;
  constexpr expected& operator=(const expected& o) requires(!triv_copy_assign) {
    if (this != &o) *this = expected(o);  // copy first: a throwing copy leaves *this intact
    return *this;
  }
  constexpr expected& operator=(expected&&) requires triv_move_assign = default;
  constexpr expected& operator=(expected&& o) requires(!triv_move_assign) {
    if (this != &o) {
      destroy(); has_ = o.has_;
      if (has_) std::construct_at(&v_, std::move(o.v_)); else std::construct_at(&e_, std::move(o.e_));
    }
    return *this;
  }
  constexpr ~expected() requires triv_dtor = default;
  constexpr ~expected() requires(!triv_dtor) { destroy(); }

  constexpr bool has_value() const { return has_; }
  constexpr explicit operator bool() const { return has_; }
  constexpr T&       operator*()        { return v_; }
  constexpr const T& operator*() const  { return v_; }
  constexpr T*       operator->()       { return &v_; }
  constexpr const T* operator->() const { return &v_; }
  constexpr E&       error()            { return e_; }
  constexpr const E& error() const      { return e_; }

  // The three comparisons std::expected has, with its meaning, so `r == 16u` and the like compile
  // the same with either expected.
  template <class T2, class E2>
    requires(!std::is_void_v<T2>)
  friend constexpr bool operator==(const expected& x, const expected<T2, E2>& y) {
    if (x.has_value() != y.has_value()) return false;
    return x.has_value() ? static_cast<bool>(*x == *y) : static_cast<bool>(x.error() == y.error());
  }
  template <class T2>
    requires(!requires { typename T2::value_type; typename T2::error_type; } &&
             !requires(const T2& u) { u.error(); } &&
             requires(const T& a, const T2& b) { { a == b } -> std::convertible_to<bool>; })
  friend constexpr bool operator==(const expected& x, const T2& v) {
    return x.has_value() && static_cast<bool>(*x == v);
  }
  template <class E2>
  friend constexpr bool operator==(const expected& x, const unexpected<E2>& e) {
    return !x.has_value() && static_cast<bool>(x.error() == e.error());
  }

 private:
  constexpr void destroy() {
    if (has_) std::destroy_at(&v_);
    else      std::destroy_at(&e_);
  }
  union {
    T v_;
    E e_;
  };
  bool has_;
};
#endif

// ---------------------------------------------------------------------------
// 1. input / bytes — zero-copy views over the buffer being parsed
// ---------------------------------------------------------------------------

#if NANOM_GENERATION
using bytes = attested_bytes;
#else
using bytes = std::span<const std::byte>;
#endif

/// A cursor into the buffer under parse. Copying is cheap; parsers never copy
/// or allocate the underlying data.
///
/// Layout (see docs/HOT_PATH_LAYOUT.md): every non-inlined parser boundary
/// copies an input in and one out (inside done<T>::rest), so it is kept to the
/// two pointers the hot path reads plus ONE packed word:
///   first, last       the unconsumed bytes
///   pos               bits 0..62: offset() of `first` from the buffer start
///                     (base() = first - offset(), for absolute error offsets);
///                     bit 63: live() — the streaming flag
///   arena, gen        (NANOM_GENERATION only) wire-buffer attestation
/// 24 bytes without generation tracking (was 32), 40 with it (was 48).
///
/// Move the cursor with advance()/with_range() (they keep offset() in step), not
/// by assigning `first` directly.
///
/// The copy constructor/assignment are user-provided and copy field by field.
/// That is deliberate: an implicit (trivial) copy is lowered by Clang to 16-byte
/// vector loads, and when the callee has just written `rest` with 8-byte scalar
/// stores every such load misses store-to-load forwarding (~12 cycles each, at
/// every parser boundary). Field-wise copies forward. It costs the
/// trivially-copyable property; input stays trivially destructible, and
/// inlined parsers are unaffected (SROA sees through the copies).
struct input {
  const std::byte* first = nullptr;
  const std::byte* last  = nullptr;

 private:
  static constexpr std::uint64_t live_bit = std::uint64_t(1) << 63;
  std::uint64_t pos_ = 0;  ///< offset of first from the buffer start | live_bit

 public:
#if NANOM_GENERATION
  const wire_arena* arena = nullptr;
  std::uint64_t     gen   = 0;
#endif

  constexpr input() = default;
  constexpr input(bytes b)
      : first(b.data()), last(b.data() + b.size()) {}
  constexpr input(const std::byte* f, const std::byte* l, const std::byte* b,
                  bool lv = false)
      : first(f), last(l),
        pos_(std::uint64_t(f - b) | (lv ? live_bit : std::uint64_t(0))) {}

  NANOM_HD constexpr input(const input& o) noexcept
      : first(o.first), last(o.last), pos_(o.pos_)
#if NANOM_GENERATION
      , arena(o.arena), gen(o.gen)
#endif
  {}
  NANOM_HD constexpr input& operator=(const input& o) noexcept {
    first = o.first;
    last  = o.last;
    pos_  = o.pos_;
#if NANOM_GENERATION
    arena = o.arena;
    gen   = o.gen;
#endif
    return *this;
  }

  NANOM_HD constexpr std::size_t size()   const { return std::size_t(last - first); }
  NANOM_HD constexpr bool        empty()  const { return first == last; }
  /// Absolute offset of `first` from the start of the buffer.
  NANOM_HD constexpr std::size_t offset() const { return std::size_t(pos_ & ~live_bit); }
  /// Start of the whole buffer (what error offsets are relative to).
  NANOM_HD constexpr const std::byte* base() const { return first - offset(); }
  /// Streaming mode: running out of bytes yields an `incomplete` error (fetch
  /// more and retry) instead of a plain backtrackable error. Enable with
  /// nm::streaming(in). Default is complete/whole-buffer mode.
  NANOM_HD constexpr bool live() const { return (pos_ & live_bit) != 0; }
  NANOM_HD constexpr void set_live(bool on) {
    pos_ = on ? (pos_ | live_bit) : (pos_ & ~live_bit);
  }
#if NANOM_GENERATION
  constexpr bytes span() const { return attested_span(size()); }
  NANOM_HD constexpr bytes attested_span(std::size_t n) const { return attested_span(first, n); }
  NANOM_HD constexpr bytes attested_span(const std::byte* p, std::size_t n) const {
    return bytes{p, n, arena, gen};
  }
#else
  constexpr bytes span() const { return {first, size()}; }
  NANOM_HD constexpr bytes attested_span(std::size_t n) const { return {first, n}; }
  NANOM_HD constexpr bytes attested_span(const std::byte* p, std::size_t n) const {
    return {p, n};
  }
#endif
  NANOM_HD constexpr std::uint8_t operator[](std::size_t i) const {
    return std::uint8_t(first[i]);
  }
  /// Cursor advanced by n bytes (precondition: n <= size()).
  NANOM_HD constexpr input advance(std::size_t n) const {
    input o = *this;
    o.first += n;
    o.pos_  += n;
    return o;
  }
  /// Subspan cursor sharing base/streaming/arena metadata (for length_value /
  /// recognize). f must lie within the same buffer.
  NANOM_HD constexpr input with_range(const std::byte* f, const std::byte* l) const {
    input o = *this;
    o.pos_  += std::uint64_t(f - first);  // wraps correctly for f < first
    o.first  = f;
    o.last   = l;
    return o;
  }
  /// First n bytes as a zero-copy span (precondition: n <= size()).
  NANOM_HD constexpr bytes take_span(std::size_t n) const { return attested_span(n); }
  /// Bounds-checked index; empty when i >= size().
  NANOM_HD constexpr std::optional<std::uint8_t> safe_at(std::size_t i) const {
    if (i >= size()) return std::nullopt;
    return std::uint8_t(first[i]);
  }
  /// Bounds-checked advance; empty when n > size().
  NANOM_HD constexpr std::optional<input> checked_advance(std::size_t n) const {
    if (n > size()) return std::nullopt;
    return advance(n);
  }
};

/// Make an input from anything byte-like. NANOM_LIFETIMEBOUND ties the returned
/// cursor to the buffer's lifetime: binding it to a temporary is diagnosed at
/// compile time on toolchains that support the attribute (Clang), which is the
/// compile-time half of nanom's dangling-view defense (see docs/RUST_SAFETY_REVIEW.md).
constexpr input from(bytes b NANOM_LIFETIMEBOUND) { return input(b); }
#if NANOM_GENERATION
inline input from(bytes b NANOM_LIFETIMEBOUND, wire_arena& arena) {
  arena.open(b.data(), b.size());
  input in = from(b.unchecked_span());
  in.arena = &arena;
  in.gen   = arena.generation;
  return in;
}
inline input from(const void* data, std::size_t len, wire_arena& arena) {
  return from(bytes(std::span<const std::byte>(static_cast<const std::byte*>(data), len)), arena);
}
#endif
inline input from(std::string_view s NANOM_LIFETIMEBOUND) {
  return input(bytes(reinterpret_cast<const std::byte*>(s.data()), s.size()));
}
#if !NANOM_STRICT
/// Raw pointer + length entry. Removed under NANOM_STRICT: the strict profile
/// requires a sized span/array/string_view so provenance is never an unbounded
/// (pointer, length) pair a caller can get wrong. Wrap in std::span at the call
/// site to opt back in explicitly.
inline input from(const void* data, std::size_t len) {
  if (!data && len > 0) return input{};
  return input(bytes(static_cast<const std::byte*>(data), len));
}
#endif
template <class T, std::size_t N>
  requires(sizeof(T) == 1)
inline input from(const std::array<T, N>& a NANOM_LIFETIMEBOUND) {
  return input(bytes(reinterpret_cast<const std::byte*>(a.data()), N));
}
#if NANOM_GENERATION
/// std::span convenience (only distinct from from(bytes) when bytes is the
/// attested wrapper; when generation is off, bytes IS std::span and from(bytes)
/// already accepts it).
constexpr input from(std::span<const std::byte> s NANOM_LIFETIMEBOUND) {
  return input(bytes(s.data(), s.size()));
}
#endif
/// std::uint8_t spans (and so std::vector<std::uint8_t>, which converts to one): the same bytes
/// as the std::byte overload. Not constexpr: it reinterpret_casts (as from(std::string_view) does).
/// Written as a pointer+size pair, not std::as_bytes, so the lifetime attribute sees the buffer
/// and not a temporary span.
inline input from(std::span<const std::uint8_t> s NANOM_LIFETIMEBOUND) {
  return input(bytes(reinterpret_cast<const std::byte*>(s.data()), s.size()));
}

/// Mark an input as a stream prefix: parsers that hit the end will report
/// `incomplete` with the byte count still needed, so the caller can refill
/// and retry (nom's streaming mode; default inputs behave like nom complete).
constexpr input streaming(input in) { in.set_live(true); return in; }

/// View a span of raw bytes as text (zero-copy). NANOM_LIFETIMEBOUND ties the
/// returned string_view to the byte buffer so binding it to a temporary is a
/// compile-time diagnostic on supporting toolchains.
inline std::string_view as_str(bytes b NANOM_LIFETIMEBOUND) {
  return {reinterpret_cast<const char*>(b.data()), b.size()};
}

#if NANOM_STRICT
// Compile-time dangling-view guard: a temporary std::string converts to the
// std::string_view from() takes, leaving the returned cursor pointing at freed
// storage the moment the statement ends. Under the strict profile this is a
// compile error instead of a runtime use-after-free (which strict no longer
// tracks at runtime — that is the trade the profile makes). Bind the string to
// a named variable first, then parse it.
input from(std::string&&)       = delete;
input from(const std::string&&) = delete;
// The same for the byte containers the span overloads accept: a temporary vector would bind its
// span to storage destroyed at the end of the full expression.
input from(std::vector<std::uint8_t>&&) = delete;
input from(std::vector<std::byte>&&)    = delete;
#endif

// ---------------------------------------------------------------------------
// 2. error — POD (24 bytes), allocation-free until render()
// ---------------------------------------------------------------------------

/// nom's three-way error model:
///   err        recoverable — alt/opt/many will backtrack over it
///   fail       unrecoverable (produced by cut()) — propagates immediately
///   incomplete need more input (streaming) — complete() turns it into err
enum class errk : std::uint8_t { err, fail, incomplete };

/// Depth of the context() chain an error keeps (innermost first; deeper frames
/// are dropped). 4 is deeper than any realistic hand-written parser nests
/// context() frames.
inline constexpr std::size_t max_context = 4;
/// Upper bound on error::needed in streaming incomplete errors — avoids OOM when
/// callers pre-allocate from hostile length prefixes. 0 still means unknown.
inline constexpr std::uint32_t max_incomplete_needed = 64 * 1024;

/// One context() frame: the label and the offset where the labelled region began.
struct context_frame {
  const char*   label  = "";
  std::uint32_t offset = 0;
};

/// A self-contained copy of an error's context() chain (innermost first), as
/// returned by error::frames(). `expired` is set when the error had frames but
/// they could no longer be recovered (see error).
struct context_chain {
  std::array<context_frame, max_context> frame{};
  std::uint8_t size    = 0;
  bool         expired = false;
  constexpr const context_frame* begin() const { return frame.data(); }
  constexpr const context_frame* end() const { return frame.data() + size; }
  constexpr const context_frame& operator[](std::size_t i) const { return frame[i]; }
};

namespace detail {
/// Per-thread ring of context() frames. error itself only records where its
/// frames sit in this ring (24-byte error instead of 88; see error). Fixed
/// size: the failure path never allocates.
struct context_log {
  static constexpr std::uint32_t cap = 256;  // power of two
  std::array<context_frame, cap> ring{};
  std::uint32_t head = 0;  ///< frames ever written on this thread (monotonic, wraps)
  std::uint16_t tag  = 0;  ///< nonzero id of this thread's log
};
inline std::uint16_t next_context_log_tag() {
  static std::atomic<std::uint16_t> n{0};
  std::uint16_t t;
  do t = std::uint16_t(n.fetch_add(1, std::memory_order_relaxed) + 1); while (t == 0);
  return t;
}
inline context_log& this_thread_context_log() {
  thread_local context_log log = [] { context_log l; l.tag = next_context_log_tag(); return l; }();
  return log;
}
}  // namespace detail

namespace detail {
/// The head of every rendered parse error: "parse <kind> at offset N [(need K more byte(s))]:
/// expected X", then the context() lines. Shared by error::render and the segmented renderer.
/// A template only because error is declared below; Err is always error.
template <class Err>
void append_error_head(std::string& out, const Err& e) {
  out += "parse ";
  out += e.kind == errk::incomplete ? "incomplete" : e.kind == errk::fail ? "failure" : "error";
  out += " at offset " + std::to_string(e.offset);
  if (e.needed) out += " (need " + std::to_string(e.needed) + " more byte(s))";
  out += ": expected ";
  out += e.expected;
  e.append_context(out);
}

/// The hex window of a rendered error: up to 8 bytes either side of `offset` in an input of
/// `total` bytes, with a caret under the failure byte. byte_at(i) fetches byte i (i < total).
template <class ByteAt>
void append_hex_window(std::string& out, std::size_t offset, std::size_t total, ByteAt byte_at) {
  if (offset > total) out += " (offset beyond input, hex window clamped)";
  if (total == 0) return;
  const std::size_t off = std::min<std::size_t>(offset, total);  // clamp bogus offsets
  const std::size_t lo  = off >= 8 ? off - 8 : 0;
  const std::size_t hi  = std::min(off + 8, total);
  static constexpr char hexd[] = "0123456789abcdef";
  std::string line = "  ", caret = "  ";
  for (std::size_t i = lo; i < hi; ++i) {
    const auto b = std::uint8_t(byte_at(i));
    line += hexd[b >> 4];
    line += hexd[b & 15];
    line += ' ';
    caret += (i == off) ? "^^ " : "   ";
  }
  if (off == total) caret += "^^ (end of input)";
  out += "\n" + line + "\n" + caret;
}
}  // namespace detail

/// A parse error: trivially copyable, allocation-free until render(), 24 bytes.
///
/// Small on purpose: result<T> is sized max(done<T>, error), and every
/// non-inlined parser boundary copies it. The context() chain therefore does
/// not live inline; context() records each frame in a fixed per-thread ring
/// (detail::context_log) and the error keeps only {nctx, ctx_tag, ctx_end},
/// the position of its frames there. frames() / render() read them back.
/// Consequences: render() the error (or copy its chain out with frames()) on
/// the thread that produced it, before ~256 further context() frames have been
/// recorded on that thread; otherwise the chain reports `expired` and render()
/// says so. The kind/offset/expected/needed fields are always exact.
struct error {
  using frame = context_frame;

  const char*   expected = "";       ///< static string: what was expected here
  std::uint32_t offset   = 0;        ///< absolute byte offset of the failure
  std::uint32_t needed   = 0;        ///< for incomplete: bytes missing (0 = unknown)
  errk          kind     = errk::err;
  std::uint8_t  nctx     = 0;        ///< context() frames recorded (<= max_context)
  std::uint16_t ctx_tag  = 0;        ///< which thread's context_log holds them
  std::uint32_t ctx_end  = 0;        ///< log position one past the outermost frame

  /// Add an (outer) context() frame. Frames beyond max_context are dropped.
  constexpr void push_context(const char* label, std::size_t off) {
    if consteval {
      return;  // no thread-local ring during constant evaluation: frames are diagnostics only
    } else {
      if (nctx >= max_context) return;
      auto& log = detail::this_thread_context_log();
      if (nctx != 0 && (ctx_tag != log.tag || ctx_end != log.head)) {
        // Another error recorded frames since ours: re-append ours so the chain
        // stays contiguous (or drop it if it was already overwritten).
        const context_chain mine = frames();
        nctx = 0;
        for (std::uint8_t i = 0; i < mine.size; ++i)
          log.ring[log.head++ & (detail::context_log::cap - 1)] = mine.frame[i];
        nctx = mine.size;
      }
      log.ring[log.head++ & (detail::context_log::cap - 1)] = {label, std::uint32_t(off)};
      ++nctx;
      ctx_tag = log.tag;
      ctx_end = log.head;
    }
  }

  /// The context() chain, innermost first, copied out of the per-thread ring.
  context_chain frames() const {
    context_chain c;
    if (nctx == 0) return c;
    const auto& log = detail::this_thread_context_log();
    if (ctx_tag != log.tag || std::uint32_t(log.head - ctx_end) > detail::context_log::cap - nctx) {
      c.expired = true;
      return c;
    }
    for (std::uint8_t i = 0; i < nctx; ++i)
      c.frame[i] = log.ring[(ctx_end - nctx + i) & (detail::context_log::cap - 1)];
    c.size = nctx;
    return c;
  }

  /// Pretty, localized message: offset, context chain, hex window with caret.
  /// This is the only error function that allocates.
  std::string render(input whole) const {
    std::string out;
    detail::append_error_head(out, *this);
    const std::byte* base = whole.base();
    const std::size_t total = base ? std::size_t(whole.last - base) : 0;
    detail::append_hex_window(out, offset, total, [base](std::size_t i) { return base[i]; });
    return out;
  }

  /// The "\n  in <label> (starting at offset N)" lines of render().
  void append_context(std::string& out) const {
    const context_chain c = frames();
    for (const auto& f : c) {
      out += "\n  in ";
      out += f.label;
      out += " (starting at offset " + std::to_string(f.offset) + ")";
    }
    if (c.expired)
      out += "\n  (context() chain no longer available: render errors on the thread that "
             "produced them, before further parsing)";
  }
};

/// Wrap an error for propagation between differently-typed results.
inline unexpected<error> unexp(error e) { return unexpected<error>(std::move(e)); }

// ---------------------------------------------------------------------------
// 3. result<T> — nom's IResult: value + remaining input, or error
// ---------------------------------------------------------------------------

/// Successful parse: the produced value plus the un-consumed rest.
template <class T>
struct done {
  using type = T;
  T     value;
  input rest;
};
template <class T> done(T, input) -> done<T>;

template <class T>
using result = expected<done<T>, error>;

struct unit {};  ///< value of parsers that produce nothing (eof, not_, tag ok…)

/// Build a recoverable error at the current position.
inline unexpected<error> make_err(input at, const char* expected) {
  error e; e.kind = errk::err; e.offset = std::uint32_t(at.offset()); e.expected = expected;
  return unexp(e);
}
/// Ran out of input: `incomplete` on streaming inputs (caller refills and
/// retries), a plain backtrackable error on complete ones. `needed` is kept
/// either way for diagnostics.
inline unexpected<error> make_incomplete(input at, std::size_t needed) {
  error e; e.kind = at.live() ? errk::incomplete : errk::err;
  e.offset = std::uint32_t(at.offset() + at.size());
  e.expected = "more input";
  e.needed = std::uint32_t(std::min(needed, std::size_t(max_incomplete_needed)));
  return unexp(e);
}

// ---------------------------------------------------------------------------
// 4. the Parser concept
// ---------------------------------------------------------------------------

namespace detail {
template <class R>            struct is_result : std::false_type {};
template <class T>            struct is_result<result<T>> : std::true_type {};
}  // namespace detail

// [adv:concepts] docs/ADVANCED_CPP.md#concepts
/// A parser is any callable: (input) -> result<T>. Lambdas qualify; there is
/// no base class and no type erasure on the hot path.
template <class P>
concept Parser = std::invocable<const P&, input> &&
                 detail::is_result<std::invoke_result_t<const P&, input>>::value;

/// The value type a parser produces.
template <Parser P>
using parsed_t = typename std::invoke_result_t<const P&, input>::value_type::type;

// ---------------------------------------------------------------------------
// 4b. fixed_string — string literals as template parameters (tag<"GET">(), get<"name">())
// ---------------------------------------------------------------------------

// [adv:nttp-string] docs/ADVANCED_CPP.md#nttp-string
template <std::size_t N>
struct fixed_string {
  char data[N]{};
  constexpr fixed_string() = default;  // synthesized names (nanom26 reflection) fill data directly
  constexpr fixed_string(const char (&s)[N]) { std::copy_n(s, N, data); }
  constexpr std::string_view sv() const { return {data, N - 1}; }
  constexpr bool operator==(std::string_view s) const { return sv() == s; }
};

// ---------------------------------------------------------------------------
// 5. primitive byte parsers (nom::bytes)
// ---------------------------------------------------------------------------

namespace detail {
constexpr char lower(char c) { return (c >= 'A' && c <= 'Z') ? char(c + 32) : c; }

/// Owns a tag/needle pattern by value (relying on std::string SSO — 15 B on
/// libstdc++, 22 B on libc++) so parsers outlive ephemeral std::string sources
/// while staying compact (<= 32 bytes, branchless data()/size()).
struct owned_pattern {
  std::string s;

  explicit owned_pattern(std::string_view p) : s(p) {}

  const char* data() const noexcept { return s.data(); }
  std::size_t size() const noexcept { return s.size(); }
};
static_assert(sizeof(owned_pattern) <= 32, "owned_pattern should rely on std::string SSO without extra fields");

inline auto make_tag_parser(owned_pattern pat) {
  return [pat = std::move(pat)](input in) -> result<bytes> {
    const std::size_t n = pat.size();
    if (in.size() < n) {
      if (!in.empty() && std::memcmp(in.first, pat.data(), in.size()) != 0)
        return make_err(in, "tag");
      return make_incomplete(in, n - in.size());
    }
    if (n && std::memcmp(in.first, pat.data(), n) != 0) return make_err(in, "tag");
    return done{in.take_span(n), in.advance(n)};
  };
}

inline auto make_tag_no_case_parser(owned_pattern pat) {
  return [pat = std::move(pat)](input in) -> result<bytes> {
    const std::size_t n = pat.size();
    if (in.size() < n) {
      for (std::size_t i = 0; i < in.size(); ++i)
        if (lower(char(in[i])) != lower(pat.data()[i])) return make_err(in, "tag_no_case");
      return make_incomplete(in, n - in.size());
    }
    for (std::size_t i = 0; i < n; ++i)
      if (lower(char(in[i])) != lower(pat.data()[i])) return make_err(in, "tag_no_case");
    return done{in.take_span(n), in.advance(n)};
  };
}
}  // namespace detail

/// tag<"GET">() — zero-overhead, stateless (sizeof == 1), constexpr compile-time tag.
template <fixed_string Pat>
constexpr auto tag() {
  return [](input in) -> result<bytes> {
    constexpr std::size_t n = Pat.sv().size();
    if (in.size() < n) {
      if consteval {
        for (std::size_t i = 0; i < in.size(); ++i)
          if (char(in[i]) != Pat.data[i]) return make_err(in, "tag");
      } else {
        if (!in.empty() && std::memcmp(in.first, Pat.data, in.size()) != 0)
          return make_err(in, "tag");
      }
      return make_incomplete(in, n - in.size());
    }
    if consteval {
      for (std::size_t i = 0; i < n; ++i)
        if (char(in[i]) != Pat.data[i]) return make_err(in, "tag");
    } else {
      if (n && std::memcmp(in.first, Pat.data, n) != 0) return make_err(in, "tag");
    }
    return done{in.take_span(n), in.advance(n)};
  };
}

/// tag("GET") / tag(bytes) — match an exact byte sequence, yield it zero-copy.
/// Stores the pattern by value (SSO via std::string).
inline auto tag(std::string_view pattern) {
  return detail::make_tag_parser(detail::owned_pattern(pattern));
}
constexpr auto tag(bytes pattern) {
  return [pattern](input in) -> result<bytes> {
    if (in.size() < pattern.size()) {
      if (!in.empty() && std::memcmp(in.first, pattern.data(), in.size()) != 0)
        return make_err(in, "tag");
      return make_incomplete(in, pattern.size() - in.size());
    }
    if (!pattern.empty() && std::memcmp(in.first, pattern.data(), pattern.size()) != 0)
      return make_err(in, "tag");
    return done{in.take_span(pattern.size()), in.advance(pattern.size())};
  };
}

/// tag_no_case("http") — ASCII case-insensitive tag.
inline auto tag_no_case(std::string_view pattern) {
  return detail::make_tag_no_case_parser(detail::owned_pattern(pattern));
}

/// take(n) — exactly n bytes, zero-copy.
constexpr auto take(std::size_t n) {
  return [n](input in) -> result<bytes> {
    if (in.size() < n) return make_incomplete(in, n - in.size());
    return done{in.take_span(n), in.advance(n)};
  };
}

namespace detail {
/// Shared engine for the take_while / take_till family.
template <class Pred>
constexpr result<bytes> take_pred(input in, Pred&& pred, std::size_t min,
                                  std::size_t max, const char* what) {
  std::size_t i = 0;
  const std::size_t cap = std::min(max, in.size());
  while (i < cap && pred(std::uint8_t(in[i]))) ++i;
  if (i < min) {
    if (i == in.size()) return make_incomplete(in, min - i);
    return make_err(in.advance(i), what);
  }
  return done{in.take_span(i), in.advance(i)};
}
constexpr std::size_t nmax = std::numeric_limits<std::size_t>::max();
}  // namespace detail

/// take_while(pred) — longest (possibly empty) prefix where pred(byte) holds.
template <class Pred>
constexpr auto take_while(Pred pred) {
  return [pred](input in) { return detail::take_pred(in, pred, 0, detail::nmax, ""); };
}
/// take_while1(pred) — like take_while but the prefix must be non-empty.
template <class Pred>
constexpr auto take_while1(Pred pred) {
  return [pred](input in) {
    return detail::take_pred(in, pred, 1, detail::nmax, "take_while1: at least one matching byte");
  };
}
/// take_while_m_n(m, n, pred) — between m and n matching bytes.
template <class Pred>
constexpr auto take_while_m_n(std::size_t m, std::size_t n, Pred pred) {
  return [m, n, pred](input in) {
    return detail::take_pred(in, pred, m, n, "take_while_m_n: not enough matching bytes");
  };
}
/// take_till(pred) — longest prefix where pred does NOT hold.
template <class Pred>
constexpr auto take_till(Pred pred) {
  return [pred](input in) {
    return detail::take_pred(in, [pred](std::uint8_t b) { return !pred(b); }, 0,
                             detail::nmax, "");
  };
}
template <class Pred>
constexpr auto take_till1(Pred pred) {
  return [pred](input in) {
    return detail::take_pred(in, [pred](std::uint8_t b) { return !pred(b); }, 1,
                             detail::nmax, "take_till1: at least one byte before terminator");
  };
}

namespace detail {
/// 256-bit constexpr byte membership table — owns character sets by value
/// (eliminating dangling string_view captures) and enables O(1) lookup.
struct byte_set {
  std::array<std::uint64_t, 4> bits{};
  constexpr explicit byte_set(std::string_view s) noexcept {
    for (char c : s) {
      const auto b = static_cast<std::uint8_t>(c);
      bits[b >> 6] |= std::uint64_t(1) << (b & 63);
    }
  }
  constexpr bool contains(std::uint8_t b) const noexcept {
    return ((bits[b >> 6] >> (b & 63)) & 1u) != 0;
  }
};
}  // namespace detail

/// take_until("\r\n") — everything before the first occurrence of the needle
/// (needle not consumed). Incomplete if the needle never appears.
/// Owns the needle by value so parsers outlive ephemeral std::string sources.
inline auto take_until(std::string_view needle) {
  return [pat = detail::owned_pattern(needle)](input in) -> result<bytes> {
    const std::string_view hay(reinterpret_cast<const char*>(in.first), in.size());
    const std::string_view ned(pat.data(), pat.size());
    const std::size_t pos = hay.find(ned);
    if (pos == std::string_view::npos) return make_incomplete(in, 1);
    return done{in.take_span(pos), in.advance(pos)};
  };
}

/// is_a("0123456789abcdef") — 1+ bytes from the set. is_not — 1+ bytes NOT in it.
constexpr auto is_a(std::string_view set) {
  return [bs = detail::byte_set(set)](input in) {
    return detail::take_pred(
        in, [bs](std::uint8_t b) { return bs.contains(b); },
        1, detail::nmax, "is_a: byte from set");
  };
}
constexpr auto is_not(std::string_view set) {
  return [bs = detail::byte_set(set)](input in) {
    return detail::take_pred(
        in, [bs](std::uint8_t b) { return !bs.contains(b); },
        1, detail::nmax, "is_not: byte outside set");
  };
}

// ---------------------------------------------------------------------------
// 6. character parsers (nom::character) — return char / string_view, zero-copy
// ---------------------------------------------------------------------------

/// chr('=') — a single specific character (nom's `char`, renamed: keyword).
constexpr auto chr(char c) {
  return [c](input in) -> result<char> {
    if (in.empty()) return make_incomplete(in, 1);
    if (char(in[0]) != c) return make_err(in, "character");
    return done{c, in.advance(1)};
  };
}
/// satisfy(isupper) — one char passing the predicate.
template <class Pred>
constexpr auto satisfy(Pred pred) {
  return [pred](input in) -> result<char> {
    if (in.empty()) return make_incomplete(in, 1);
    if (!pred(char(in[0]))) return make_err(in, "satisfy");
    return done{char(in[0]), in.advance(1)};
  };
}
/// one_of("+-") / none_of("\r\n") — one char (not) in the set.
constexpr auto one_of(std::string_view set) {
  return [bs = detail::byte_set(set)](input in) -> result<char> {
    if (in.empty()) return make_incomplete(in, 1);
    if (!bs.contains(std::uint8_t(in[0]))) return make_err(in, "one_of");
    return done{char(in[0]), in.advance(1)};
  };
}
constexpr auto none_of(std::string_view set) {
  return [bs = detail::byte_set(set)](input in) -> result<char> {
    if (in.empty()) return make_incomplete(in, 1);
    if (bs.contains(std::uint8_t(in[0]))) return make_err(in, "none_of");
    return done{char(in[0]), in.advance(1)};
  };
}
/// anychar — any single char.
inline constexpr auto anychar = [](input in) -> result<char> {
  if (in.empty()) return make_incomplete(in, 1);
  return done{char(in[0]), in.advance(1)};
};

namespace detail {
constexpr bool is_alpha(std::uint8_t b) { return (b|32) >= 'a' && (b|32) <= 'z'; }
constexpr bool is_digit(std::uint8_t b) { return b >= '0' && b <= '9'; }
constexpr bool is_hex(std::uint8_t b)   { return is_digit(b) || ((b|32) >= 'a' && (b|32) <= 'f'); }
constexpr bool is_oct(std::uint8_t b)   { return b >= '0' && b <= '7'; }
constexpr bool is_alnum(std::uint8_t b) { return is_alpha(b) || is_digit(b); }
constexpr bool is_space(std::uint8_t b) { return b == ' ' || b == '\t'; }
constexpr bool is_mspace(std::uint8_t b){ return b == ' ' || b == '\t' || b == '\r' || b == '\n'; }

template <auto Pred>
constexpr result<std::string_view> klass(input in, std::size_t min, const char* what) {
  auto r = take_pred(in, Pred, min, nmax, what);
  if (!r) return unexp(r.error());
  return done{as_str(r->value), r->rest};
}
}  // namespace detail

// alpha0/1, digit0/1, … — runs of a character class, as string_view (zero-copy).
inline constexpr auto alpha0        = [](input in) { return detail::klass<detail::is_alpha>(in, 0, ""); };
inline constexpr auto alpha1        = [](input in) { return detail::klass<detail::is_alpha>(in, 1, "alphabetic"); };
inline constexpr auto digit0        = [](input in) { return detail::klass<detail::is_digit>(in, 0, ""); };
inline constexpr auto digit1        = [](input in) { return detail::klass<detail::is_digit>(in, 1, "digit"); };
inline constexpr auto hex_digit0    = [](input in) { return detail::klass<detail::is_hex>(in, 0, ""); };
inline constexpr auto hex_digit1    = [](input in) { return detail::klass<detail::is_hex>(in, 1, "hex digit"); };
inline constexpr auto oct_digit0    = [](input in) { return detail::klass<detail::is_oct>(in, 0, ""); };
inline constexpr auto oct_digit1    = [](input in) { return detail::klass<detail::is_oct>(in, 1, "octal digit"); };
inline constexpr auto alphanumeric0 = [](input in) { return detail::klass<detail::is_alnum>(in, 0, ""); };
inline constexpr auto alphanumeric1 = [](input in) { return detail::klass<detail::is_alnum>(in, 1, "alphanumeric"); };
inline constexpr auto space0        = [](input in) { return detail::klass<detail::is_space>(in, 0, ""); };
inline constexpr auto space1        = [](input in) { return detail::klass<detail::is_space>(in, 1, "space or tab"); };
inline constexpr auto multispace0   = [](input in) { return detail::klass<detail::is_mspace>(in, 0, ""); };
inline constexpr auto multispace1   = [](input in) { return detail::klass<detail::is_mspace>(in, 1, "whitespace"); };

inline constexpr auto newline = [](input in) { return chr('\n')(in); };
inline constexpr auto tab     = [](input in) { return chr('\t')(in); };
inline constexpr auto crlf    = [](input in) -> result<std::string_view> {
  auto r = tag("\r\n")(in);
  if (!r) return unexp(r.error());
  return done{as_str(r->value), r->rest};
};
/// "\n" or "\r\n"
inline constexpr auto line_ending = [](input in) -> result<std::string_view> {
  if (in.empty()) return make_incomplete(in, 1);
  if (char(in[0]) == '\n') return done{as_str(in.take_span(1)), in.advance(1)};
  if (char(in[0]) == '\r') {
    if (in.size() < 2) return make_incomplete(in, 1);
    if (char(in[1]) == '\n') return done{as_str(in.take_span(2)), in.advance(2)};
  }
  return make_err(in, "line ending");
};
inline constexpr auto not_line_ending = [](input in) {
  auto r = detail::take_pred(in, [](std::uint8_t b) { return b != '\r' && b != '\n'; },
                             0, detail::nmax, "");
  return result<std::string_view>{done{as_str(r->value), r->rest}};
};

// ---------------------------------------------------------------------------
// 7. end-of-input & friends
// ---------------------------------------------------------------------------

/// eof — succeeds (with unit) only if all input is consumed.
inline constexpr auto eof = [](input in) -> result<unit> {
  if (!in.empty()) return make_err(in, "end of input");
  return done{unit{}, in};
};
/// rest — all remaining bytes, zero-copy. rest_len — how many are left.
inline constexpr auto rest = [](input in) -> result<bytes> {
  return done{in.span(), in.advance(in.size())};
};
inline constexpr auto rest_len = [](input in) -> result<std::size_t> {
  return done{in.size(), in};
};

// ---------------------------------------------------------------------------
// 8. sequence combinators (nom::sequence)
// ---------------------------------------------------------------------------

namespace detail {
/// The value type of parser P run on In (parsed_t for input, bit_parsed_t for bit_input).
template <class P, class In>
using step_value_t = typename std::invoke_result_t<const P&, In>::value_type::type;

/// Runs ps in order from `in`, threading the rest through. Yields the tuple of values and the
/// final rest, or the first failing parser's error. Shared by seq (input) and bseq (bit_input).
template <class In, class... Ps>
constexpr auto run_seq(In in, const Ps&... ps)
    -> expected<std::pair<std::tuple<step_value_t<Ps, In>...>, In>, error> {
  std::tuple<std::optional<step_value_t<Ps, In>>...> vals;
  In cur = in;
  error err{};
  bool ok = true;
  auto step = [&]<std::size_t I>(const auto& p, std::integral_constant<std::size_t, I>) {
    if (!ok) return;
    auto r = p(cur);
    if (!r) {
      err = r.error();
      ok = false;
      return;
    }
    std::get<I>(vals).emplace(std::move(r->value));
    cur = r->rest;
  };
  // [adv:index-sequence-fold] docs/ADVANCED_CPP.md#index-sequence-fold
  [&]<std::size_t... I>(std::index_sequence<I...>) {
    (step(ps, std::integral_constant<std::size_t, I>{}), ...);
  }(std::make_index_sequence<sizeof...(Ps)>{});
  if (!ok) return unexp(err);
  auto values = [&]<std::size_t... I>(std::index_sequence<I...>) {
    return std::tuple<step_value_t<Ps, In>...>{std::move(*std::get<I>(vals))...};
  }(std::make_index_sequence<sizeof...(Ps)>{});
  return std::pair{std::move(values), cur};
}
}  // namespace detail

/// seq(p1, p2, …) — run parsers in order, yield std::tuple of their values.
/// (nom calls this `tuple`; `seq` avoids clashing with std::tuple.)
template <Parser... Ps>
  requires(sizeof...(Ps) >= 1)
constexpr auto seq(Ps... ps) {
  return [ps...](input in) -> result<std::tuple<parsed_t<Ps>...>> {
    auto r = detail::run_seq(in, ps...);
    if (!r) return unexp(r.error());
    return done{std::move(r->first), r->second};
  };
}

/// pair(a, b) — two values as std::pair.
template <Parser A, Parser B>
constexpr auto pair(A a, B b) {
  return [a, b](input in) -> result<std::pair<parsed_t<A>, parsed_t<B>>> {
    auto ra = a(in);
    if (!ra) return unexp(ra.error());
    auto rb = b(ra->rest);
    if (!rb) return unexp(rb.error());
    return done{std::pair{std::move(ra->value), std::move(rb->value)}, rb->rest};
  };
}
/// separated_pair(a, sep, b) — a and b keeping both, sep discarded.
template <Parser A, Parser S, Parser B>
constexpr auto separated_pair(A a, S sep, B b) {
  return [a, sep, b](input in) -> result<std::pair<parsed_t<A>, parsed_t<B>>> {
    auto ra = a(in);
    if (!ra) return unexp(ra.error());
    auto rs = sep(ra->rest);
    if (!rs) return unexp(rs.error());
    auto rb = b(rs->rest);
    if (!rb) return unexp(rb.error());
    return done{std::pair{std::move(ra->value), std::move(rb->value)}, rb->rest};
  };
}
/// preceded(skip, keep) — discard the first value, keep the second.
template <Parser A, Parser B>
constexpr auto preceded(A skip, B keep) {
  return [skip, keep](input in) -> result<parsed_t<B>> {
    auto ra = skip(in);
    if (!ra) return unexp(ra.error());
    return keep(ra->rest);
  };
}
/// terminated(keep, skip) — keep the first value, discard the second.
template <Parser A, Parser B>
constexpr auto terminated(A keep, B skip) {
  return [keep, skip](input in) -> result<parsed_t<A>> {
    auto ra = keep(in);
    if (!ra) return unexp(ra.error());
    auto rb = skip(ra->rest);
    if (!rb) return unexp(rb.error());
    return done{std::move(ra->value), rb->rest};
  };
}
/// delimited(open, body, close) — keep only the middle value.
template <Parser O, Parser M, Parser C>
constexpr auto delimited(O open, M body, C close) {
  return [open, body, close](input in) -> result<parsed_t<M>> {
    auto ro = open(in);
    if (!ro) return unexp(ro.error());
    auto rm = body(ro->rest);
    if (!rm) return unexp(rm.error());
    auto rc = close(rm->rest);
    if (!rc) return unexp(rc.error());
    return done{std::move(rm->value), rc->rest};
  };
}

// ---------------------------------------------------------------------------
// 9. branch combinators (nom::branch)
// ---------------------------------------------------------------------------

namespace detail {
/// keep whichever error got further into the input — much better alt
/// diagnostics than nom's "last branch wins".
inline const error& better(const error& a, const error& b) {
  return b.offset > a.offset ? b : a;
}

template <class V, Parser P, Parser... Ps>
constexpr result<V> alt_step(input in, const error* best, const P& p, const Ps&... ps) {
  auto r = p(in);
  if (r) return done{V(std::move(r->value)), r->rest};
  if (r.error().kind != errk::err) return unexp(r.error());  // failure/incomplete: stop
  const error& e = best ? better(*best, r.error()) : r.error();
  if constexpr (sizeof...(Ps) == 0) {
    error out = e;
    if (out.expected[0] == '\0') out.expected = "one of the alternatives";
    return unexp(out);
  } else {
    return alt_step<V>(in, &e, ps...);
  }
}
}  // namespace detail

/// alt(p1, p2, …) — first parser that succeeds wins. Backtracks on
/// recoverable errors; a cut() failure aborts the whole alt (nom semantics).
/// All alternatives must yield a common value type.
namespace detail {
template <class... Ts> struct alt_value { using type = void; };
template <class... Ts>
  requires requires { typename std::common_type<Ts...>::type; }
struct alt_value<Ts...> { using type = std::common_type_t<Ts...>; };
}  // namespace detail
template <Parser P, Parser... Ps>
constexpr auto alt(P p, Ps... ps) {
  using common = typename detail::alt_value<parsed_t<P>, parsed_t<Ps>...>::type;
  static_assert(!std::is_void_v<common>,
                "nanom::alt: the alternatives produce different types with no common type. Map each "
                "into one type first, e.g. nm::map(p, [](auto v) { return my_variant{v}; }) "
                "(docs/RECIPES.md#dispatch-on-a-type-field)");
  using V = std::conditional_t<std::is_void_v<common>, int, common>;
  return [p, ps...](input in) -> result<V> {
    return detail::alt_step<V>(in, nullptr, p, ps...);
  };
}

/// permutation(p1, p2, …) — all parsers exactly once, in any input order;
/// yields the tuple in declaration order.
template <Parser... Ps>
  requires(sizeof...(Ps) >= 1)
constexpr auto permutation(Ps... ps) {
  return [ps...](input in) -> result<std::tuple<parsed_t<Ps>...>> {
    constexpr std::size_t N = sizeof...(Ps);
    std::tuple<std::optional<parsed_t<Ps>>...> slots;
    auto parsers = std::tie(ps...);
    input cur = in;
    error deepest{};
    for (std::size_t round = 0; round < N; ++round) {
      bool progressed = false;
      expected<input, error> abort_err = cur;  // reused as failure carrier
      auto try_one = [&]<std::size_t I>(std::integral_constant<std::size_t, I>) {
        if (progressed || std::get<I>(slots)) return true;
        auto r = std::get<I>(parsers)(cur);
        if (r) {
          std::get<I>(slots).emplace(std::move(r->value));
          cur = r->rest;
          progressed = true;
        } else if (r.error().kind != errk::err) {
          abort_err = unexp(r.error());
          return false;
        } else {
          deepest = detail::better(deepest, r.error());
        }
        return true;
      };
      bool okrun = [&]<std::size_t... Is>(std::index_sequence<Is...>) {
        return (try_one(std::integral_constant<std::size_t, Is>{}) && ...);
      }(std::make_index_sequence<N>{});
      if (!okrun) return unexp(abort_err.error());
      if (!progressed) {
        error e = deepest;
        if (e.expected[0] == '\0') { e.offset = cur.offset(); e.expected = "permutation alternative"; }
        return unexp(e);
      }
    }
    return done{[&]<std::size_t... Is>(std::index_sequence<Is...>) {
      return std::tuple<parsed_t<Ps>...>{std::move(*std::get<Is>(slots))...};
    }(std::make_index_sequence<N>{}), cur};
  };
}

// ---------------------------------------------------------------------------
// 10. repetition combinators (nom::multi)
// ---------------------------------------------------------------------------

/// many0(p) — zero or more, into std::vector. Errors (like nom) if p succeeds
/// without consuming, to prevent infinite loops.
inline constexpr bool many0_guards_zero_consumption = true;
/// Set true when input::operator[] bounds-checks (today use safe_at).
inline constexpr bool input_subscript_is_bounds_checked = false;
/// Set true when input::advance rejects n > size() (today use checked_advance).
inline constexpr bool input_advance_validates_bounds = false;
namespace detail {
/// The loop behind many*, fold_many* and their checked variant: applies p to `cur` up to `max`
/// times, handing each value to sink(value) and advancing `cur`. Ends at the first errk::err
/// failure (cur stays at that point); any other failure is returned. A success that consumes
/// nothing returns make_err(cur, stalled). Yields the number of successes.
template <class P, class Sink>
constexpr expected<std::size_t, error> repeat_each(const P& p, input& cur, std::size_t max, Sink&& sink,
                                                   const char* stalled) {
  std::size_t n = 0;
  while (n < max) {
    auto r = p(cur);
    if (!r) {
      if (r.error().kind != errk::err) return unexp(r.error());
      break;
    }
    if (r->rest.first == cur.first) return make_err(cur, stalled);
    sink(std::move(r->value));
    cur = r->rest;
    ++n;
  }
  return n;
}
/// repeat_each collecting into a vector.
template <class P, class T>
constexpr expected<std::size_t, error> repeat_into(const P& p, input& cur, std::vector<T>& out,
                                                   std::size_t max, const char* stalled) {
  return repeat_each(p, cur, max, [&out](T&& v) { out.push_back(std::move(v)); }, stalled);
}
}  // namespace detail

template <Parser P>
constexpr auto many0(P p) {
  return [p](input in) -> result<std::vector<parsed_t<P>>> {
    std::vector<parsed_t<P>> out;
    input cur = in;
    auto n = detail::repeat_into(p, cur, out, detail::nmax, "many0: inner parser must consume input");
    if (!n) return unexp(n.error());
    return done{std::move(out), cur};
  };
}
/// checked_many0(p, max_rep) — like many0 but stops with an error after max_rep
/// successful matches (default 1M) so a custom inner parser cannot spin forever.
template <Parser P>
constexpr auto checked_many0(P p, std::size_t max_rep = 1'000'000) {
  return [p, max_rep](input in) -> result<std::vector<parsed_t<P>>> {
    std::vector<parsed_t<P>> out;
    input cur = in;
    auto n = detail::repeat_into(p, cur, out, max_rep, "checked_many0: inner parser must consume input");
    if (!n) return unexp(n.error());
    if (*n == max_rep) {  // cap reached: one more match means the input was too repetitive
      auto probe = p(cur);
      if (probe) return make_err(cur, "checked_many0: repetition cap exceeded");
      if (probe.error().kind != errk::err) return unexp(probe.error());
    }
    return done{std::move(out), cur};
  };
}
/// many1(p) — one or more.
template <Parser P>
constexpr auto many1(P p) {
  return [p](input in) -> result<std::vector<parsed_t<P>>> {
    auto first = p(in);
    if (!first) return unexp(first.error());
    if (first->rest.first == in.first)
      return make_err(in, "many1: inner parser must consume input");
    std::vector<parsed_t<P>> out;
    out.push_back(std::move(first->value));
    input cur = first->rest;
    auto n = detail::repeat_into(p, cur, out, detail::nmax, "many1: inner parser must consume input");
    if (!n) return unexp(n.error());
    return done{std::move(out), cur};
  };
}
/// many_m_n(m, n, p) — between m and n repetitions.
template <Parser P>
constexpr auto many_m_n(std::size_t m, std::size_t n, P p) {
  return [m, n, p](input in) -> result<std::vector<parsed_t<P>>> {
    std::vector<parsed_t<P>> out;
    input cur = in;
    auto got = detail::repeat_into(p, cur, out, n, "many_m_n: inner parser must consume input");
    if (!got) return unexp(got.error());
    if (out.size() < m) return make_err(cur, "many_m_n: not enough repetitions");
    return done{std::move(out), cur};
  };
}
/// many_till(p, end) — repeat p until end succeeds; yields {vector, end value}.
template <Parser P, Parser E>
constexpr auto many_till(P p, E end) {
  return [p, end](input in) -> result<std::pair<std::vector<parsed_t<P>>, parsed_t<E>>> {
    std::vector<parsed_t<P>> out;
    input cur = in;
    for (;;) {
      if (auto re = end(cur)) return done{std::pair{std::move(out), std::move(re->value)}, re->rest};
      else if (re.error().kind != errk::err) return unexp(re.error());
      auto r = p(cur);
      if (!r) return unexp(r.error());
      if (r->rest.first == cur.first) return make_err(cur, "many_till: inner parser must consume input");
      out.push_back(std::move(r->value));
      cur = r->rest;
    }
  };
}
/// count(p, n) — exactly n repetitions.
template <Parser P>
constexpr auto count(P p, std::size_t n) {
  return [p, n](input in) -> result<std::vector<parsed_t<P>>> {
    std::vector<parsed_t<P>> out;
    // Cap pre-reservation: a hostile wire count (e.g. length_count(be_u32, u8)
    // with 0xFFFFFFFF) must not trigger a multi-GiB allocation before elements
    // are proven present in the input.
    out.reserve(std::min<std::size_t>(n, std::min<std::size_t>(in.size(), 4096)));
    input cur = in;
    for (std::size_t i = 0; i < n; ++i) {
      auto r = p(cur);
      if (!r) return unexp(r.error());
      out.push_back(std::move(r->value));
      cur = r->rest;
    }
    return done{std::move(out), cur};
  };
}

/// separated_list0(sep, p) / separated_list1 — p (sep p)*, seps discarded.
/// Failure (from cut()) and Incomplete (in streaming mode) propagate.
template <Parser S, Parser P>
constexpr auto separated_list0(S sep, P p) {
  return [sep, p](input in) -> result<std::vector<parsed_t<P>>> {
    std::vector<parsed_t<P>> out;
    auto r = p(in);
    if (!r) {
      if (r.error().kind != errk::err) return unexp(r.error());
      return done{std::move(out), in};
    }
    out.push_back(std::move(r->value));
    input cur = r->rest;
    for (;;) {
      auto rs = sep(cur);
      if (!rs) {
        if (rs.error().kind != errk::err) return unexp(rs.error());
        return done{std::move(out), cur};
      }
      auto rp = p(rs->rest);
      if (!rp) {
        if (rp.error().kind != errk::err) return unexp(rp.error());
        return done{std::move(out), cur};
      }
      if (rp->rest.first == cur.first) return make_err(cur, "separated_list0: no progress");
      out.push_back(std::move(rp->value));
      cur = rp->rest;
    }
  };
}
template <Parser S, Parser P>
constexpr auto separated_list1(S sep, P p) {
  return [sep, p](input in) -> result<std::vector<parsed_t<P>>> {
    auto r = separated_list0(sep, p)(in);
    if (!r) return unexp(r.error());
    if (r->value.empty()) return make_err(in, "separated_list1: at least one element");
    return r;
  };
}

namespace detail {
/// Apply a fold step, accepting both mutating void(Acc&, V) and Rust-style
/// functional Acc(Acc, V) -> Acc callables (never silently discarding a return).
template <class F, class Acc, class V>
constexpr void apply_fold(const F& f, Acc& acc, V&& v) {
  if constexpr (std::invocable<const F&, Acc&, V&&>) {
    if constexpr (std::is_void_v<std::invoke_result_t<const F&, Acc&, V&&>>) {
      f(acc, std::forward<V>(v));
    } else {
      static_assert(std::assignable_from<Acc&, std::invoke_result_t<const F&, Acc&, V&&>>,
                    "nanom fold: non-void fold function must return the updated accumulator");
      acc = f(std::move(acc), std::forward<V>(v));
    }
  } else {
    static_assert(std::invocable<const F&, Acc&&, V&&>,
                  "nanom fold: fold function must accept (Acc&, V) or (Acc, V) -> Acc");
    static_assert(std::assignable_from<Acc&, std::invoke_result_t<const F&, Acc&&, V&&>>,
                  "nanom fold: non-void fold function must return the updated accumulator");
    acc = f(std::move(acc), std::forward<V>(v));
  }
}
/// repeat_each folding each value into acc with f (the fold_many* loop).
template <class P, class Acc, class F>
constexpr expected<std::size_t, error> repeat_fold(const P& p, input& cur, Acc& acc, const F& f,
                                                   std::size_t max, const char* stalled) {
  return repeat_each(p, cur, max, [&](auto&& v) { apply_fold(f, acc, std::forward<decltype(v)>(v)); },
                     stalled);
}
}  // namespace detail

/// fold_many0(p, init, f) — like many0 but folds instead of collecting.
/// init is a callable returning the accumulator; f accepts either mutating
/// void(acc&, value) or functional acc(acc, value) -> acc.
template <Parser P, class Init, class F>
constexpr auto fold_many0(P p, Init init, F f) {
  return [p, init, f](input in) -> result<std::decay_t<std::invoke_result_t<const Init&>>> {
    auto acc = init();
    input cur = in;
    auto n = detail::repeat_fold(p, cur, acc, f, detail::nmax, "fold_many0: inner parser must consume input");
    if (!n) return unexp(n.error());
    return done{std::move(acc), cur};
  };
}
template <Parser P, class Init, class F>
constexpr auto fold_many1(P p, Init init, F f) {
  return [p, init, f](input in) -> result<std::decay_t<std::invoke_result_t<const Init&>>> {
    auto first = p(in);
    if (!first) return unexp(first.error());
    auto acc = init();
    detail::apply_fold(f, acc, std::move(first->value));
    input cur = first->rest;
    auto n = detail::repeat_fold(p, cur, acc, f, detail::nmax, "fold_many1: inner parser must consume input");
    if (!n) return unexp(n.error());
    return done{std::move(acc), cur};
  };
}
template <Parser P, class Init, class F>
constexpr auto fold_many_m_n(std::size_t m, std::size_t n, P p, Init init, F f) {
  return [m, n, p, init, f](input in) -> result<std::decay_t<std::invoke_result_t<const Init&>>> {
    auto acc = init();
    input cur = in;
    auto got = detail::repeat_fold(p, cur, acc, f, n, "fold_many_m_n: inner parser must consume input");
    if (!got) return unexp(got.error());
    if (*got < m) return make_err(cur, "fold_many_m_n: not enough repetitions");
    return done{std::move(acc), cur};
  };
}

/// length_data(np) — np yields a length N; then take N raw bytes (zero-copy).
/// Returned bytes are caller-scoped spans (see span_lifetime_is_caller_scoped).
inline constexpr bool length_prefix_spans_are_unowned = true;
template <Parser N>
constexpr auto length_data(N np) {
  return [np](input in) -> result<bytes> {
    auto rn = np(in);
    if (!rn) return unexp(rn.error());
    return take(std::size_t(rn->value))(rn->rest);
  };
}
/// length_value(np, p) — take a length-prefixed slice, run p on it alone;
/// p must consume the slice's content (errors inside stay localized).
template <Parser N, Parser P>
constexpr auto length_value(N np, P p) {
  return [np, p](input in) -> result<parsed_t<P>> {
    auto rd = length_data(np)(in);
    if (!rd) return unexp(rd.error());
    // sub-input keeps the same base so error offsets remain absolute
    input sub = in.with_range(rd->value.data(), rd->value.data() + rd->value.size());
    auto r = p(sub);
    if (!r) {
      error e = r.error();
      if (e.kind == errk::incomplete) { e.kind = errk::err; e.expected = "value fitting its length prefix"; }
      return unexp(e);
    }
    return done{std::move(r->value), rd->rest};
  };
}
/// length_count(np, p) — np yields N; then exactly N repetitions of p.
template <Parser N, Parser P>
constexpr auto length_count(N np, P p) {
  return [np, p](input in) -> result<std::vector<parsed_t<P>>> {
    auto rn = np(in);
    if (!rn) return unexp(rn.error());
    return count(p, std::size_t(rn->value))(rn->rest);
  };
}

// ---------------------------------------------------------------------------
// 11. modifiers (nom::combinator)
// ---------------------------------------------------------------------------

/// map(p, f) — transform the parsed value.
template <Parser P, class F>
constexpr auto map(P p, F f) {
  return [p, f](input in) -> result<std::decay_t<std::invoke_result_t<const F&, parsed_t<P>&&>>> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    return done{f(std::move(r->value)), r->rest};
  };
}
/// map_opt(p, f) — f returns std::optional; empty optional = parse error.
template <Parser P, class F>
constexpr auto map_opt(P p, F f) {
  return [p, f](input in)
             -> result<typename std::decay_t<std::invoke_result_t<const F&, parsed_t<P>&&>>::value_type> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    auto v = f(std::move(r->value));
    if (!v) return make_err(in, "map_opt: conversion");
    return done{std::move(*v), r->rest};
  };
}
/// map_res(p, f) — f returns std::optional<V> or expected<V, E>; empty/unexpected = parse error.
/// When E is nanom::error, it propagates verbatim; const char* or structs with .what become the message.
template <Parser P, class F>
constexpr auto map_res(P p, F f) {
  return [p, f](input in)
             -> result<typename std::decay_t<std::invoke_result_t<const F&, parsed_t<P>&&>>::value_type> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    auto v = f(std::move(r->value));
    if (!v) {
      if constexpr (requires { v.error(); }) {
        using E = std::decay_t<decltype(v.error())>;
        if constexpr (std::is_same_v<E, error>) {
          return unexp(std::move(v.error()));
        } else if constexpr (std::convertible_to<const E&, const char*>) {
          return make_err(in, static_cast<const char*>(v.error()));
        } else if constexpr (requires { v.error().what; }) {
          return make_err(in, v.error().what);
        } else {
          return make_err(in, "map_res: conversion");
        }
      } else {
        return make_err(in, "map_res: conversion");
      }
    }
    return done{std::move(*v), r->rest};
  };
}

/// map_parser(p, q) — run q over the bytes produced by p (p must yield bytes
/// or string_view).
template <Parser P, Parser Q>
constexpr auto map_parser(P p, Q q) {
  return [p, q](input in) -> result<parsed_t<Q>> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    auto b = [&]() -> bytes {
      if constexpr (std::is_same_v<parsed_t<P>, std::string_view>)
        return bytes(reinterpret_cast<const std::byte*>(r->value.data()), r->value.size());
      else
        return r->value;
    }();
    input sub = in.with_range(b.data(), b.data() + b.size());
    auto rq = q(sub);
    if (!rq) return unexp(rq.error());
    return done{std::move(rq->value), r->rest};
  };
}
/// flat_map(p, f) — f(value) returns the *next parser* (monadic bind).
template <Parser P, class F>
constexpr auto flat_map(P p, F f) {
  return [p, f](input in) {
    using Q = std::decay_t<std::invoke_result_t<const F&, parsed_t<P>&&>>;
    using R = result<parsed_t<Q>>;
    auto r = p(in);
    if (!r) return R{unexp(r.error())};
    return R{f(std::move(r->value))(r->rest)};
  };
}

/// opt(p) — std::optional<V>: engaged on success, nullopt on recoverable
/// error (Failure from cut() and Incomplete in streaming mode still propagate).
template <Parser P>
constexpr auto opt(P p) {
  return [p](input in) -> result<std::optional<parsed_t<P>>> {
    auto r = p(in);
    if (r) return done{std::optional<parsed_t<P>>(std::move(r->value)), r->rest};
    if (r.error().kind != errk::err) return unexp(r.error());
    return done{std::optional<parsed_t<P>>{}, in};
  };
}
/// cond(b, p) — run p only when b is true (optional value).
template <Parser P>
constexpr auto cond(bool b, P p) {
  return [b, p](input in) -> result<std::optional<parsed_t<P>>> {
    if (!b) return done{std::optional<parsed_t<P>>{}, in};
    auto r = p(in);
    if (!r) return unexp(r.error());
    return done{std::optional<parsed_t<P>>(std::move(r->value)), r->rest};
  };
}
/// peek(p) — parse without consuming.
template <Parser P>
constexpr auto peek(P p) {
  return [p](input in) -> result<parsed_t<P>> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    return done{std::move(r->value), in};
  };
}
/// not_(p) — succeed (consuming nothing) iff p fails with recoverable err
/// (Failure from cut() and Incomplete in streaming mode still propagate).
template <Parser P>
constexpr auto not_(P p) {
  return [p](input in) -> result<unit> {
    auto r = p(in);
    if (r) return make_err(in, "not: inner parser must fail");
    if (r.error().kind != errk::err) return unexp(r.error());
    return done{unit{}, in};
  };
}
/// recognize(p) — throw away p's value, yield the raw consumed bytes.
template <Parser P>
constexpr auto recognize(P p) {
  return [p](input in) -> result<bytes> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    const std::size_t n = std::size_t(r->rest.first - in.first);
    return done{in.attested_span(n), r->rest};
  };
}
/// consumed(p) — both the raw bytes and the value, as a pair.
template <Parser P>
constexpr auto consumed(P p) {
  return [p](input in) -> result<std::pair<bytes, parsed_t<P>>> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    const std::size_t n = std::size_t(r->rest.first - in.first);
    return done{std::pair{in.attested_span(n), std::move(r->value)}, r->rest};
  };
}
/// with_crc(body, crc_p, crc_fn) — body, then a stored checksum read by crc_p (e.g. nm::le_u16,
/// nm::be_u32); an error unless crc_fn(the bytes body consumed) equals it. Yields body's value, so
/// no pair to unpack. crc_fn takes std::span<const std::byte> (a lambda; for nanom's CRCs use the
/// type form below, with_crc<nm::crc32>(body, crc_p)). The write side is nc::with_crc.
template <Parser P, Parser C, class F>
constexpr auto with_crc(P body, C crc_p, F crc_fn) {
  static_assert(std::invocable<const F&, std::span<const std::byte>>,
                "nanom::with_crc: crc_fn must take std::span<const std::byte> (e.g. nm::crc32::compute)");
  return [body, crc_p, crc_fn](input in) -> result<parsed_t<P>> {
    auto b = body(in);
    if (!b) return unexp(b.error());
    auto c = crc_p(b->rest);
    if (!c) return unexp(c.error());
    const std::size_t n = std::size_t(b->rest.first - in.first);
    if (std::uint64_t(crc_fn(std::span<const std::byte>(in.attested_span(n)))) != std::uint64_t(c->value))
      return make_err(b->rest, "with_crc: checksum");
    return done{std::move(b->value), c->rest};
  };
}
namespace detail {
/// A CRC type (nm::crc32, nm::crc16_modbus, ...: anything with a static compute(span)) as a function.
template <class Crc>
struct crc_compute_fn {
  constexpr auto operator()(std::span<const std::byte> b) const noexcept { return Crc::compute(b); }
};
}  // namespace detail
/// with_crc<Crc>(body, crc_p) — the same with a CRC type: `nm::with_crc<nm::crc32>(body, nm::be_u32)`.
template <class Crc, Parser P, Parser C>
constexpr auto with_crc(P body, C crc_p) {
  return with_crc(std::move(body), std::move(crc_p), detail::crc_compute_fn<Crc>{});
}
/// value(v, p) — run p, discard its result, yield v.
template <class V, Parser P>
constexpr auto value(V v, P p) {
  return [v, p](input in) -> result<V> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    return done{v, r->rest};
  };
}
/// verify(p, pred) — succeed only if pred(value) holds.
template <Parser P, class Pred>
constexpr auto verify(P p, Pred pred) {
  return [p, pred](input in) -> result<parsed_t<P>> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    if (!pred(std::as_const(r->value))) return make_err(in, "verify: predicate");
    return r;
  };
}
/// success(v) — always succeed with v, consuming nothing. fail() — always fail.
template <class V>
constexpr auto success(V v) {
  return [v](input in) -> result<V> { return done{v, in}; };
}
constexpr auto fail(const char* why = "fail") {
  return [why](input in) -> result<unit> { return make_err(in, why); };
}

/// cut(p) — commit: upgrade p's recoverable errors to failures so enclosing
/// alt/opt/many stop backtracking. THE tool for precise error locations.
template <Parser P>
constexpr auto cut(P p) {
  return [p](input in) -> result<parsed_t<P>> {
    auto r = p(in);
    if (!r && r.error().kind == errk::err) {
      error e = r.error();
      e.kind = errk::fail;
      return unexp(e);
    }
    return r;
  };
}
/// complete(p) — whole-buffer mode: Incomplete becomes a plain error.
template <Parser P>
constexpr auto complete(P p) {
  return [p](input in) -> result<parsed_t<P>> {
    auto r = p(in);
    if (!r && r.error().kind == errk::incomplete) {
      error e = r.error();
      e.kind = errk::err;
      return unexp(e);
    }
    return r;
  };
}
/// all_consuming(p) — p must eat every remaining byte.
template <Parser P>
constexpr auto all_consuming(P p) {
  return [p](input in) -> result<parsed_t<P>> {
    auto r = p(in);
    if (!r) return unexp(r.error());
    if (!r->rest.empty()) return make_err(r->rest, "all_consuming: trailing bytes");
    return r;
  };
}

namespace detail {
template <class T> inline constexpr bool owns_bytes_v = false;
template <class T, class A> inline constexpr bool owns_bytes_v<std::vector<T, A>> = true;
template <class C, class Tr, class A> inline constexpr bool owns_bytes_v<std::basic_string<C, Tr, A>> = true;
template <class T, std::size_t N> inline constexpr bool owns_bytes_v<std::array<T, N>> = true;
}  // namespace detail

/// parse(p, buf) — run p over ALL of buf (trailing bytes are an error) and return the value itself:
/// `*r` is the parsed T, not a done<T>. buf is anything nm::from takes. On failure,
/// `r.error().render(nm::from(buf))` shows where. The value may point into buf (nm::bytes,
/// std::string_view), so buf must outlive it: a temporary container is a compile error.
template <Parser P, class Buf>
constexpr expected<parsed_t<P>, error> parse(const P& p, Buf&& buf) {
  static_assert(std::is_lvalue_reference_v<Buf> || !detail::owns_bytes_v<std::remove_cvref_t<Buf>>,
                "nanom::parse: the buffer is a temporary, and the parsed value may point into it; "
                "store the buffer in a named variable first");
  auto r = all_consuming(p)(from(buf));
  if (!r) return unexpected<error>(r.error());
  return std::move(r->value);
}

/// try_parse(p, buf) — parse(p, buf) as a std::optional (std::nullopt on any error).
template <Parser P, class Buf>
constexpr std::optional<parsed_t<P>> try_parse(const P& p, Buf&& buf) {
  auto r = ::nanom::parse(p, std::forward<Buf>(buf));
  if (!r) return std::nullopt;
  return std::move(*r);
}
/// into<T>(p) — value converted to T (nom's `into`).
template <class T, Parser P>
constexpr auto into(P p) {
  return map(p, [](parsed_t<P>&& v) { return T(std::move(v)); });
}

/// context("ipv4 header", p) — label a region for error messages; labels
/// stack (innermost first) and appear in error::render().
template <Parser P>
constexpr auto context(const char* label, P p) {
  return [label, p](input in) -> result<parsed_t<P>> {
    auto r = p(in);
    if (!r) {
      error e = r.error();
      e.push_context(label, in.offset());
      return unexp(e);
    }
    return r;
  };
}

// ---------------------------------------------------------------------------
// 11b. scoped parser pipeline adaptors (`|`) & latching cursor
// ---------------------------------------------------------------------------
// C++20 std::ranges-style scoped pipes: `|` is ONLY enabled when the LHS is a
// Parser (or another parser_adaptor) and the RHS is a nanom::parser_adaptor.
// It is strictly disjoint from nanom::craft::craft_adaptor.

template <class F>
struct parser_adaptor {
  F fn;
};
template <class F>
parser_adaptor(F) -> parser_adaptor<F>;

template <Parser P, class F>
constexpr auto operator|(P p, parser_adaptor<F> a) {
  return a.fn(std::move(p));
}

template <class F, class G>
constexpr auto operator|(parser_adaptor<F> a, parser_adaptor<G> b) {
  return parser_adaptor{[a = std::move(a), b = std::move(b)](Parser auto p) {
    return b.fn(a.fn(std::move(p)));
  }};
}

// Curried pipe adaptors (0-arg or 1-arg non-Parser overloads — zero ambiguity with prefix forms).
template <class F>
  requires(!Parser<F>)
constexpr auto map(F f) {
  return parser_adaptor{[f = std::move(f)](Parser auto p) { return map(std::move(p), f); }};
}
template <class F>
  requires(!Parser<F>)
constexpr auto map_opt(F f) {
  return parser_adaptor{[f = std::move(f)](Parser auto p) { return map_opt(std::move(p), f); }};
}
template <class F>
  requires(!Parser<F>)
constexpr auto map_res(F f) {
  return parser_adaptor{[f = std::move(f)](Parser auto p) { return map_res(std::move(p), f); }};
}
template <class F>
  requires(!Parser<F>)
constexpr auto flat_map(F f) {
  return parser_adaptor{[f = std::move(f)](Parser auto p) { return flat_map(std::move(p), f); }};
}
template <class Pred>
  requires(!Parser<Pred>)
constexpr auto verify(Pred pred) {
  return parser_adaptor{[pred = std::move(pred)](Parser auto p) { return verify(std::move(p), pred); }};
}
constexpr auto context(const char* label) {
  return parser_adaptor{[label](Parser auto p) { return context(label, std::move(p)); }};
}
template <class T>
constexpr auto into() {
  return parser_adaptor{[](Parser auto p) { return into<T>(std::move(p)); }};
}
constexpr auto opt() {
  return parser_adaptor{[](Parser auto p) { return opt(std::move(p)); }};
}
constexpr auto cut() {
  return parser_adaptor{[](Parser auto p) { return cut(std::move(p)); }};
}
constexpr auto complete() {
  return parser_adaptor{[](Parser auto p) { return complete(std::move(p)); }};
}
constexpr auto all_consuming() {
  return parser_adaptor{[](Parser auto p) { return all_consuming(std::move(p)); }};
}
constexpr auto recognize() {
  return parser_adaptor{[](Parser auto p) { return recognize(std::move(p)); }};
}
constexpr auto consumed() {
  return parser_adaptor{[](Parser auto p) { return consumed(std::move(p)); }};
}
/// Pipe forms: `body | nm::with_crc<nm::crc16_modbus>(nm::le_u16)`, or with a function:
/// `body | nm::with_crc(nm::le_u16, my_crc)`.
template <Parser C, class F>
constexpr auto with_crc(C crc_p, F crc_fn) {
  return parser_adaptor{[crc_p, crc_fn](Parser auto p) { return with_crc(std::move(p), crc_p, crc_fn); }};
}
template <class Crc, Parser C>
constexpr auto with_crc(C crc_p) {
  return with_crc(std::move(crc_p), detail::crc_compute_fn<Crc>{});
}
constexpr auto many0() {
  return parser_adaptor{[](Parser auto p) { return many0(std::move(p)); }};
}
constexpr auto many1() {
  return parser_adaptor{[](Parser auto p) { return many1(std::move(p)); }};
}
constexpr auto peek() {
  return parser_adaptor{[](Parser auto p) { return peek(std::move(p)); }};
}

/// Latching imperative cursor over nanom::input — generalizes manual `cur = r->rest`
/// walkers while latching the FIRST error (preserving offset, needed, and context).
struct cursor {
  input cur;
  error err{};
  bool  ok = true;

  constexpr explicit cursor(input in) noexcept : cur(in) {}

  constexpr explicit operator bool() const noexcept { return ok; }
  constexpr bool empty() const noexcept { return cur.empty(); }
  constexpr std::size_t remaining() const noexcept { return cur.size(); }
  constexpr input rest() const noexcept { return cur; }
  constexpr const error& failure() const noexcept { return err; }

  template <Parser P>
  constexpr parsed_t<P> next(P p) {
    if (!ok) return parsed_t<P>{};
    auto r = p(cur);
    if (!r) {
      err = r.error();
      ok = false;
      return parsed_t<P>{};
    }
    cur = r->rest;
    return std::move(r->value);
  }

  constexpr bytes take(std::size_t n) { return next(::nanom::take(n)); }
  constexpr void skip(std::size_t n) { (void)next(::nanom::take(n)); }

  template <class T>
  constexpr result<T> finish(T val) const {
    if (!ok) return unexp(err);
    return done{std::move(val), cur};
  }
};

// ---------------------------------------------------------------------------
// 12. binary numbers (nom::number) — be_/le_/ne_ × u8..u64, i8..i64, f32, f64
// ---------------------------------------------------------------------------

namespace detail {
template <std::size_t Bytes>
using uint_for_bytes =
    std::conditional_t<Bytes <= 1, std::uint8_t,
    std::conditional_t<Bytes <= 2, std::uint16_t,
    std::conditional_t<Bytes <= 4, std::uint32_t, std::uint64_t>>>;

/// Read Bytes bytes as an unsigned integer with the given byte order.
/// Handles widths that are not a power of two (u24, u48, …) like nom does.
template <std::size_t Bytes>
constexpr result<uint_for_bytes<Bytes>> read_uint(input in, std::endian order) {
  static_assert(Bytes >= 1 && Bytes <= 8);
  if (in.size() < Bytes) return make_incomplete(in, Bytes - in.size());
  using U = uint_for_bytes<Bytes>;
  U v = 0;
  if (order == std::endian::big)
    for (std::size_t i = 0; i < Bytes; ++i) v = U(v << 8) | in[i];
  else
    for (std::size_t i = 0; i < Bytes; ++i) v |= U(U(in[i]) << (8 * i));
  return done{v, in.advance(Bytes)};
}

template <class T> struct signed_of;
template <> struct signed_of<std::uint8_t>  { using type = std::int8_t; };
template <> struct signed_of<std::uint16_t> { using type = std::int16_t; };
template <> struct signed_of<std::uint32_t> { using type = std::int32_t; };
template <> struct signed_of<std::uint64_t> { using type = std::int64_t; };
}  // namespace detail

// --- unsigned, fixed order ---
inline constexpr auto be_u8  = [](input in) { return detail::read_uint<1>(in, std::endian::big); };
inline constexpr auto be_u16 = [](input in) { return detail::read_uint<2>(in, std::endian::big); };
inline constexpr auto be_u24 = [](input in) { return detail::read_uint<3>(in, std::endian::big); };
inline constexpr auto be_u32 = [](input in) { return detail::read_uint<4>(in, std::endian::big); };
inline constexpr auto be_u48 = [](input in) { return detail::read_uint<6>(in, std::endian::big); };
inline constexpr auto be_u64 = [](input in) { return detail::read_uint<8>(in, std::endian::big); };
inline constexpr auto le_u8  = [](input in) { return detail::read_uint<1>(in, std::endian::little); };
inline constexpr auto le_u16 = [](input in) { return detail::read_uint<2>(in, std::endian::little); };
inline constexpr auto le_u24 = [](input in) { return detail::read_uint<3>(in, std::endian::little); };
inline constexpr auto le_u32 = [](input in) { return detail::read_uint<4>(in, std::endian::little); };
inline constexpr auto le_u48 = [](input in) { return detail::read_uint<6>(in, std::endian::little); };
inline constexpr auto le_u64 = [](input in) { return detail::read_uint<8>(in, std::endian::little); };

namespace detail {
template <std::size_t Bytes>
constexpr result<typename signed_of<uint_for_bytes<Bytes>>::type>
read_int(input in, std::endian order) {
  auto r = read_uint<Bytes>(in, order);
  if (!r) return unexp(r.error());
  using S = typename signed_of<uint_for_bytes<Bytes>>::type;
  return done{std::bit_cast<S>(r->value), r->rest};
}
}  // namespace detail

// --- signed, fixed order ---
inline constexpr auto be_i8  = [](input in) { return detail::read_int<1>(in, std::endian::big); };
inline constexpr auto be_i16 = [](input in) { return detail::read_int<2>(in, std::endian::big); };
inline constexpr auto be_i32 = [](input in) { return detail::read_int<4>(in, std::endian::big); };
inline constexpr auto be_i64 = [](input in) { return detail::read_int<8>(in, std::endian::big); };
inline constexpr auto le_i8  = [](input in) { return detail::read_int<1>(in, std::endian::little); };
inline constexpr auto le_i16 = [](input in) { return detail::read_int<2>(in, std::endian::little); };
inline constexpr auto le_i32 = [](input in) { return detail::read_int<4>(in, std::endian::little); };
inline constexpr auto le_i64 = [](input in) { return detail::read_int<8>(in, std::endian::little); };

// --- floats ---
inline constexpr auto be_f32 = [](input in) -> result<float> {
  auto r = detail::read_uint<4>(in, std::endian::big);
  if (!r) return unexp(r.error());
  return done{std::bit_cast<float>(r->value), r->rest};
};
inline constexpr auto be_f64 = [](input in) -> result<double> {
  auto r = detail::read_uint<8>(in, std::endian::big);
  if (!r) return unexp(r.error());
  return done{std::bit_cast<double>(r->value), r->rest};
};
inline constexpr auto le_f32 = [](input in) -> result<float> {
  auto r = detail::read_uint<4>(in, std::endian::little);
  if (!r) return unexp(r.error());
  return done{std::bit_cast<float>(r->value), r->rest};
};
inline constexpr auto le_f64 = [](input in) -> result<double> {
  auto r = detail::read_uint<8>(in, std::endian::little);
  if (!r) return unexp(r.error());
  return done{std::bit_cast<double>(r->value), r->rest};
};

// --- single bytes (nom's u8/i8) ---
inline constexpr auto u8 = be_u8;
inline constexpr auto i8 = [](input in) { return detail::read_int<1>(in, std::endian::big); };

// --- native order + RUNTIME order (for formats like ELF that pick at parse
//     time; nom has no equivalent) ---
inline constexpr auto ne_u16 = [](input in) { return detail::read_uint<2>(in, std::endian::native); };
inline constexpr auto ne_u32 = [](input in) { return detail::read_uint<4>(in, std::endian::native); };
inline constexpr auto ne_u64 = [](input in) { return detail::read_uint<8>(in, std::endian::native); };

/// uint<T>(order) — integer of T's width with an endianness chosen at runtime.
template <class T>
  requires std::integral<T>
constexpr auto uint_(std::endian order) {
  return [order](input in) -> result<T> {
    auto r = detail::read_uint<sizeof(T)>(in, order);
    if (!r) return unexp(r.error());
    return done{T(r->value), r->rest};
  };
}

// ---------------------------------------------------------------------------
// 12b. variable-length integers — ULEB128 / SLEB128 / zigzag (protobuf, Thrift
//      compact, Parquet RLE headers, DWARF, WebAssembly). nom has no equivalent.
// ---------------------------------------------------------------------------

/// Bytes a ULEB128 encoding of a T-wide value can occupy (u32: 5, u64: 10).
template <class T>
inline constexpr std::size_t leb128_max_bytes = (8 * sizeof(T) + 6) / 7;

/// zigzag: maps signed to unsigned so small magnitudes stay small (0,-1,1,-2 -> 0,1,2,3).
template <std::unsigned_integral U>
NANOM_HD constexpr std::make_signed_t<U> zigzag_decode(U u) {
  return std::bit_cast<std::make_signed_t<U>>(U((u >> 1) ^ (U(0) - (u & 1))));
}
template <std::signed_integral S>
NANOM_HD constexpr std::make_unsigned_t<S> zigzag_encode(S s) {
  using U = std::make_unsigned_t<S>;
  // arithmetic shift of the sign bit, done on the unsigned twin (no signed-overflow UB)
  return U(U(std::bit_cast<U>(s) << 1) ^ (U(0) - (std::bit_cast<U>(s) >> (8 * sizeof(S) - 1))));
}

namespace detail {
/// Decode one ULEB128 value of at most leb128_max_bytes<U> bytes. Rejects (a) a value wider than U
/// (the last permitted byte may only carry the bits U still has room for — so a 6th byte for u32,
/// or high garbage in the 10th byte for u64, is an error, never a silent wrap) and (b) running out
/// of input mid-value (incomplete on streaming inputs).
template <std::unsigned_integral U>
NANOM_HD constexpr result<U> read_uleb128(input in) {
  constexpr std::size_t max_bytes = leb128_max_bytes<U>;
  constexpr unsigned    last_bits = 8 * sizeof(U) - 7 * (max_bytes - 1);  // payload bits allowed in the last byte
  const std::size_t avail = in.size() < max_bytes ? in.size() : max_bytes;
  U v = 0;
  for (std::size_t i = 0; i < avail; ++i) {
    const std::uint8_t b = in[i];
    if (i + 1 == max_bytes) {
      // last permitted byte: no continuation, and no payload bits beyond U's width
      if ((b & 0x80u) || (b >> last_bits) != 0) return make_err(in, "varint fitting the target width");
      return done{U(v | (U(b) << (7 * i))), in.advance(i + 1)};
    }
    v |= U(U(b & 0x7fu) << (7 * i));
    if (!(b & 0x80u)) return done{v, in.advance(i + 1)};
  }
  // every byte present had the continuation bit set and we are under max_bytes: need more input
  return make_incomplete(in.advance(in.size()), 1);
}
}  // namespace detail

/// uleb128<U>() — unsigned LEB128 / protobuf "varint" into U (std::uint32_t or std::uint64_t).
template <std::unsigned_integral U = std::uint64_t>
constexpr auto uleb128() {
  return [](input in) -> result<U> { return detail::read_uleb128<U>(in); };
}
/// sleb128<S>() — signed LEB128 (sign-extended from the last byte's bit 6; DWARF / WebAssembly).
template <std::signed_integral S = std::int64_t>
constexpr auto sleb128() {
  return [](input in) -> result<S> {
    using U = std::make_unsigned_t<S>;
    constexpr std::size_t max_bytes = leb128_max_bytes<U>;
    constexpr unsigned    bits      = 8 * sizeof(S);
    const std::size_t avail = in.size() < max_bytes ? in.size() : max_bytes;
    U v = 0;
    for (std::size_t i = 0; i < avail; ++i) {
      const std::uint8_t b = in[i];
      const unsigned shift = unsigned(7 * i);
      v |= U(U(b & 0x7fu) << shift);
      if (!(b & 0x80u)) {
        if (i + 1 == max_bytes) {
          // the unused high bits of the last byte must all copy the sign bit
          const unsigned used = bits - shift;            // bits of this byte that land in S
          const std::uint8_t sign_ext = std::uint8_t((b & 0x7fu) >> (used - 1));
          if (sign_ext != 0 && sign_ext != (0x7fu >> (used - 1)))
            return make_err(in, "sleb128 fitting the target width");
        } else if ((b & 0x40u) && shift + 7 < bits) {
          v |= U(~U(0) << (shift + 7));                  // sign-extend
        }
        return done{std::bit_cast<S>(v), in.advance(i + 1)};
      }
      if (i + 1 == max_bytes) return make_err(in, "sleb128 fitting the target width");
    }
    return make_incomplete(in.advance(in.size()), 1);
  };
}
/// zigzag varint (protobuf sint32/sint64, Thrift compact i16/i32/i64) decoded into S. The varint is
/// read at S's width, so an out-of-range value is an error rather than a truncation.
template <std::signed_integral S>
constexpr auto zigzag_varint() {
  return [](input in) -> result<S> {
    using U = std::make_unsigned_t<std::conditional_t<(sizeof(S) < 4), std::int32_t, S>>;
    auto r = detail::read_uleb128<U>(in);
    if (!r) return unexp(r.error());
    const auto wide = zigzag_decode(r->value);
    if (wide < std::numeric_limits<S>::min() || wide > std::numeric_limits<S>::max())
      return make_err(in, "zigzag varint in range");
    return done{S(wide), r->rest};
  };
}
/// vlq<U>(max_bytes) — big-endian base-128 ("variable-length quantity": MIDI delta times, ASN.1
/// tags and OID arcs): 7 bits per byte, most significant group first, the high bit set on every
/// byte but the last. More than max_bytes bytes, or a value wider than U, is an error.
template <std::unsigned_integral U = std::uint32_t>
constexpr auto vlq(std::size_t max_bytes = leb128_max_bytes<U>) {
  return [max_bytes](input in) -> result<U> {
    U v = 0;
    for (std::size_t i = 0; i < in.size(); ++i) {
      if (i == max_bytes) return make_err(in, "variable-length quantity of at most max_bytes bytes");
      if ((v >> (8 * sizeof(U) - 7)) != 0) return make_err(in, "variable-length quantity fitting the target width");
      const std::uint8_t b = in[i];
      v = U((v << 7) | (b & 0x7fu));
      if (!(b & 0x80u)) return done{v, in.advance(i + 1)};
    }
    return make_incomplete(in.advance(in.size()), 1);
  };
}

inline constexpr auto varint_u32 = [](input in) { return detail::read_uleb128<std::uint32_t>(in); };
inline constexpr auto varint_u64 = [](input in) { return detail::read_uleb128<std::uint64_t>(in); };

/// Encode v as ULEB128 into out (which must hold leb128_max_bytes<U> bytes); returns bytes written.
template <std::unsigned_integral U>
NANOM_HD constexpr std::size_t uleb128_encode(U v, std::byte* out) {
  std::size_t n = 0;
  while (v >= 0x80u) {
    out[n++] = std::byte(std::uint8_t(v) | 0x80u);
    v = U(v >> 7);
  }
  out[n++] = std::byte(std::uint8_t(v));
  return n;
}

// ---------------------------------------------------------------------------
// 12c. hostile-count guards — validate a length/count from the wire BEFORE it sizes anything
// ---------------------------------------------------------------------------

/// True when `count` items of at least `min_item_bytes` each can still fit in `in`. Every element
/// count read from the wire passes through this before a container is reserved, so a 4-byte
/// hostile count can never turn into a multi-gigabyte allocation (overflow-safe: divides, never
/// multiplies).
NANOM_HD constexpr bool count_fits(input in, std::uint64_t count, std::size_t min_item_bytes) {
  if (min_item_bytes == 0) return true;
  return count <= in.size() / min_item_bytes;
}

/// checked_mul / checked_add — overflow-checked size arithmetic for wire-derived values.
template <std::unsigned_integral U>
constexpr std::optional<U> checked_mul(U a, U b) {
  U r{};
  if (__builtin_mul_overflow(a, b, &r)) return std::nullopt;
  return r;
}
template <std::unsigned_integral U>
constexpr std::optional<U> checked_add(U a, U b) {
  U r{};
  if (__builtin_add_overflow(a, b, &r)) return std::nullopt;
  return r;
}

// ---------------------------------------------------------------------------
// 12d. little-endian arrays — typed views over PLAIN-encoded columns / offset tables
// ---------------------------------------------------------------------------

/// le_array<T> — n little-endian T values sitting in the buffer, decoded on access. Never casts
/// the wire to T* (alignment and strict aliasing stay intact); copy_to() is a single memcpy on a
/// little-endian host, which is what a columnar decoder wants for PLAIN pages. as_span() is the
/// true zero-copy path: available only where std::start_lifetime_as_array exists (the C++23
/// facility that makes viewing bytes as T well-defined), the host is little-endian, and the data is
/// suitably aligned — otherwise it returns nullopt and callers fall back to copy_to().
template <class T>
  requires(std::integral<T> || std::floating_point<T>)
class le_array {
 public:
  constexpr le_array() = default;
  constexpr le_array(bytes raw, std::size_t n) : raw_(raw), n_(n) {}
  NANOM_HD constexpr std::size_t size() const { return n_; }
  NANOM_HD constexpr bool        empty() const { return n_ == 0; }
  constexpr bytes raw() const { return raw_; }
  /// Element i (precondition: i < size()).
  constexpr T operator[](std::size_t i) const {
    using U = detail::uint_for_bytes<sizeof(T)>;
    U u = 0;
    const auto* p = raw_.data() + i * sizeof(T);
    for (std::size_t k = 0; k < sizeof(T); ++k) u |= U(U(std::uint8_t(p[k])) << (8 * k));
    return std::bit_cast<T>(u);
  }
  /// Bounds-checked element access.
  constexpr std::optional<T> at(std::size_t i) const {
    if (i >= n_) return std::nullopt;
    return (*this)[i];
  }
  /// Decode all values into out (precondition: out.size() >= size()); returns false otherwise.
  bool copy_to(std::span<T> out) const {
    if (out.size() < n_) return false;
    if constexpr (std::endian::native == std::endian::little) {
      if (n_) std::memcpy(out.data(), raw_.data(), n_ * sizeof(T));
    } else {
      for (std::size_t i = 0; i < n_; ++i) out[i] = (*this)[i];
    }
    return true;
  }
  /// Zero-copy typed span, when the platform can provide one without UB (see class comment).
  std::optional<std::span<const T>> as_span() const {
#if defined(__cpp_lib_start_lifetime_as) && __cpp_lib_start_lifetime_as >= 202207L
    if constexpr (std::endian::native == std::endian::little) {
      if (n_ == 0) return std::span<const T>{};
      if (reinterpret_cast<std::uintptr_t>(raw_.data()) % alignof(T) == 0)
        return std::span<const T>(std::start_lifetime_as_array<const T>(raw_.data(), n_), n_);
    }
#endif
    return std::nullopt;
  }

 private:
  bytes       raw_{};
  std::size_t n_ = 0;
};

/// le_array_of<T>(n) — parser: n little-endian T values (count checked against the input first).
template <class T>
constexpr auto le_array_of(std::size_t n) {
  return [n](input in) -> result<le_array<T>> {
    if (!count_fits(in, n, sizeof(T))) {
      const auto need = n > std::numeric_limits<std::size_t>::max() / sizeof(T)
                            ? std::numeric_limits<std::size_t>::max()
                            : n * sizeof(T) - in.size();
      return make_incomplete(in, need);
    }
    return done{le_array<T>(in.take_span(n * sizeof(T)), n), in.advance(n * sizeof(T))};
  };
}

// ---------------------------------------------------------------------------
// 13. text numbers — decimal / hex / float from ASCII (nom::character +
//     nom::number text parsers)
// ---------------------------------------------------------------------------

/// dec<T>() — decimal integer ("42", "-7" if T is signed), overflow-checked.
template <class T>
  requires std::integral<T>
constexpr auto dec() {
  return [](input in) -> result<T> {
    const char* b = reinterpret_cast<const char*>(in.first);
    const char* e = reinterpret_cast<const char*>(in.last);
    T v{};
    auto [p, ec] = std::from_chars(b, e, v, 10);
    if (ec != std::errc{} || p == b) return make_err(in, "decimal integer");
    return done{v, in.advance(std::size_t(p - b))};
  };
}
/// hex<T>() — hexadecimal integer without prefix ("deadBEEF").
template <class T>
  requires std::unsigned_integral<T>
constexpr auto hex() {
  return [](input in) -> result<T> {
    const char* b = reinterpret_cast<const char*>(in.first);
    const char* e = reinterpret_cast<const char*>(in.last);
    T v{};
    auto [p, ec] = std::from_chars(b, e, v, 16);
    if (ec != std::errc{} || p == b) return make_err(in, "hex integer");
    return done{v, in.advance(std::size_t(p - b))};
  };
}
namespace detail {
// std::from_chars for *floating point* is, in practice, optional: libc++ (through LLVM 18) ships the
// integer overloads but not the floating-point ones, so `std::from_chars(b, e, double&)` there
// resolves to the deleted bool overload and fails to compile. Detect that and fall back to a
// portable parser. Where the library does provide it (libstdc++, MSVC STL) we keep calling
// std::from_chars unchanged, so its correctly-rounded conversion is preserved.
template <class T>
concept has_fp_from_chars = requires(const char* p, T& v) { std::from_chars(p, p, v); };

// 10^0 .. 10^22 are each exactly representable as double.
inline constexpr double pow10_exact[] = {
    1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,  1e10, 1e11,
    1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22};

// m * 10^e. On the classic fast path (|e| <= 22 and m exact as a double, i.e. <= 15 significant
// digits) this is a single correctly-rounded multiply/divide; with more digits or larger magnitudes
// it scales in 10^22 chunks and can differ from a correctly-rounded conversion by a few ulp (e.g. at
// full-precision DBL_MAX). Only the fallback stdlib (libc++) takes this path; libstdc++/MSVC keep
// std::from_chars. A full Eisel-Lemire/big-integer path is deliberately not carried here.
constexpr double scale10(double m, int e) {
  if (m == 0.0) return 0.0;
  if (e >= 0) {
    while (e > 22) { m *= 1e22; e -= 22; }
    return m * pow10_exact[e];
  }
  int k = -e;
  while (k > 22) { m /= 1e22; k -= 22; }
  return m / pow10_exact[k];
}

// Correctly rounded conversion of an already-validated decimal [first, last) through the C
// library's strtod (exact on glibc and Apple's libc). The text is copied with '.' replaced by the
// locale's decimal point, so a program that called setlocale() still gets the same value.
inline double strtod_exact(const char* first, const char* last) {
  const char dp = *std::localeconv()->decimal_point;
  const std::size_t n = std::size_t(last - first);
  char small[64];
  std::string big;
  char* buf = small;
  if (n >= sizeof small) { big.resize(n + 1); buf = big.data(); }
  for (std::size_t i = 0; i < n; ++i) buf[i] = first[i] == '.' ? dp : first[i];
  buf[n] = '\0';
  return std::strtod(buf, nullptr);
}

// Portable std::from_chars(double) for stdlibs lacking it. Matches from_chars' general-format
// grammar: optional leading '-', at least one decimal digit, optional '.', optional [eE][+-]?digits;
// no leading '+' or whitespace. ptr points one past the last consumed character; result_out_of_range
// on overflow/underflow to inf/0. Exact: the fast path is taken only where one multiply/divide is
// correctly rounded (significand <= 2^53, |exponent| <= 22); otherwise strtod_exact at run time.
// In a constant expression the slow path scales in 10^22 steps and may be off by a few ulp.
/// The optional exponent of a decimal at p ([eE][+-]?digits): adds it to exp10 and returns the
/// position after it. A bare 'e' with no digits is not part of the number: p is returned unchanged.
constexpr const char* eat_exponent(const char* p, const char* last, int& exp10) {
  if (p == last || (*p != 'e' && *p != 'E')) return p;
  const char* ep = p + 1;
  bool eneg = false;
  if (ep != last && (*ep == '+' || *ep == '-')) { eneg = (*ep == '-'); ++ep; }
  if (ep == last || *ep < '0' || *ep > '9') return p;
  int e = 0;
  for (; ep != last && *ep >= '0' && *ep <= '9'; ++ep) e = e < 100000 ? e * 10 + (*ep - '0') : e;
  exp10 += eneg ? -e : e;
  return ep;
}

/// The magnitude of the decimal text [first, last) whose first 18 digits are mant * 10^exp10
/// (`dropped`: more digits followed). One multiply/divide where that is exact, strtod otherwise.
constexpr double decimal_value(std::uint64_t mant, int exp10, bool dropped, const char* first,
                               const char* last) {
  const bool fast_exact = !dropped && mant <= (std::uint64_t(1) << 53) && exp10 >= -22 && exp10 <= 22;
  if consteval {
    (void)fast_exact, (void)first, (void)last;
    return scale10(double(mant), exp10);
  } else {
    return fast_exact ? scale10(double(mant), exp10) : strtod_exact(first, last);
  }
}

constexpr std::from_chars_result from_chars_double(const char* first, const char* last, double& out) {
  const char* p = first;
  bool neg = false;
  if (p != last && *p == '-') { neg = true; ++p; }
  const char* magnitude = p;

  std::uint64_t mant = 0;  // significand; digits capped so it can never overflow
  int  digits = 0;
  int  exp10  = 0;
  bool any    = false;
  bool dropped = false;  // more than 18 digits: mant is not the exact significand
  auto eat = [&](bool fractional) {
    for (; p != last && *p >= '0' && *p <= '9'; ++p) {
      any = true;
      if (digits < 18) { mant = mant * 10 + std::uint64_t(*p - '0'); ++digits; if (fractional) --exp10; }
      else { dropped = true; if (!fractional) ++exp10; }  // extra integer digits scale up
    }
  };
  eat(false);
  if (p != last && *p == '.') { ++p; eat(true); }
  if (!any) return {first, std::errc::invalid_argument};  // from_chars needs at least one digit
  p = eat_exponent(p, last, exp10);

  const double v = decimal_value(mant, exp10, dropped, magnitude, p);
  const bool overflow  = (v != 0.0 && v * 2.0 == v);  // v == +inf
  const bool underflow = (v == 0.0 && mant != 0);
  if (overflow || underflow) return {p, std::errc::result_out_of_range};
  out = neg ? -v : v;
  return {p, std::errc{}};
}

// Dispatch to the real from_chars where available (exact), the portable parser otherwise. Two
// constrained overloads (rather than `if constexpr`) so the std::from_chars call lives in a
// template body that is *only instantiated* when the overload is chosen — in a non-template
// function even a discarded `if constexpr` branch is still type-checked, which re-triggers the
// libc++ deleted-overload error. Fp is deduced as double; it only makes the from_chars call
// dependent so it isn't checked at definition on stdlibs that lack it.
template <class Fp>
  requires has_fp_from_chars<Fp>
std::from_chars_result parse_double(const char* first, const char* last, Fp& out) {
  return std::from_chars(first, last, out);
}
template <class Fp>
  requires (!has_fp_from_chars<Fp>)
std::from_chars_result parse_double(const char* first, const char* last, Fp& out) {
  return from_chars_double(first, last, out);
}
}  // namespace detail

/// float_ / double_ — text floating point ("3.14", "-1e9"). (nom: float/double)
inline constexpr auto double_ = [](input in) -> result<double> {
  const char* b = reinterpret_cast<const char*>(in.first);
  const char* e = reinterpret_cast<const char*>(in.last);
  double v{};
  // std::from_chars(double) where the stdlib provides it (correct rounding), else a portable
  // general-format fallback — libc++ through LLVM 18 ships no floating-point from_chars.
  auto [p, ec] = detail::parse_double(b, e, v);
  if (ec != std::errc{} || p == b) return make_err(in, "floating point number");
  return done{v, in.advance(std::size_t(p - b))};
};
inline constexpr auto float_ = [](input in) -> result<float> {
  auto r = double_(in);
  if (!r) return unexp(r.error());
  return done{float(r->value), r->rest};
};
/// Like double_, but inf and nan are errors (reported at the start of the number, as a malformed
/// one is).
inline constexpr auto finite_double = [](input in) -> result<double> {
  auto r = double_(in);
  if (!r) return r;
  if (!std::isfinite(r->value)) return make_err(in, "a finite number");
  return r;
};
/// like float_, but inf and nan are errors. A value too large for float (e.g. "1e39") is also an
/// error, since float_ would round it to inf.
inline constexpr auto finite_float = [](input in) -> result<float> {
  auto r = float_(in);
  if (!r) return r;
  if (!std::isfinite(r->value)) return make_err(in, "a finite number");
  return r;
};

// ---------------------------------------------------------------------------
// 14. bit-level parsing (nom::bits) — with MSB0 *and* LSB0 orders, mixable
// ---------------------------------------------------------------------------

/// Bit numbering within a byte:
///   msb0 — network style, first field occupies the highest bits (nom's only
///          mode; right for IPv4/TCP/VLAN headers)
///   lsb0 — first field occupies the lowest bits (right for many little-endian
///          hardware register layouts, FAT attributes, etc.)
enum class bit_order : std::uint8_t { msb0, lsb0 };

/// Cursor for bit parsers: byte cursor + bit position inside the current byte.
struct bit_input {
  input       in;
  std::size_t bit = 0;  ///< bits already consumed of in.first[0], 0..7
  NANOM_HD constexpr std::size_t bits_left() const { return in.size() * 8 - bit; }
};

template <class T> struct bdone { using type = T; T value; bit_input rest; };
template <class T> bdone(T, bit_input) -> bdone<T>;
template <class T> using bresult = expected<bdone<T>, error>;

namespace detail {
template <class R> struct is_bresult : std::false_type {};
template <class T> struct is_bresult<bresult<T>> : std::true_type {};
}
/// A bit parser: (bit_input) -> bresult<T>.
template <class P>
concept BitParser = std::invocable<const P&, bit_input> &&
                    detail::is_bresult<std::invoke_result_t<const P&, bit_input>>::value;
template <BitParser P>
using bit_parsed_t = typename std::invoke_result_t<const P&, bit_input>::value_type::type;

namespace detail {
/// Consume n bits (n <= 64) in the given order; returns them as the low bits
/// of a std::uint64_t.
NANOM_HD constexpr bresult<std::uint64_t> read_bits(bit_input bi, std::size_t n, bit_order ord) {
  if (bi.bits_left() < n) return make_incomplete(bi.in, (n - bi.bits_left() + 7) / 8);
  std::uint64_t out = 0;
  input cur = bi.in;
  std::size_t bit = bi.bit;
  for (std::size_t got = 0; got < n;) {
    const std::uint8_t byte = cur[0];
    const std::size_t avail = 8 - bit;
    const std::size_t use   = std::min(avail, n - got);
    std::uint64_t piece;
    if (ord == bit_order::msb0) {
      // take `use` bits starting at position (7 - bit) downward
      piece = (byte >> (avail - use)) & ((std::uint64_t(1) << use) - 1);
      out = (out << use) | piece;
    } else {
      // take `use` bits starting at position `bit` upward
      piece = (byte >> bit) & ((std::uint64_t(1) << use) - 1);
      out |= piece << got;
    }
    got += use;
    bit += use;
    if (bit == 8) { bit = 0; cur = cur.advance(1); }
  }
  return bdone{out, bit_input{cur, bit}};
}
}  // namespace detail

/// take_bits<T>(n [, order]) — n bits as a T. Inside bits(...) scope.
template <class T = std::uint64_t>
constexpr auto take_bits(std::size_t n, bit_order ord = bit_order::msb0) {
  return [n, ord](bit_input bi) -> bresult<T> {
    auto r = detail::read_bits(bi, n, ord);
    if (!r) return unexp(r.error());
    return bdone{T(r->value), r->rest};
  };
}
/// tag_bits(pattern, n) — n bits that must equal pattern (nom bits::tag).
constexpr auto tag_bits(std::uint64_t pattern, std::size_t n,
                        bit_order ord = bit_order::msb0) {
  return [pattern, n, ord](bit_input bi) -> bresult<std::uint64_t> {
    auto r = detail::read_bits(bi, n, ord);
    if (!r) return unexp(r.error());
    if (r->value != pattern) return make_err(bi.in, "bit tag");
    return r;
  };
}
/// bool_bit — one bit as bool.
constexpr auto bool_bit(bit_order ord = bit_order::msb0) {
  return [ord](bit_input bi) -> bresult<bool> {
    auto r = detail::read_bits(bi, 1, ord);
    if (!r) return unexp(r.error());
    return bdone{r->value != 0, r->rest};
  };
}

/// bseq(b1, b2, …) — sequence of bit parsers, tuple of values.
template <BitParser... Ps>
  requires(sizeof...(Ps) >= 1)
constexpr auto bseq(Ps... ps) {
  return [ps...](bit_input bi) -> bresult<std::tuple<bit_parsed_t<Ps>...>> {
    auto r = detail::run_seq(bi, ps...);
    if (!r) return unexp(r.error());
    return bdone{std::move(r->first), r->second};
  };
}

/// bits(bp) — enter bit mode: run a bit parser over the byte stream, then
/// round up to the next byte boundary (nom::bits::bits).
template <BitParser P>
constexpr auto bits(P bp) {
  return [bp](input in) -> result<bit_parsed_t<P>> {
    auto r = bp(bit_input{in, 0});
    if (!r) return unexp(r.error());
    input rest = r->rest.in;
    if (r->rest.bit != 0) rest = rest.advance(1);  // round up, partial byte dropped
    return done{std::move(r->value), rest};
  };
}
/// bytes_(p) — inside a bit parser, drop back to byte mode for p
/// (nom::bits::bytes). Requires the cursor to be byte-aligned.
template <Parser P>
constexpr auto bytes_(P p) {
  return [p](bit_input bi) -> bresult<parsed_t<P>> {
    if (bi.bit != 0) return make_err(bi.in, "bytes(): bit cursor must be byte-aligned");
    auto r = p(bi.in);
    if (!r) return unexp(r.error());
    return bdone{std::move(r->value), bit_input{r->rest, 0}};
  };
}

// ---------------------------------------------------------------------------
// sanity pledges (see DESIGN.md §6)
// ---------------------------------------------------------------------------
static_assert(sizeof(error) <= 24, "error must stay small: it sizes result<T> and is copied at every failing boundary");
static_assert(std::is_trivially_copyable_v<error>);
// input is deliberately NOT trivially copyable (field-wise copy: see input) but
// it is trivially destructible and nothrow-copyable.
static_assert(std::is_trivially_destructible_v<input>);
static_assert(std::is_nothrow_copy_constructible_v<input>);
// first, last, pos (+ arena, gen): 24 / 40 bytes with 64-bit pointers, 16 / 32 with 32-bit (wasm32)
inline constexpr std::size_t input_pledge_bytes =
    ((NANOM_GENERATION ? 3 * sizeof(void*) + 16 : 2 * sizeof(void*) + 8) + alignof(std::uint64_t) - 1) /
    alignof(std::uint64_t) * alignof(std::uint64_t);
static_assert(sizeof(input) == input_pledge_bytes, "input: first, last, pos (+ arena, gen)");

}  // namespace nanom

// SPDX-License-Identifier: Apache-2.0
// nanom/reflect.hpp — struct reflection & typed parsing (beyond nom, still "parse into your struct").
// fixed_string, the wire field types (be<>/le<>/ubits<>/ibits<>), the describe<T> seam
// (describe/Described/detail::fld/for_each_field), compile-time wire traits & layout, and the two
// struct parsers strct<T>() (by value) and overlay<T>()/view<T> (zero-copy, decode on access).
// The describe<T> seam has two interchangeable providers, included at the END of this header
// (outside namespace nanom): nanom26.hpp (C++26 P2996 reflection, macro-free) and describe_macro.hpp
// (the NANOM_DESCRIBE registration macro).

/// The first argument of the functions NANOM_DESCRIBE declares. Being a global type, it makes the
/// global namespace one of the places argument-dependent lookup searches, so a NANOM_DESCRIBE line
/// at global scope is found as well as one in the type's own namespace.
struct nanom_adl_tag {};

namespace nanom {

// fixed_string is defined in nom.hpp (shared by tag<"LIT">() and view::get<"field">()).

// ---------------------------------------------------------------------------
// 16. wire field types — endianness and bit width live in the TYPE
// ---------------------------------------------------------------------------

namespace detail {
template <class A, class B>
NANOM_HD constexpr bool wire_eq(A a, B b) noexcept {
  if constexpr (std::is_integral_v<A> && std::is_integral_v<B> &&
                !std::is_same_v<A, bool> && !std::is_same_v<B, bool> &&
                !std::is_same_v<A, char> && !std::is_same_v<B, char>) {
    return std::cmp_equal(a, b);
  } else {
    return a == b;
  }
}
template <class A, class B>
NANOM_HD constexpr auto wire_cmp(A a, B b) noexcept {
  if constexpr (std::is_integral_v<A> && std::is_integral_v<B> &&
                !std::is_same_v<A, bool> && !std::is_same_v<B, bool> &&
                !std::is_same_v<A, char> && !std::is_same_v<B, char>) {
    return std::cmp_less(a, b)    ? std::strong_ordering::less
         : std::cmp_greater(a, b) ? std::strong_ordering::greater
                                  : std::strong_ordering::equal;
  } else {
    return a <=> b;
  }
}
}  // namespace detail

/// be<T> / le<T> — an explicitly big/little-endian wire scalar. Stored as raw
/// bytes (alignment 1, packing-safe); converts to/from host order on access.
/// Mixing be<> and le<> fields in one struct is fine.
template <class T, std::endian E>
  requires(std::integral<T> || std::floating_point<T>)
struct endian_scalar {
  using value_type = T;
  static constexpr std::endian order = E;
  std::array<std::byte, sizeof(T)> raw{};

  constexpr endian_scalar() = default;
  constexpr endian_scalar(T v) { set(v); }

  // [adv:bit-cast] docs/ADVANCED_CPP.md#bit-cast
  NANOM_HD constexpr T get() const {
    using U = detail::uint_for_bytes<sizeof(T)>;
    U u = 0;
    if constexpr (E == std::endian::big)
      for (std::size_t i = 0; i < sizeof(T); ++i) u = U(u << 8) | std::uint8_t(raw[i]);
    else
      for (std::size_t i = 0; i < sizeof(T); ++i) u |= U(U(std::uint8_t(raw[i])) << (8 * i));
    if constexpr (std::floating_point<T>) return std::bit_cast<T>(u);
    else                                  return std::bit_cast<T>(U(u));
  }
  NANOM_HD constexpr void set(T v) {
    using U = detail::uint_for_bytes<sizeof(T)>;
    U u = std::bit_cast<U>(v);
    if constexpr (E == std::endian::big)
      for (std::size_t i = 0; i < sizeof(T); ++i)
        raw[i] = std::byte((u >> (8 * (sizeof(T) - 1 - i))) & 0xff);
    else
      for (std::size_t i = 0; i < sizeof(T); ++i) raw[i] = std::byte((u >> (8 * i)) & 0xff);
  }
  NANOM_HD constexpr operator T() const { return get(); }

  NANOM_HD friend constexpr bool operator==(endian_scalar a, endian_scalar b) {
    return a.get() == b.get();
  }
  NANOM_HD friend constexpr auto operator<=>(endian_scalar a, endian_scalar b) {
    return a.get() <=> b.get();
  }
  template <class U>
    requires(std::integral<U> || std::floating_point<U>)
  NANOM_HD friend constexpr bool operator==(endian_scalar a, U b) {
    return detail::wire_eq(a.get(), b);
  }
  template <class U>
    requires(std::integral<U> || std::floating_point<U>)
  NANOM_HD friend constexpr auto operator<=>(endian_scalar a, U b) {
    return detail::wire_cmp(a.get(), b);
  }
};
template <class T> using be = endian_scalar<T, std::endian::big>;
template <class T> using le = endian_scalar<T, std::endian::little>;

/// be_uint<Bytes> / le_uint<Bytes> — fixed-width byte-aligned unsigned wire
/// integers of any width 1..8 bytes (notably 24-bit be_u24_t and 48-bit
/// be_u48_t for gPTP timestamps, SOME/IP TTLs, and 24-bit frame lengths).
template <std::size_t Bytes, std::endian E>
  requires(Bytes >= 1 && Bytes <= 8)
struct endian_uint {
  using value_type = detail::uint_for_bytes<Bytes>;
  static constexpr std::endian order      = E;
  static constexpr std::size_t wire_bytes = Bytes;
  std::array<std::byte, Bytes> raw{};

  constexpr endian_uint() = default;
  constexpr endian_uint(value_type v) { set(v); }

  NANOM_HD constexpr value_type get() const {
    value_type u = 0;
    if constexpr (E == std::endian::big)
      for (std::size_t i = 0; i < Bytes; ++i) u = value_type((u << 8) | std::uint8_t(raw[i]));
    else
      for (std::size_t i = 0; i < Bytes; ++i)
        u = value_type(u | (value_type(std::uint8_t(raw[i])) << (8 * i)));
    return u;
  }
  NANOM_HD constexpr void set(value_type v) {
    if constexpr (E == std::endian::big)
      for (std::size_t i = 0; i < Bytes; ++i)
        raw[i] = std::byte((v >> (8 * (Bytes - 1 - i))) & 0xff);
    else
      for (std::size_t i = 0; i < Bytes; ++i) raw[i] = std::byte((v >> (8 * i)) & 0xff);
  }
  NANOM_HD constexpr operator value_type() const { return get(); }

  NANOM_HD friend constexpr bool operator==(endian_uint a, endian_uint b) {
    return a.raw == b.raw;
  }
  NANOM_HD friend constexpr auto operator<=>(endian_uint a, endian_uint b) {
    return a.get() <=> b.get();
  }
  template <class U>
    requires(std::integral<U>)
  NANOM_HD friend constexpr bool operator==(endian_uint a, U b) {
    return detail::wire_eq(a.get(), b);
  }
  template <class U>
    requires(std::integral<U>)
  NANOM_HD friend constexpr auto operator<=>(endian_uint a, U b) {
    return detail::wire_cmp(a.get(), b);
  }
};
template <std::size_t Bytes> using be_uint = endian_uint<Bytes, std::endian::big>;
template <std::size_t Bytes> using le_uint = endian_uint<Bytes, std::endian::little>;
using be_u24_t = be_uint<3>;
using le_u24_t = le_uint<3>;
using be_u48_t = be_uint<6>;
using le_u48_t = le_uint<6>;

namespace detail {
template <unsigned Bits>
using uint_for_bits = uint_for_bytes<(Bits + 7) / 8>;
}

/// ubits<N> / ibits<N> — an N-bit unsigned/signed field. Consecutive bit
/// fields in a described struct are packed together; each run must end on a
/// byte boundary (checked at compile time). Default bit order is msb0
/// (network); pass bit_order::lsb0 for LSB-first register layouts. Orders may
/// be mixed between runs, but no byte may hold bits of both orders (msb0 fills a
/// byte from the top, lsb0 from the bottom; a compile-time check enforces it).
template <unsigned N, bit_order O = bit_order::msb0>
  requires(N >= 1 && N <= 64)
struct ubits {
  using value_type = detail::uint_for_bits<N>;
  static constexpr unsigned  bits  = N;
  static constexpr bit_order order = O;
  value_type v{};

  constexpr ubits() = default;
  constexpr ubits(value_type x) : v(x) {}
  constexpr ubits& operator=(value_type x) { v = x; return *this; }
  constexpr operator value_type() const { return v; }

  friend constexpr bool operator==(ubits a, ubits b) = default;
  friend constexpr auto operator<=>(ubits a, ubits b) = default;
  template <class U>
    requires(std::integral<U>)
  friend constexpr bool operator==(ubits a, U b) { return detail::wire_eq(a.v, b); }
  template <class U>
    requires(std::integral<U>)
  friend constexpr auto operator<=>(ubits a, U b) { return detail::wire_cmp(a.v, b); }
};
template <unsigned N, bit_order O = bit_order::msb0>
  requires(N >= 2 && N <= 64)
struct ibits {
  using value_type = std::make_signed_t<detail::uint_for_bits<N>>;
  static constexpr unsigned  bits  = N;
  static constexpr bit_order order = O;
  value_type v{};

  constexpr ibits() = default;
  constexpr ibits(value_type x) : v(x) {}
  constexpr ibits& operator=(value_type x) { v = x; return *this; }
  constexpr operator value_type() const { return v; }

  friend constexpr bool operator==(ibits a, ibits b) = default;
  friend constexpr auto operator<=>(ibits a, ibits b) = default;
  template <class U>
    requires(std::integral<U>)
  friend constexpr bool operator==(ibits a, U b) { return detail::wire_eq(a.v, b); }
  template <class U>
    requires(std::integral<U>)
  friend constexpr auto operator<=>(ibits a, U b) { return detail::wire_cmp(a.v, b); }
};

// ---------------------------------------------------------------------------
// 17. struct registration — NANOM_DESCRIBE (C++26: this macro layer is the
//     only thing P2996 reflection will replace)
// ---------------------------------------------------------------------------

/// Filled in by NANOM_DESCRIBE. The single customization point for all
/// reflection: strct(), overlay(), schema_of(), soa, to_json, csv…
/// (A hand-written explicit specialization also works, and wins over the macro.)
template <class T>
struct describe;  // intentionally undefined for unregistered types

namespace detail {
/// T was registered with NANOM_DESCRIBE (the two functions it declares are found by ADL).
template <class T>
concept adl_described = requires { nanom_describe_fields(::nanom_adl_tag{}, static_cast<T*>(nullptr)); };
}  // namespace detail

/// What NANOM_DESCRIBE declares, next to the type or at global scope, found by ADL. Under C++26
/// reflection nanom26's partial specialization steps aside for these types (NANOM_DESCRIBE_FORCE_MACRO).
template <detail::adl_described T>
struct describe<T> {
  static constexpr const char* name() { return nanom_describe_name(::nanom_adl_tag{}, static_cast<T*>(nullptr)); }
  static constexpr auto fields() { return nanom_describe_fields(::nanom_adl_tag{}, static_cast<T*>(nullptr)); }
};

template <class T>
concept Described = requires {
  describe<std::remove_cv_t<T>>::fields();
  describe<std::remove_cv_t<T>>::name();
};

namespace detail {
template <class M> struct member_type;
template <class C, class M> struct member_type<M C::*> { using type = M; };
template <auto P> using member_t = typename member_type<std::remove_cv_t<decltype(P)>>::type;

/// One registered field: name + member pointer, all compile-time.
template <fixed_string Name, auto MemPtr>
struct fld {
  static constexpr auto name    = Name;
  static constexpr auto mem_ptr = MemPtr;
  using value_type              = member_t<MemPtr>;
};

/// Visit every registered field of T in declaration order: v(f) receives a fld<> value — read
/// decltype(f)::name / ::mem_ptr / member_t<decltype(f)::mem_ptr>. THE one field-iteration
/// primitive: every walk over describe<T>::fields() in the library goes through here, so the
/// tuple-unpacking boilerplate lives in exactly one place.
template <class T, class V>
NANOM_HD constexpr void for_each_field(V&& v) {
  std::apply([&](auto... f) { (v(f), ...); }, describe<std::remove_cv_t<T>>::fields());
}
}  // namespace detail

// (The two describe<T> providers — nanom26.hpp reflection / describe_macro.hpp registration
// macro — are included at the END of this header, outside namespace nanom; see there.)

// ---------------------------------------------------------------------------
// 18. wire traits, user-defined wire_codec<T>, & compile-time layout
// ---------------------------------------------------------------------------

/// Public customization point for user-defined wire field types (fixed-point,
/// float16/bfloat16, scaled integers, validated enums, custom bit encodings).
///
/// Specialize `nanom::wire_codec<MyType>` with:
///   using wire_type = ...;  // any built-in wire type (be<u16>, le<i16>, ubits<12>, ...)
///   static constexpr MyType decode(WireDecoded raw);
/// Optional write-side hook (used by emit.hpp / craft.hpp / overlay_mut):
///   static constexpr auto encode(const MyType& v);  // returns WireDecoded or wire_type or expected<..., const char*>
/// Optional Arrow/SoA/JSON projection hook (used by schema.hpp / soa.hpp):
///   static constexpr auto to_arrow(const MyType& v); // returns an Arrow-native scalar (e.g. double, uint8_t)
template <class T>
struct wire_codec {};

template <class T>
concept CustomWireCodec = requires {
  typename wire_codec<std::remove_cvref_t<T>>::wire_type;
  &wire_codec<std::remove_cvref_t<T>>::decode;
};

namespace detail {

template <class F> struct wire;  // wire representation of one field type

template <class F>
  requires CustomWireCodec<F>
struct wire<F> {
  using raw_wire = typename wire_codec<std::remove_cvref_t<F>>::wire_type;
  static constexpr std::size_t bits = wire<raw_wire>::bits;
  static constexpr bool is_bits = wire<raw_wire>::is_bits;
  using decoded = std::remove_cvref_t<F>;
};

template <class T>
  requires((std::integral<T> || std::floating_point<T>) && !CustomWireCodec<T>)
struct wire<T> {                                 // native scalar: endianness
  static constexpr std::size_t bits = 8 * sizeof(T);   // chosen at parse time
  static constexpr bool is_bits = false;
  using decoded = T;
};
template <class T, std::endian E>
struct wire<endian_scalar<T, E>> {
  static constexpr std::size_t bits = 8 * sizeof(T);
  static constexpr bool is_bits = false;
  using decoded = T;
};
template <std::size_t Bytes, std::endian E>
struct wire<endian_uint<Bytes, E>> {
  static constexpr std::size_t bits = 8 * Bytes;
  static constexpr bool is_bits = false;
  using decoded = typename endian_uint<Bytes, E>::value_type;
};
template <unsigned N, bit_order O>
struct wire<ubits<N, O>> {
  static constexpr std::size_t bits = N;
  static constexpr bool is_bits = true;
  using decoded = typename ubits<N, O>::value_type;
};
template <unsigned N, bit_order O>
struct wire<ibits<N, O>> {
  static constexpr std::size_t bits = N;
  static constexpr bool is_bits = true;
  using decoded = typename ibits<N, O>::value_type;
};
template <class U, std::size_t N>
struct wire<std::array<U, N>> {
  static constexpr std::size_t bits = N * wire<U>::bits;
  static constexpr bool is_bits = false;
  using decoded = std::array<typename wire<U>::decoded, N>;
  static_assert(!wire<U>::is_bits, "arrays of bit fields are not supported");
  static_assert(wire<U>::bits % 8 == 0, "nanom: array elements must be a whole number of bytes");
};
template <Described T>
  requires(!CustomWireCodec<T>)
struct wire<T> {
  static constexpr std::size_t bits = []() {
    std::size_t total = 0;
    for_each_field<T>([&](auto f) { total += wire<member_t<decltype(f)::mem_ptr>>::bits; });
    return total;
  }();
  static constexpr bool is_bits = false;
  using decoded = T;
};

template <class T>
constexpr std::size_t field_count_v = std::tuple_size_v<decltype(describe<T>::fields())>;

/// Bit offset of every field, computed once at compile time.
template <Described T>
NANOM_HD constexpr auto field_bit_offsets() {
  std::array<std::size_t, field_count_v<T>> off{};
  std::size_t cur = 0, i = 0;
  for_each_field<T>([&](auto f) {
    off[i++] = cur;
    cur += wire<member_t<decltype(f)::mem_ptr>>::bits;
  });
  return off;
}

template <class F> struct bit_order_of { static constexpr int value = -1; };  // not a bit field
template <unsigned N, bit_order O> struct bit_order_of<ubits<N, O>> { static constexpr int value = int(O); };
template <unsigned N, bit_order O> struct bit_order_of<ibits<N, O>> { static constexpr int value = int(O); };
template <CustomWireCodec F>
struct bit_order_of<F> {
  static constexpr int value = bit_order_of<typename wire_codec<std::remove_cvref_t<F>>::wire_type>::value;
};

/// Layout validity: every non-bit field byte-aligned, total a whole number of
/// bytes, and no byte shared by msb0 and lsb0 bit fields (the two orders fill a
/// byte from opposite ends, so a shared byte has no single meaning: each order
/// run must start and end on a byte boundary). Evaluated at compile time;
/// strct/overlay/emit static_assert on it.
template <Described T>
constexpr bool layout_ok() {
  constexpr auto off = field_bit_offsets<T>();
  bool ok = wire<T>::bits % 8 == 0;
  std::size_t i = 0;
  int prev_order = -1;          // order of the bit field before, or -1
  std::size_t prev_end = 0;     // its end bit
  for_each_field<T>([&](auto f) {
    using F = member_t<decltype(f)::mem_ptr>;
    ok = ok && (wire<F>::is_bits || off[i] % 8 == 0);
    constexpr int o = bit_order_of<F>::value;
    if (o >= 0 && prev_order >= 0 && o != prev_order) ok = ok && prev_end % 8 == 0;
    prev_order = o;
    prev_end = off[i] + wire<F>::bits;
    ++i;
  });
  return ok;
}

}  // namespace detail

/// Serialized size of a described struct on the wire, in bytes.
template <Described T>
inline constexpr std::size_t wire_size_v = detail::wire<T>::bits / 8;

namespace detail {

template <class T> struct is_std_array : std::false_type {};
template <class U, std::size_t N> struct is_std_array<std::array<U, N>> : std::true_type {};
template <class T> constexpr bool is_std_array_v = is_std_array<T>::value;

/// A std::array of a plain 1-byte integral (MAC / IP address, name field): its
/// wire bytes ARE the value, so an overlay can hand back a zero-copy span.
template <class T> struct is_byte_array : std::false_type {};
template <class E, std::size_t N>
struct is_byte_array<std::array<E, N>>
    : std::bool_constant<std::is_integral_v<E> && sizeof(E) == 1> {};
template <class T> constexpr bool is_byte_array_v = is_byte_array<T>::value;

template <class F, std::size_t BitOff>
NANOM_HD NANOM_ALWAYS_INLINE constexpr typename wire<F>::decoded decode_field_at(const std::byte* p,
                                                                                 std::endian dflt);
template <class F, std::size_t BitOff>
NANOM_HD NANOM_ALWAYS_INLINE constexpr F assign_field_at(const std::byte* p, std::endian dflt);
template <Described T, std::size_t BaseBitOff = 0>
NANOM_HD NANOM_ALWAYS_INLINE constexpr T decode_struct_at(const std::byte* p, std::endian dflt);

template <Described T, class Fn, std::size_t... I>
NANOM_HD NANOM_ALWAYS_INLINE constexpr void for_each_field_offset_impl(Fn&& fn,
                                                                       std::index_sequence<I...>) {
  constexpr auto fs = describe<std::remove_cvref_t<T>>::fields();
  constexpr auto offs = field_bit_offsets<std::remove_cvref_t<T>>();
  (fn(std::get<I>(fs), std::integral_constant<std::size_t, offs[I]>{}), ...);
}

/// Visit every field of T with its compile-time bit offset as std::integral_constant<std::size_t, Off>.
template <Described T, class Fn>
NANOM_HD NANOM_ALWAYS_INLINE constexpr void for_each_field_with_offset(Fn&& fn) {
  for_each_field_offset_impl<T>(std::forward<Fn>(fn),
                                std::make_index_sequence<field_count_v<std::remove_cvref_t<T>>>{});
}

template <class U>
NANOM_HD NANOM_ALWAYS_INLINE constexpr U load_uint_bytes(const std::byte* q, std::endian order) {
  if consteval {
    U u = 0;
    if (order == std::endian::big)
      for (std::size_t i = 0; i < sizeof(U); ++i) u = U(U(u << 8) | std::uint8_t(q[i]));
    else
      for (std::size_t i = 0; i < sizeof(U); ++i) u |= U(U(std::uint8_t(q[i])) << (8 * i));
    return u;
  } else {
    U u{};
    std::memcpy(&u, q, sizeof(U));
    if constexpr (sizeof(U) > 1) {
      if (order != std::endian::native) u = std::byteswap(u);
    }
    return u;
  }
}

/// Decode one field value at compile-time bit offset BitOff.
template <class F, std::size_t BitOff>
NANOM_HD NANOM_ALWAYS_INLINE constexpr typename wire<F>::decoded decode_field_at(const std::byte* p,
                                                                                 std::endian dflt) {
  using D = typename wire<F>::decoded;
  if constexpr (CustomWireCodec<F>) {
    using W = typename wire_codec<std::remove_cvref_t<F>>::wire_type;
    return wire_codec<std::remove_cvref_t<F>>::decode(decode_field_at<W, BitOff>(p, dflt));
  } else if constexpr (std::integral<F> || std::floating_point<F>) {
    using U = uint_for_bytes<sizeof(F)>;
    return std::bit_cast<F>(load_uint_bytes<U>(p + BitOff / 8, dflt));
  } else if constexpr (requires { F::order; F::bits; }) {  // ubits / ibits
    using VT = typename F::value_type;
    constexpr unsigned N = F::bits;
    std::uint64_t raw;
    if constexpr (F::order == bit_order::msb0 && ((BitOff % 8) + N) <= 64u) {
      constexpr unsigned startbit = unsigned(BitOff % 8);
      constexpr unsigned nbytes = (startbit + N + 7) / 8;
      constexpr unsigned shift = nbytes * 8 - startbit - N;
      const std::byte* q = p + BitOff / 8;
      std::uint64_t w = 0;
      for (unsigned i = 0; i < nbytes; ++i) w = (w << 8) | std::uint8_t(q[i]);
      raw = (w >> shift) & (~std::uint64_t(0) >> (64 - N));
    } else if constexpr (F::order == bit_order::lsb0 && ((BitOff % 8) + N) <= 64u) {
      constexpr unsigned startbit = unsigned(BitOff % 8);
      constexpr unsigned nbytes = (startbit + N + 7) / 8;
      const std::byte* q = p + BitOff / 8;
      std::uint64_t w = 0;
      for (unsigned i = 0; i < nbytes; ++i) w |= std::uint64_t(std::uint8_t(q[i])) << (8 * i);
      raw = (w >> startbit) & (~std::uint64_t(0) >> (64 - N));
    } else {
      input fake{p + BitOff / 8, p + (BitOff + N + 7) / 8, p};
      raw = read_bits(bit_input{fake, BitOff % 8}, N, F::order)->value;
    }
    if constexpr (std::is_signed_v<VT>) {
      using UV = std::make_unsigned_t<VT>;
      UV u = UV(raw);
      const UV sign = UV(1) << (N - 1);
      if (u & sign) u |= ~((sign << 1) - 1);          // sign-extend
      return std::bit_cast<VT>(u);
    } else {
      return VT(raw);
    }
  } else if constexpr (requires { F::wire_bytes; F::order; typename F::value_type; }) {  // be_uint / le_uint
    using U = typename F::value_type;
    constexpr std::size_t B = F::wire_bytes;
    if constexpr (B == sizeof(U)) {
      return load_uint_bytes<U>(p + BitOff / 8, F::order);
    } else {
      const std::byte* q = p + BitOff / 8;
      U u = 0;
      if constexpr (F::order == std::endian::big)
        for (std::size_t i = 0; i < B; ++i) u = U((u << 8) | std::uint8_t(q[i]));
      else
        for (std::size_t i = 0; i < B; ++i) u = U(u | (U(std::uint8_t(q[i])) << (8 * i)));
      return u;
    }
  } else if constexpr (requires { F::order; typename F::value_type; }) {  // be/le
    using T = typename F::value_type;
    using U = uint_for_bytes<sizeof(T)>;
    return std::bit_cast<T>(load_uint_bytes<U>(p + BitOff / 8, F::order));
  } else if constexpr (is_byte_array_v<F>) {
    D out{};
    if consteval {
      for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<typename D::value_type>(p[BitOff / 8 + i]);
    } else {
      std::memcpy(out.data(), p + BitOff / 8, out.size());
    }
    return out;
  } else if constexpr (is_std_array_v<F>) {
    using E = typename F::value_type;
    D out{};
    constexpr std::size_t eb = wire<E>::bits;
    for (std::size_t i = 0; i < out.size(); ++i)
      out[i] = decode_field_at<E, 0>(p + BitOff / 8 + i * (eb / 8), dflt);
    return out;
  } else {  // nested described struct
    return decode_struct_at<F, BitOff>(p, dflt);
  }
}

/// Like decode_field_at, but produces the FIELD type (so be<u16> members keep
/// their raw wire bytes instead of being converted to host order).
template <class F, std::size_t BitOff>
NANOM_HD NANOM_ALWAYS_INLINE constexpr F assign_field_at(const std::byte* p, std::endian dflt) {
  if constexpr (CustomWireCodec<F>) {
    return decode_field_at<F, BitOff>(p, dflt);
  } else if constexpr (requires(F f) { f.raw; typename F::value_type; }) {  // be/le: copy raw
    F out;
    if consteval {
      for (std::size_t i = 0; i < out.raw.size(); ++i) out.raw[i] = p[BitOff / 8 + i];
    } else {
      std::memcpy(out.raw.data(), p + BitOff / 8, out.raw.size());
    }
    return out;
  } else if constexpr (requires { F::order; F::bits; }) {  // ubits/ibits
    return F{decode_field_at<F, BitOff>(p, dflt)};
  } else if constexpr (is_byte_array_v<F>) {
    F out{};
    if consteval {
      for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<typename F::value_type>(p[BitOff / 8 + i]);
    } else {
      std::memcpy(out.data(), p + BitOff / 8, out.size());
    }
    return out;
  } else if constexpr (is_std_array_v<F>) {
    using E = typename F::value_type;
    F out{};
    constexpr std::size_t eb = wire<E>::bits;
    for (std::size_t i = 0; i < out.size(); ++i)
      out[i] = assign_field_at<E, 0>(p + BitOff / 8 + i * (eb / 8), dflt);
    return out;
  } else if constexpr (std::integral<F> || std::floating_point<F>) {
    return decode_field_at<F, BitOff>(p, dflt);
  } else {  // nested described struct
    return decode_struct_at<F, BitOff>(p, dflt);
  }
}

template <Described T, std::size_t BaseBitOff, std::size_t... I>
NANOM_HD NANOM_ALWAYS_INLINE constexpr T decode_struct_impl(const std::byte* p, std::endian dflt,
                                                            std::index_sequence<I...>) {
  T out{};
  constexpr auto fs = describe<T>::fields();
  constexpr auto offs = field_bit_offsets<T>();
  ((out.*(std::tuple_element_t<I, decltype(fs)>::mem_ptr) =
        assign_field_at<member_t<std::tuple_element_t<I, decltype(fs)>::mem_ptr>,
                        BaseBitOff + offs[I]>(p, dflt)),
   ...);
  return out;
}

template <Described T, std::size_t BaseBitOff>
NANOM_HD NANOM_ALWAYS_INLINE constexpr T decode_struct_at(const std::byte* p, std::endian dflt) {
  return decode_struct_impl<T, BaseBitOff>(p, dflt, std::make_index_sequence<field_count_v<T>>{});
}

template <Described T, fixed_string Name>
NANOM_HD constexpr std::size_t field_index() {
  std::size_t idx = std::size_t(-1), i = 0;
  for_each_field<T>([&](auto f) {
    if (decltype(f)::name == Name.sv()) idx = i;
    ++i;
  });
  return idx;
}
template <Described T, std::size_t I>
using field_type_at = member_t<std::remove_cvref_t<decltype(std::get<I>(describe<T>::fields()))>::mem_ptr>;

}  // namespace detail

// ---------------------------------------------------------------------------
// 18b. public reflection & wire-layout queries (for downstream libraries)
// ---------------------------------------------------------------------------

/// One registered field descriptor: `name`, `mem_ptr`, and `value_type`.
template <fixed_string Name, auto MemPtr>
using field_desc = detail::fld<Name, MemPtr>;

/// Member value type for a pointer-to-member `MemPtr`.
template <auto MemPtr>
using member_t = detail::member_t<MemPtr>;

/// Number of registered fields in a Described struct.
template <Described T>
inline constexpr std::size_t field_count_v = detail::field_count_v<std::remove_cv_t<T>>;

/// Visit every registered field of T in declaration order: `fn(field<Name, MemPtr>{})`.
template <Described T, class Fn>
NANOM_HD constexpr void for_each_field(Fn&& fn) {
  detail::for_each_field<std::remove_cv_t<T>>(std::forward<Fn>(fn));
}

/// Visit every registered field of T with its compile-time bit offset as `std::integral_constant`.
template <Described T, class Fn>
NANOM_HD constexpr void for_each_field_with_offset(Fn&& fn) {
  detail::for_each_field_with_offset<std::remove_cv_t<T>>(std::forward<Fn>(fn));
}

/// Index of field `Name` in T, or `std::size_t(-1)` if absent.
template <Described T, fixed_string Name>
NANOM_HD constexpr std::size_t field_index() {
  return detail::field_index<std::remove_cv_t<T>, Name>();
}

template <Described T, fixed_string Name>
inline constexpr std::size_t field_index_v = field_index<T, Name>();

/// Member type of field `I` in T.
template <Described T, std::size_t I>
using field_type_t = detail::field_type_at<std::remove_cv_t<T>, I>;

/// Compile-time bit offsets (msb0 from struct start) of every field in T.
template <Described T>
NANOM_HD constexpr auto field_bit_offsets() {
  return detail::field_bit_offsets<std::remove_cv_t<T>>();
}

/// Compile-time bit offset of field `Name` in T (fails with static_assert if absent).
template <Described T, fixed_string Name>
inline constexpr std::size_t field_bit_offset_v = [] {
  constexpr std::size_t i = field_index<T, Name>();
  static_assert(i != std::size_t(-1), "nanom: unknown field name");
  return field_bit_offsets<T>()[i];
}();

/// Width in bits of a wire field type F (scalar, be/le, ubits/ibits, array, or Described struct).
template <class F>
inline constexpr std::size_t wire_bits_v = detail::wire<F>::bits;

/// Host-order decoded value type of a wire field type F.
template <class F>
using decoded_t = typename detail::wire<F>::decoded;

/// Type traits for fixed-size arrays in wire structs.
template <class T>
inline constexpr bool is_std_array_v = detail::is_std_array_v<T>;
template <class T>
inline constexpr bool is_byte_array_v = detail::is_byte_array_v<T>;

// ---------------------------------------------------------------------------
// 19. strct<T>() — parse a registered struct by value; the workhorse
// ---------------------------------------------------------------------------

/// strct<T>() — a parser producing T. Walks the registered fields in order:
/// be<>/le<> fields keep wire bytes, plain scalars use `dflt` endianness
/// (default: host), bit fields consume bits, arrays and nested described
/// structs recurse. Fixed wire size (wire_size_v<T>), so it composes freely:
/// many0(strct<eth_hdr>()), length_value(be_u16, strct<tlv>()), …
template <Described T>
constexpr auto strct(std::endian dflt = std::endian::native) {
  static_assert(detail::layout_ok<T>(),
                "nanom: bit fields must pack to byte boundaries, every non-bit "
                "field must start byte-aligned, and msb0 / lsb0 runs must not share a byte");
  return [dflt](input in) -> result<T> {
    constexpr std::size_t need = wire_size_v<T>;
    if (in.size() < need) return make_incomplete(in, need - in.size());
    return done{detail::decode_struct_at<T, 0>(in.first, dflt), in.advance(need)};
  };
}

/// footer<T>() — parse a registered struct from the END of the input (file trailers: Lance's
/// 40-byte footer, a Parquet/ORC length+magic tail, ZIP's end-of-central-directory). The value is
/// decoded exactly as strct<T>() would; `rest` is everything BEFORE the footer (the body), so the
/// next step can address metadata by offsets taken from the footer.
template <Described T>
constexpr auto footer(std::endian dflt = std::endian::native) {
  return [dflt](input in) -> result<T> {
    constexpr std::size_t need = wire_size_v<T>;
    if (in.size() < need) return make_incomplete(in, need - in.size());
    auto r = strct<T>(dflt)(in.advance(in.size() - need));
    if (!r) return unexp(r.error());
    return done{std::move(r->value), in.with_range(in.first, in.last - need)};
  };
}

// ---------------------------------------------------------------------------
// 20. view<T> / overlay<T>() — zero-copy lazy access: get<"field">()
// ---------------------------------------------------------------------------

namespace detail {
NANOM_HD inline constexpr void guard_view_pointer(const std::byte* p) {
  if consteval {
    (void)p;
    return;
  }
#if NANOM_GUARD_VIEWS
  assert(p != nullptr && "nanom: view access on null/uninitialized overlay");
#else
  (void)p;
#endif
}
}  // namespace detail

/// Zero-copy lifetime contracts (enforced by documentation + debug guards; see
/// docs/MEMORY_SAFETY.md). constexpr flags let tests assert the API surface.
inline constexpr bool overlay_wire_must_be_immutable = true;
inline constexpr bool span_lifetime_is_caller_scoped   = true;
/// Set true when span/view lifetime is runtime-enforced (e.g. via wire_arena on all parses).
inline constexpr bool runtime_span_lifetime_is_enforced = false;
/// Set true when in-place wire mutation behind a live view is runtime-detected.
inline constexpr bool wire_mutation_is_runtime_detected = false;

namespace detail {
template <fixed_string Bad, fixed_string... Valid>
struct field_not_found {
  static constexpr bool value = false;
};
template <fixed_string Bad, class... Flds>
consteval void diagnose_unknown_field(std::tuple<Flds...>) {
  static_assert(field_not_found<Bad, Flds::name...>::value,
                "nanom: unknown field name (see field_not_found template arguments for valid fields)");
}
}  // namespace detail

/// A zero-copy overlay of T's wire format over the original buffer. Fields
/// decode on access (endian conversion / bit extraction), nothing is stored.
template <Described T>
struct view {
  const std::byte* p    = nullptr;
  std::endian      dflt = std::endian::native;  ///< order for plain scalars
#if NANOM_GENERATION
  const wire_arena* arena = nullptr;
  std::uint64_t     gen   = 0;
#endif

  NANOM_HD constexpr bool valid() const noexcept { return p != nullptr; }

  /// Decoded value of the named field. Unknown names are a compile error listing valid fields.
  template <fixed_string Name>
  NANOM_HD constexpr auto get() const {
    detail::guard_view_pointer(p);
#if NANOM_GENERATION
    if consteval {
    } else {
      detail::check_wire_access(arena, gen, p, wire_size_v<T>, "view::get");
    }
#endif
    constexpr std::size_t I = detail::field_index<T, Name>();
    if constexpr (I == std::size_t(-1)) {
      detail::diagnose_unknown_field<Name>(describe<T>::fields());
    } else {
      using F = detail::field_type_at<T, I>;
      constexpr std::size_t off = detail::field_bit_offsets<T>()[I];
      if constexpr (Described<F> && !CustomWireCodec<F>) {
#if NANOM_GENERATION
        return view<F>{p + off / 8, dflt, arena, gen};
#else
        return view<F>{p + off / 8, dflt};
#endif
      } else if constexpr (detail::is_byte_array_v<F>) {
        // byte array (MAC / IPv4 / IPv6 address, name field…): the wire bytes ARE
        // the value, so return a zero-copy span into the buffer instead of
        // materializing a std::array. get<"src">()[0] is then a single byte load.
#if NANOM_GENERATION
        return bytes(reinterpret_cast<const std::byte*>(p + off / 8), std::tuple_size_v<F>, arena,
                     gen);
#else
        return std::span<const typename F::value_type, std::tuple_size_v<F>>(
            reinterpret_cast<const typename F::value_type*>(p + off / 8), std::tuple_size_v<F>);
#endif
      } else {
        return detail::decode_field_at<F, off>(p, dflt);
      }
    }
  }
  /// The struct's raw wire bytes.
  NANOM_HD constexpr bytes raw() const {
    detail::guard_view_pointer(p);
#if NANOM_GENERATION
    if consteval {
    } else {
      detail::check_wire_access(arena, gen, p, wire_size_v<T>, "view::raw");
    }
#endif
#if NANOM_GENERATION
    return bytes{p, wire_size_v<T>, arena, gen};
#else
    return {p, wire_size_v<T>};
#endif
  }
  /// Materialize a full T (same as strct would produce).
  NANOM_HD constexpr T to_struct() const {
    detail::guard_view_pointer(p);
#if NANOM_GENERATION
    if consteval {
    } else {
      detail::check_wire_access(arena, gen, p, wire_size_v<T>, "view::to_struct");
    }
#endif
    return detail::decode_struct_at<T, 0>(p, dflt);
  }
};

/// Undescribed T: stop with a fix-it message instead of "no matching function". (These overloads
/// exist only to be diagnosed; nothing checks whether strct<T>() is callable.)
template <class T>
  requires(!Described<T>)
constexpr auto strct(std::endian = std::endian::native) {
  static_assert(Described<T>, "nanom::strct<T>(): T is not described: add NANOM_DESCRIBE(T, field1, "
                              "field2, ...) after the struct, in the struct's namespace or at global scope, "
                              "listing every field in wire order");
  return [](input in) -> result<int> { return make_err(in, "undescribed"); };
}

/// overlay<T>() — parser yielding a view<T> (bounds-checked, zero-copy).
template <Described T>
constexpr auto overlay(std::endian dflt = std::endian::native) {
  static_assert(detail::layout_ok<T>(),
                "nanom: bit fields must pack to byte boundaries, every non-bit "
                "field must start byte-aligned, and msb0 / lsb0 runs must not share a byte");
  return [dflt](input in) -> result<view<T>> {
    constexpr std::size_t need = wire_size_v<T>;
    if (in.size() < need) return make_incomplete(in, need - in.size());
#if NANOM_GENERATION
    return done{view<T>{in.first, dflt, in.arena, in.gen}, in.advance(need)};
#else
    return done{view<T>{in.first, dflt}, in.advance(need)};
#endif
  };
}
template <class T>
  requires(!Described<T>)
constexpr auto overlay(std::endian = std::endian::native) {
  static_assert(Described<T>, "nanom::overlay<T>(): T is not described: add NANOM_DESCRIBE(T, field1, "
                              "field2, ...) after the struct, in the struct's namespace or at global scope, "
                              "listing every field in wire order");
  return [](input in) -> result<int> { return make_err(in, "undescribed"); };
}
}  // namespace nanom

// --- the two describe<T> providers ------------------------------------------------------------
// The seam above (describe<T> -> tuple of detail::fld<Name, MemPtr>) is synthesized either by C++26
// reflection or by the preprocessor macro. Both are included here, at global scope, once the seam is
// fully defined:
//   * nanom26.hpp — P2996 reflection auto-describes every eligible struct, macro-free (primary);
//   * describe_macro.hpp — NANOM_DESCRIBE (C++23); under reflection it degrades to a coverage
//     static_assert. Define NANOM_DESCRIBE_FORCE_MACRO to force explicit registration.
#if NANOM_HAS_REFLECTION
// SPDX-License-Identifier: Apache-2.0
// nanom26 — C++26 P2996 static-reflection provider for nanom's describe<T> seam.
//
// This is the macro-free nanom. The core library (nanom.hpp) consumes struct metadata through one
// seam: `describe<T>::fields()` -> std::tuple<detail::fld<Name, MemPtr>...> and
// `describe<T>::name()`. Under C++23 that tuple is synthesized by the NANOM_DESCRIBE preprocessor
// macro (describe_macro.hpp); here the SAME tuple is synthesized from the type itself with P2996
// reflection, so any eligible struct is usable with strct<>, overlay<>, soa<>, schema_of<>,
// to_json, csv, bulk_decode — with no registration line at all:
//
//   struct eth_hdr { std::array<std::uint8_t,6> dst, src; nanom::be<std::uint16_t> eth_type; };
//   // ...that's it. No NANOM_DESCRIBE. It is already Described.
//
// Eligibility (nanom::Reflectable): a named, non-union class type with no base classes and at
// least one non-static data member, where every member is public, named, and not a C++ bit-field
// (nanom's ubits<>/ibits<> wrappers are ordinary members and are fine) — and whose namespace
// chain does not root in `std` or `nanom`. The last rule keeps library internals (std::array,
// nanom::be<>, nanom::ubits<>) out of the Described concept so the core's if-constexpr dispatch
// (array columns, wire scalars) keeps its C++23 meaning.
//
// Escape hatches: an explicit NANOM_DESCRIBE_FORCE_MACRO specialization always beats this partial
// specialization (use it to register a member subset); -DNANOM_HAS_REFLECTION=0 disables this
// provider entirely.
//
// Fork-facing surface (kept deliberately tiny; the P2996 API still moves between fork snapshots):
// nonstatic_data_members_of, access_context::unchecked, identifier_of, has_identifier, parent_of,
// bases_of, is_class_type/is_union_type/is_namespace/is_bit_field/is_public, and the ^^ / [: :]
// operators. Everything else is plain C++.

                       // reflect.hpp includes THIS file at its end once the seam is defined, so the
                       // re-entry here is a guarded no-op — and we avoid dragging schema/soa back in.

#if defined(NANOM_HAS_REFLECTION) && NANOM_HAS_REFLECTION

#if __has_include(<meta>)
#include <meta>
#elif __has_include(<experimental/meta>)
#include <experimental/meta>
#else
#error "nanom26: reflection feature macro is set but no <meta> header found"
#endif

#include <string_view>
#include <tuple>
#include <utility>

namespace nanom {
namespace refl26 {

// [adv:p2996-reflection] docs/ADVANCED_CPP.md#p2996-reflection
consteval std::meta::access_context ctx() { return std::meta::access_context::unchecked(); }

template <class T>
consteval std::size_t field_count() {
  return std::meta::nonstatic_data_members_of(^^T, ctx()).size();
}

/// The I-th non-static data member of T, as a per-index constexpr variable: the std::vector that
/// nonstatic_data_members_of returns is created, indexed, and discarded inside ONE constant
/// expression, so no non-transient constexpr allocation ever escapes.
template <class T, std::size_t I>
inline constexpr std::meta::info field_r = std::meta::nonstatic_data_members_of(^^T, ctx())[I];

/// True when the entity's namespace chain roots in `std` or `nanom` (climb to the declaration
/// directly under the global namespace; if it is one of those namespaces, exclude).
consteval bool rooted_in_library_namespace(std::meta::info r) {
  std::meta::info cur = r;
  std::meta::info up = std::meta::parent_of(cur);
  while (up != ^^::) {
    cur = up;
    up = std::meta::parent_of(cur);
  }
  if (!std::meta::is_namespace(cur) || !std::meta::has_identifier(cur)) return false;
  const std::string_view id = std::meta::identifier_of(cur);
  return id == "std" || id == "nanom";
}

/// The eligibility predicate behind nanom::Reflectable — see the header comment for the rules.
template <class T>
consteval bool reflectable() {
  const std::meta::info t = ^^T;
  if (!std::meta::is_class_type(t) || std::meta::is_union_type(t)) return false;
  if (!std::meta::has_identifier(t)) return false;  // lambdas, anonymous structs, specializations
  if (rooted_in_library_namespace(t)) return false;
  if (!std::meta::bases_of(t, ctx()).empty()) return false;
  const auto members = std::meta::nonstatic_data_members_of(t, ctx());
  if (members.empty()) return false;
  for (const std::meta::info m : members) {
    if (!std::meta::has_identifier(m)) return false;
    if (std::meta::is_bit_field(m)) return false;  // no member pointer exists for these
    if (!std::meta::is_public(m)) return false;
  }
  return true;
}

/// Build a fixed_string (the NTTP the fld<> descriptor and view<T>::get<"name">() use) from a
/// compile-time string_view — the reflection-side equivalent of the macro's #m stringization.
template <std::size_t N>
consteval fixed_string<N + 1> make_fixed(std::string_view s) {
  fixed_string<N + 1> out{};
  for (std::size_t i = 0; i < N; ++i) out.data[i] = s[i];
  return out;
}

template <class T, std::size_t I>
consteval auto field_name() {
  constexpr std::string_view sv = std::meta::identifier_of(field_r<T, I>);
  return make_fixed<sv.size()>(sv);
}

/// describe<T>::name() parity: NANOM_DESCRIBE stringizes the type as written at global scope —
/// i.e. WITH namespace qualification ("nmproto::Ethernet") — while identifier_of gives only
/// "Ethernet". Rebuild the qualified spelling by climbing parent_of and joining the named scopes
/// with "::" (unnamed namespaces are skipped, matching how such a type would be written). Stored
/// in a static so name() hands out a pointer with static storage duration, as the constexpr
/// schema_node initializer requires.
template <class T>
struct name_holder {
 private:
  static consteval std::size_t qualified_len() {
    std::size_t n = std::meta::identifier_of(^^T).size();
    for (auto p = std::meta::parent_of(^^T); p != ^^::; p = std::meta::parent_of(p)) {
      if (std::meta::has_identifier(p)) n += std::meta::identifier_of(p).size() + 2;
    }
    return n;
  }
  template <std::size_t N>
  static consteval fixed_string<N + 1> qualified_name() {
    fixed_string<N + 1> out{};
    std::size_t pos = N;  // fill right-to-left: we walk inner -> outer
    const auto put = [&](std::string_view s) {
      pos -= s.size();
      for (std::size_t i = 0; i < s.size(); ++i) out.data[pos + i] = s[i];
    };
    put(std::meta::identifier_of(^^T));
    for (auto p = std::meta::parent_of(^^T); p != ^^::; p = std::meta::parent_of(p)) {
      if (std::meta::has_identifier(p)) {
        put("::");
        put(std::meta::identifier_of(p));
      }
    }
    return out;
  }

 public:
  static constexpr auto value = qualified_name<qualified_len()>();
};

}  // namespace refl26

/// A type nanom's C++26 reflection provider auto-describes (no NANOM_DESCRIBE needed).
template <class T>
concept Reflectable = refl26::reflectable<std::remove_cv_t<T>>();

/// The whole point of nanom26: describe<T> for every Reflectable type, synthesizing the exact
/// tuple shape the macro produces — the ~19 field-iteration sites in the core are untouched and
/// cannot tell which provider ran. A type registered with NANOM_DESCRIBE (NANOM_DESCRIBE_FORCE_MACRO)
/// or by a hand-written explicit specialization uses that instead: per-type override.
template <Reflectable T>
  requires(!detail::adl_described<T>)
struct describe<T> {
  static constexpr const char* name() { return refl26::name_holder<T>::value.data; }
  static constexpr auto fields() {
    return []<std::size_t... I>(std::index_sequence<I...>) {
      return std::make_tuple(
          detail::fld<refl26::field_name<T, I>(), &[:refl26::field_r<T, I>:]>{}...);
    }(std::make_index_sequence<refl26::field_count<T>()>{});
  }
};

}  // namespace nanom

#endif  // NANOM_HAS_REFLECTION
#endif
// SPDX-License-Identifier: Apache-2.0
// nanom — NANOM_DESCRIBE: the C++23 struct-registration macro (preprocessor provider).
//
// This is one of nanom's two `describe<T>` providers. The seam is nanom.hpp's
// `describe<T>::fields()` -> std::tuple<detail::fld<Name, MemPtr>...>; this file synthesizes that
// tuple with the preprocessor, nanom26.hpp synthesizes the identical tuple with C++26 P2996
// reflection. The core library consumes only the seam and cannot tell the providers apart.
//
// Under C++26 reflection (NANOM_HAS_REFLECTION, see nanom.hpp), NANOM_DESCRIBE degrades to a
// static_assert that reflection covers the type — every legacy registration line becomes a proof,
// not a no-op. Define NANOM_DESCRIBE_FORCE_MACRO to use the macro's registration even under
// reflection (nanom26's partial specialization steps aside for a registered type, so this is also
// the per-type override for fields that reflection must not pick up, e.g. registering a subset of
// members). Either way the macro works at global scope or in the type's own namespace.
//
// This header is self-contained by design: it defines only macros, so it can be included before
// nanom.hpp (the expansions reference ::nanom:: symbols at the USE site, where nanom.hpp must have
// been included).

#if defined(NANOM_HAS_REFLECTION) && NANOM_HAS_REFLECTION && !defined(NANOM_DESCRIBE_FORCE_MACRO)

/// Reflection provides describe<T>; the registration line remains as a compile-time proof that
/// the type is covered (catches a type that reflection rejects, e.g. one with a base class).
#define NANOM_DESCRIBE(T, ...)                                                       \
  static_assert(::nanom::Described<T>,                                               \
                "NANOM_DESCRIBE(" #T ", ...): C++26 reflection does not cover this " \
                "type (see nanom::Reflectable); define NANOM_DESCRIBE_FORCE_MACRO "  \
                "to register it explicitly")

#else

// --- preprocessor map machinery (bounded, 64 fields max) -------------------
// MSVC's traditional preprocessor passes a __VA_ARGS__ forwarded to another macro as one argument;
// forcing a rescan through NANOM_PP_EXPAND makes each forwarding expansion see the separate arguments.
#define NANOM_PP_EXPAND(x) x
#define NANOM_PP_NARG(...) NANOM_PP_EXPAND(NANOM_PP_NARG_(__VA_ARGS__, NANOM_PP_RSEQ()))
#define NANOM_PP_NARG_(...) NANOM_PP_EXPAND(NANOM_PP_ARG_N(__VA_ARGS__))
#define NANOM_PP_ARG_N(_1,_2,_3,_4,_5,_6,_7,_8,_9,_10,_11,_12,_13,_14,_15,_16,_17,_18,_19,_20,_21,_22,_23,_24,_25,_26,_27,_28,_29,_30,_31,_32,_33,_34,_35,_36,_37,_38,_39,_40,_41,_42,_43,_44,_45,_46,_47,_48,_49,_50,_51,_52,_53,_54,_55,_56,_57,_58,_59,_60,_61,_62,_63,_64,N,...) N
#define NANOM_PP_RSEQ() 64,63,62,61,60,59,58,57,56,55,54,53,52,51,50,49,48,47,46,45,44,43,42,41,40,39,38,37,36,35,34,33,32,31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1
#define NANOM_PP_CAT(a, b) NANOM_PP_CAT_(a, b)
#define NANOM_PP_CAT_(a, b) a##b
#define NANOM_FLD(T, m) ::nanom::detail::fld<#m, &T::m>{}
#define NANOM_PP_M1(M,T,a) M(T,a)
#define NANOM_PP_M2(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M1(M,T,__VA_ARGS__))
#define NANOM_PP_M3(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M2(M,T,__VA_ARGS__))
#define NANOM_PP_M4(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M3(M,T,__VA_ARGS__))
#define NANOM_PP_M5(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M4(M,T,__VA_ARGS__))
#define NANOM_PP_M6(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M5(M,T,__VA_ARGS__))
#define NANOM_PP_M7(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M6(M,T,__VA_ARGS__))
#define NANOM_PP_M8(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M7(M,T,__VA_ARGS__))
#define NANOM_PP_M9(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M8(M,T,__VA_ARGS__))
#define NANOM_PP_M10(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M9(M,T,__VA_ARGS__))
#define NANOM_PP_M11(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M10(M,T,__VA_ARGS__))
#define NANOM_PP_M12(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M11(M,T,__VA_ARGS__))
#define NANOM_PP_M13(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M12(M,T,__VA_ARGS__))
#define NANOM_PP_M14(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M13(M,T,__VA_ARGS__))
#define NANOM_PP_M15(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M14(M,T,__VA_ARGS__))
#define NANOM_PP_M16(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M15(M,T,__VA_ARGS__))
#define NANOM_PP_M17(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M16(M,T,__VA_ARGS__))
#define NANOM_PP_M18(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M17(M,T,__VA_ARGS__))
#define NANOM_PP_M19(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M18(M,T,__VA_ARGS__))
#define NANOM_PP_M20(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M19(M,T,__VA_ARGS__))
#define NANOM_PP_M21(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M20(M,T,__VA_ARGS__))
#define NANOM_PP_M22(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M21(M,T,__VA_ARGS__))
#define NANOM_PP_M23(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M22(M,T,__VA_ARGS__))
#define NANOM_PP_M24(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M23(M,T,__VA_ARGS__))
#define NANOM_PP_M25(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M24(M,T,__VA_ARGS__))
#define NANOM_PP_M26(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M25(M,T,__VA_ARGS__))
#define NANOM_PP_M27(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M26(M,T,__VA_ARGS__))
#define NANOM_PP_M28(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M27(M,T,__VA_ARGS__))
#define NANOM_PP_M29(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M28(M,T,__VA_ARGS__))
#define NANOM_PP_M30(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M29(M,T,__VA_ARGS__))
#define NANOM_PP_M31(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M30(M,T,__VA_ARGS__))
#define NANOM_PP_M32(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M31(M,T,__VA_ARGS__))
#define NANOM_PP_M33(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M32(M,T,__VA_ARGS__))
#define NANOM_PP_M34(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M33(M,T,__VA_ARGS__))
#define NANOM_PP_M35(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M34(M,T,__VA_ARGS__))
#define NANOM_PP_M36(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M35(M,T,__VA_ARGS__))
#define NANOM_PP_M37(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M36(M,T,__VA_ARGS__))
#define NANOM_PP_M38(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M37(M,T,__VA_ARGS__))
#define NANOM_PP_M39(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M38(M,T,__VA_ARGS__))
#define NANOM_PP_M40(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M39(M,T,__VA_ARGS__))
#define NANOM_PP_M41(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M40(M,T,__VA_ARGS__))
#define NANOM_PP_M42(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M41(M,T,__VA_ARGS__))
#define NANOM_PP_M43(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M42(M,T,__VA_ARGS__))
#define NANOM_PP_M44(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M43(M,T,__VA_ARGS__))
#define NANOM_PP_M45(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M44(M,T,__VA_ARGS__))
#define NANOM_PP_M46(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M45(M,T,__VA_ARGS__))
#define NANOM_PP_M47(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M46(M,T,__VA_ARGS__))
#define NANOM_PP_M48(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M47(M,T,__VA_ARGS__))
#define NANOM_PP_M49(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M48(M,T,__VA_ARGS__))
#define NANOM_PP_M50(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M49(M,T,__VA_ARGS__))
#define NANOM_PP_M51(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M50(M,T,__VA_ARGS__))
#define NANOM_PP_M52(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M51(M,T,__VA_ARGS__))
#define NANOM_PP_M53(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M52(M,T,__VA_ARGS__))
#define NANOM_PP_M54(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M53(M,T,__VA_ARGS__))
#define NANOM_PP_M55(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M54(M,T,__VA_ARGS__))
#define NANOM_PP_M56(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M55(M,T,__VA_ARGS__))
#define NANOM_PP_M57(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M56(M,T,__VA_ARGS__))
#define NANOM_PP_M58(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M57(M,T,__VA_ARGS__))
#define NANOM_PP_M59(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M58(M,T,__VA_ARGS__))
#define NANOM_PP_M60(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M59(M,T,__VA_ARGS__))
#define NANOM_PP_M61(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M60(M,T,__VA_ARGS__))
#define NANOM_PP_M62(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M61(M,T,__VA_ARGS__))
#define NANOM_PP_M63(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M62(M,T,__VA_ARGS__))
#define NANOM_PP_M64(M,T,a,...) M(T,a), NANOM_PP_EXPAND(NANOM_PP_M63(M,T,__VA_ARGS__))
// [adv:preprocessor-foreach] docs/ADVANCED_CPP.md#preprocessor-foreach
#define NANOM_PP_MAP(M, T, ...) \
  NANOM_PP_EXPAND(NANOM_PP_CAT(NANOM_PP_M, NANOM_PP_NARG(__VA_ARGS__))(M, T, __VA_ARGS__))

/// NANOM_DESCRIBE(type, field1, field2, …) — register a struct with nanom. List fields in wire
/// order. Put it at global scope or in the type's own namespace: it declares two constexpr
/// functions that nanom::describe<T> finds by argument-dependent lookup (the ::nanom_adl_tag
/// argument makes the global namespace one of the places looked in).
// [adv:adl-registration] docs/ADVANCED_CPP.md#adl-registration
#define NANOM_DESCRIBE(T, ...)                                                        \
  constexpr const char* nanom_describe_name(::nanom_adl_tag, T*) { return #T; }       \
  constexpr auto nanom_describe_fields(::nanom_adl_tag, T*) {                         \
    return std::make_tuple(NANOM_PP_MAP(NANOM_FLD, T, __VA_ARGS__));                  \
  }                                                                                   \
  static_assert(true, "NANOM_DESCRIBE(" #T ", ...) needs a ';' after it")

#endif  // reflection / macro provider

// SPDX-License-Identifier: Apache-2.0
// nanom/segmented.hpp — parsing over DISJOINT byte ranges (scatter-gather / "strudel" input).
//
// The core cursor (nom.hpp's `input`) is a contiguous [first,last) pointer pair, and stays that
// way: this header is the opt-in sibling for the one case that model cannot express — a logical
// buffer whose bytes live in several disjoint spans (the motivating consumer is IP fragment
// reassembly, include/nanom_shark/defrag.hpp, where a reassembled datagram's fragments sit
// scattered through the capture file). Design contract, in order of priority:
//
//   1. ZERO COST WHEN UNUSED. Nothing in nom.hpp/reflect.hpp changes; `input`, its layout, and
//      every combinator are untouched. Don't include this header, don't pay for it.
//   2. PAY ONLY AT THE SEAMS. A read that lies inside one segment compiles to the same
//      pointer-based code as the contiguous cursor; only a read that STRADDLES a segment
//      boundary pays — a bounded, stack-only gather of at most one struct's wire_size_v<T>
//      bytes (seg_window's inline buffer). Never a heap allocation, never a whole-buffer copy.
//   3. HONEST ZERO-COPY VIEWS. overlay_seg<T> hands out view<T> pointers into caller-owned
//      segment memory or fails with a recoverable error — it never points a view at a hidden
//      temporary. Straddling callers use strct_seg<T> (by value) instead.
//
// Deliberately NOT supported over segments (v1): the general combinator vocabulary
// (alt/many0/tag/take_until/dec/hex/...) — the text-oriented members need physically contiguous
// memory (`from_chars`, `memcmp`, `std::search`) and cannot be segmented without copies. What IS
// here: the struct parsers (strct_seg/overlay_seg), a small cursor kit for hand-rolled walkers
// (seg_u8/seg_be16/seg_be32/...), and zero-copy narrowing (subrange). Bit FIELDS inside a
// described struct work fine — they decode from the gathered window like every other field.

namespace nanom {

/// Upper bound on the number of parts a seg_subrange can carry inline (subrange() returns nullopt
/// past it — no allocation, ever). 64 covers IP fragmentation's worst case with headroom: a 64 KiB
/// datagram over IPv6's 1280-byte minimum MTU is ~52 fragments. Override with -DNANOM_SEG_MAX_PARTS.
#ifndef NANOM_SEG_MAX_PARTS
#define NANOM_SEG_MAX_PARTS 64
#endif
inline constexpr std::size_t seg_max_parts = NANOM_SEG_MAX_PARTS;

// ---------------------------------------------------------------------------
// segments — an ordered list of disjoint byte ranges viewed as one logical buffer
// ---------------------------------------------------------------------------

/// Non-owning: both the part-descriptor array AND the bytes the parts point at are caller-owned
/// and must outlive the segments object (same lifetime contract as input over a span). Under
/// NANOM_GENERATION one optional {arena, gen} pair attests ALL parts (the motivating consumer's
/// fragments all point into one capture buffer); multi-arena segments are a v1 non-goal.
class segments {
 public:
  constexpr segments() = default;
  explicit constexpr segments(std::span<const std::span<const std::byte>> parts NANOM_LIFETIMEBOUND)
      : parts_(parts) {
    for (const auto& p : parts_) total_ += p.size();
  }
#if NANOM_GENERATION
  constexpr segments(std::span<const std::span<const std::byte>> parts NANOM_LIFETIMEBOUND,
                     const wire_arena* arena, std::uint64_t gen)
      : segments(parts) {
    arena_ = arena;
    gen_   = gen;
  }
#endif

  [[nodiscard]] constexpr std::size_t size() const { return total_; }   ///< total logical bytes
  [[nodiscard]] constexpr std::size_t parts() const { return parts_.size(); }
  [[nodiscard]] constexpr std::span<const std::byte> part(std::size_t i) const { return parts_[i]; }

  /// Byte at logical offset i (linear in parts; for diagnostics, not hot paths).
  [[nodiscard]] constexpr std::uint8_t byte_at(std::size_t i) const {
    for (const auto& p : parts_) {
      if (i < p.size()) return std::uint8_t(p[i]);
      i -= p.size();
    }
    return 0;  // out of range: callers bounds-check first (render() clamps)
  }

#if NANOM_GENERATION
  [[nodiscard]] constexpr const wire_arena* arena() const { return arena_; }
  [[nodiscard]] constexpr std::uint64_t     gen() const { return gen_; }
#endif

 private:
  std::span<const std::span<const std::byte>> parts_{};
  std::size_t                                 total_ = 0;
#if NANOM_GENERATION
  const wire_arena* arena_ = nullptr;
  std::uint64_t     gen_   = 0;
#endif
};

// ---------------------------------------------------------------------------
// seg_window — a gathered N-byte read window (N compile-time, e.g. wire_size_v<T>)
// ---------------------------------------------------------------------------

/// Either a zero-copy pointer into segment memory (fast path — the window fell inside one part)
/// or a stack copy in the inline buffer (slow path — the window straddled a boundary). data()
/// resolves which, so the object is safely copyable either way (the buffer travels by value; an
/// external pointer stays valid as long as the underlying segment memory does).
template <std::size_t N>
class seg_window {
 public:
  [[nodiscard]] NANOM_HD constexpr const std::byte* data() const {
    return ext_ ? ext_ : buf_.data();
  }
  [[nodiscard]] constexpr bool zero_copy() const { return ext_ != nullptr; }

 private:
  friend struct seg_input;
  const std::byte*         ext_ = nullptr;
  std::array<std::byte, N> buf_;  // deliberately uninitialized: the fast path never touches it,
                                  // and zeroing it would put a memset on every windowed parse
};

class seg_subrange;  // fwd (zero-copy narrowing, defined after seg_input)

// ---------------------------------------------------------------------------
// seg_input — the cursor
// ---------------------------------------------------------------------------

/// Mirrors input's member API (size/empty/offset/operator[]/safe_at/advance/checked_advance) so
/// cursor-generic helper code can be written against either. Hot fields are raw pointers into the
/// CURRENT part, so within-segment reads are a pointer compare + deref, exactly like `input`.
/// The segments descriptor travels BY VALUE inside the cursor, so only the part-descriptor ARRAY
/// (and the bytes) must outlive it -- from(owner.view()) with a temporary `segments` is safe.
/// Invariant: cur == nullptr  <=>  the cursor is exhausted (empty parts are always skipped over).
struct seg_input {
  segments         src{};              ///< the part list, by value
  std::size_t      seg_i   = 0;        ///< current part index
  const std::byte* cur     = nullptr;  ///< cursor within the current part
  const std::byte* seg_end = nullptr;  ///< current part's end
  std::size_t      abs     = 0;        ///< absolute logical offset (error::offset)
  bool             live    = false;    ///< streaming flag; same error-kind contract as input

  constexpr seg_input() = default;
  explicit constexpr seg_input(segments s) : src(s) { enter(0); }

  [[nodiscard]] constexpr std::size_t size() const { return src.size() - abs; }
  [[nodiscard]] constexpr bool        empty() const { return cur == nullptr; }
  [[nodiscard]] constexpr std::size_t offset() const { return abs; }

  /// Remaining bytes of the CURRENT part only — the zero-copy fast-path probe.
  [[nodiscard]] constexpr std::span<const std::byte> contiguous() const {
    return cur ? std::span<const std::byte>(cur, std::size_t(seg_end - cur))
               : std::span<const std::byte>{};
  }

  /// Unchecked cross-part indexed read (precondition: i < size(), like input::operator[]).
  [[nodiscard]] constexpr std::uint8_t operator[](std::size_t i) const {
    const std::byte* c = cur;
    const std::byte* e = seg_end;
    std::size_t      si = seg_i;
    while (true) {
      const std::size_t here = std::size_t(e - c);
      if (i < here) return std::uint8_t(c[i]);
      i -= here;
      do { ++si; } while (src.part(si).empty());  // precondition guarantees a next byte exists
      const auto p = src.part(si);
      c = p.data();
      e = p.data() + p.size();
    }
  }

  /// Bounds-checked index; empty when i >= size().
  [[nodiscard]] constexpr std::optional<std::uint8_t> safe_at(std::size_t i) const {
    if (i >= size()) return std::nullopt;
    return (*this)[i];
  }

  /// Cursor advanced by n logical bytes (precondition: n <= size(); clamps at end otherwise,
  /// mirroring input::advance's precondition contract).
  [[nodiscard]] constexpr seg_input advance(std::size_t n) const {
    seg_input o = *this;
    o.abs += n;
    while (o.cur) {
      const std::size_t here = std::size_t(o.seg_end - o.cur);
      if (n < here) {
        o.cur += n;
        return o;
      }
      n -= here;
      o.enter(o.seg_i + 1);
      if (n == 0) return o;
    }
    o.abs = src.size();  // clamped
    return o;
  }

  /// Bounds-checked advance; empty when n > size().
  [[nodiscard]] constexpr std::optional<seg_input> checked_advance(std::size_t n) const {
    if (n > size()) return std::nullopt;
    return advance(n);
  }

  /// THE key primitive: an N-byte read window at the cursor. Fast path (window inside the current
  /// part): w points at segment memory, no copy. Slow path (straddles >= 1 boundary): gathers the
  /// N bytes into w's inline stack buffer. Returns false when fewer than N bytes remain.
  template <std::size_t N>
  constexpr bool gather(seg_window<N>& w) const {
    if (cur != nullptr && std::size_t(seg_end - cur) >= N) {  // fast path first
      w.ext_ = cur;
      return true;
    }
    if (size() < N) return false;
    w.ext_ = nullptr;
    std::size_t      got = 0;
    const std::byte* c   = cur;
    const std::byte* e   = seg_end;
    std::size_t      si  = seg_i;
    while (got < N) {
      const std::size_t here = std::min(N - got, std::size_t(e - c));
      for (std::size_t k = 0; k < here; ++k) w.buf_[got + k] = c[k];  // -O2 lowers to memcpy
      got += here;
      if (got == N) break;
      do { ++si; } while (src.part(si).empty());  // size() >= N guarantees a next part
      const auto p = src.part(si);
      c = p.data();
      e = p.data() + p.size();
    }
    return true;
  }

  /// Convenience form; the returned window is safely copyable (see seg_window).
  template <std::size_t N>
  [[nodiscard]] constexpr std::optional<seg_window<N>> gather() const {
    std::optional<seg_window<N>> out(std::in_place);
    if (!gather(*out)) return std::nullopt;
    return out;
  }

  /// Runtime-length gather into caller storage (take-style needs). False when short.
  constexpr bool gather(std::span<std::byte> dst) const {
    if (size() < dst.size()) return false;
    std::size_t      got = 0;
    const std::byte* c   = cur;
    const std::byte* e   = seg_end;
    std::size_t      si  = seg_i;
    while (got < dst.size()) {
      const std::size_t here = std::min(dst.size() - got, std::size_t(e - c));
      for (std::size_t k = 0; k < here; ++k) dst[got + k] = c[k];
      got += here;
      if (got == dst.size()) break;
      do { ++si; } while (src.part(si).empty());
      const auto p = src.part(si);
      c = p.data();
      e = p.data() + p.size();
    }
    return true;
  }

  /// Zero-copy narrowing: the next n logical bytes as a self-contained part list (first/last
  /// parts trimmed via subspan). Defined after seg_subrange below.
  [[nodiscard]] constexpr std::optional<seg_subrange> subrange(std::size_t n) const;

#if NANOM_GENERATION
  [[nodiscard]] constexpr const wire_arena* arena() const { return src.arena(); }
  [[nodiscard]] constexpr std::uint64_t     gen() const { return src.gen(); }
#endif

 private:
  /// Position at the start of part i, skipping empty parts; null cursor once exhausted.
  constexpr void enter(std::size_t i) {
    seg_i = i;
    while (seg_i < src.parts()) {
      const auto p = src.part(seg_i);
      if (!p.empty()) {
        cur     = p.data();
        seg_end = p.data() + p.size();
        return;
      }
      ++seg_i;
    }
    cur = seg_end = nullptr;
  }
};

constexpr seg_input from(segments s) { return seg_input(s); }
constexpr seg_input streaming(seg_input in) {
  in.live = true;
  return in;
}

/// Owner for the common single-part case: keeps the one part descriptor inline so callers can
/// wrap a contiguous payload as segmented input without managing a separate descriptor array.
/// Must outlive any cursor made from view() (the cursor copies the `segments` value, but that
/// value points at THIS object's descriptor).
class single_segment {
 public:
  explicit constexpr single_segment(std::span<const std::byte> s NANOM_LIFETIMEBOUND) : part_(s) {}
#if NANOM_GENERATION
  constexpr single_segment(std::span<const std::byte> s NANOM_LIFETIMEBOUND,
                           const wire_arena* arena, std::uint64_t gen)
      : part_(s), arena_(arena), gen_(gen) {}
  /// From attested bytes: carry the arena/gen through so overlay_seg<T> views over this segment
  /// stay generation-checked, exactly as from(bytes) does for the contiguous cursor. (Under
  /// NANOM_GENERATION, nanom::bytes IS attested_bytes, so `single_segment{payload}` selects this.)
  explicit single_segment(const attested_bytes& b)
      : part_(b.unchecked_span()), arena_(b.arena_), gen_(b.gen_) {}
#endif
  [[nodiscard]] constexpr segments view() const NANOM_LIFETIMEBOUND {
#if NANOM_GENERATION
    return segments{std::span<const std::span<const std::byte>>(&part_, 1), arena_, gen_};
#else
    return segments{std::span<const std::span<const std::byte>>(&part_, 1)};
#endif
  }

 private:
  std::span<const std::byte> part_;
#if NANOM_GENERATION
  const wire_arena* arena_ = nullptr;
  std::uint64_t     gen_   = 0;
#endif
};

// ---------------------------------------------------------------------------
// seg_subrange — zero-copy narrowing (owns its part descriptors inline)
// ---------------------------------------------------------------------------

/// A subrange cannot alias the parent's part array (its first/last descriptors are trimmed), so it
/// carries its own inline descriptor array — allocation-free, capped at seg_max_parts intersecting
/// parts (subrange() returns nullopt past the cap; gather into owned storage as the fallback).
/// ~1 KiB by value at the default cap: fine as a local, don't store thousands.
class seg_subrange {
 public:
  /// View over this object's own descriptors — this seg_subrange must outlive it (and any cursor
  /// made from it).
  [[nodiscard]] constexpr segments view() const NANOM_LIFETIMEBOUND {
#if NANOM_GENERATION
    return segments{std::span<const std::span<const std::byte>>(parts_.data(), count_), arena_, gen_};
#else
    return segments{std::span<const std::span<const std::byte>>(parts_.data(), count_)};
#endif
  }
  [[nodiscard]] constexpr std::size_t size() const { return total_; }
  [[nodiscard]] constexpr std::size_t parts() const { return count_; }

 private:
  friend struct seg_input;
  std::array<std::span<const std::byte>, seg_max_parts> parts_{};
  std::size_t                                           count_ = 0;
  std::size_t                                           total_ = 0;
#if NANOM_GENERATION
  const wire_arena* arena_ = nullptr;
  std::uint64_t     gen_   = 0;
#endif
};

constexpr std::optional<seg_subrange> seg_input::subrange(std::size_t n) const {
  if (n > size()) return std::nullopt;
  seg_subrange out;
#if NANOM_GENERATION
  out.arena_ = arena();
  out.gen_   = gen();
#endif
  out.total_ = n;
  const std::byte* c  = cur;
  const std::byte* e  = seg_end;
  std::size_t      si = seg_i;
  while (n > 0) {
    if (out.count_ == seg_max_parts) return std::nullopt;  // over the inline cap
    const std::size_t here = std::min(n, std::size_t(e - c));
    out.parts_[out.count_++] = std::span<const std::byte>(c, here);
    n -= here;
    if (n == 0) break;
    do { ++si; } while (src.part(si).empty());
    const auto p = src.part(si);
    c = p.data();
    e = p.data() + p.size();
  }
  return out;
}

// ---------------------------------------------------------------------------
// results + errors (parallel carriers; done<T>/make_err in nom.hpp stay input-typed)
// ---------------------------------------------------------------------------

template <class T>
struct seg_done {
  using type = T;
  T         value;
  seg_input rest;
};
template <class T>
seg_done(T, seg_input) -> seg_done<T>;

template <class T>
using seg_result = expected<seg_done<T>, error>;  // reuses nanom::error verbatim

inline unexpected<error> seg_make_err(const seg_input& at, const char* expected) {
  error e;
  e.kind     = errk::err;
  e.offset   = std::uint32_t(at.offset());
  e.expected = expected;
  return unexp(e);
}
inline unexpected<error> seg_make_incomplete(const seg_input& at, std::size_t needed) {
  error e;
  e.kind     = at.live ? errk::incomplete : errk::err;
  e.offset   = std::uint32_t(at.offset() + at.size());
  e.expected = "more input";
  e.needed   = std::uint32_t(std::min(needed, std::size_t(max_incomplete_needed)));
  return unexp(e);
}

/// error::render's segmented twin: same message shape, hex window via segments::byte_at.
inline std::string render(const error& e, const segments& whole) {
  std::string out;
  detail::append_error_head(out, e);
  detail::append_hex_window(out, e.offset, whole.size(),
                            [&whole](std::size_t i) { return whole.byte_at(i); });
  return out;
}

// ---------------------------------------------------------------------------
// struct parsing over segments — strct_seg<T>() / overlay_seg<T>()
// ---------------------------------------------------------------------------

/// strct<T>'s segmented twin: identical decode (the same detail::assign_field_at walk reflect.hpp's
/// strct uses — decode_field_at/assign_field_at already take a raw pointer, so segmentation is solved
/// entirely by WINDOWING one level above). Within-part parses are zero-copy reads off segment
/// memory; a straddling parse gathers wire_size_v<T> bytes onto the stack first.
template <Described T>
constexpr auto strct_seg(std::endian dflt = std::endian::native) {
  static_assert(detail::layout_ok<T>(),
                "nanom: bit fields must pack to byte boundaries and every "
                "non-bit field must start byte-aligned");
  return [dflt](seg_input in) -> seg_result<T> {
    constexpr std::size_t need = wire_size_v<T>;
    seg_window<need>      w;
    if (!in.gather(w)) return seg_make_incomplete(in, need - in.size());
    return seg_done{detail::decode_struct_at<T, 0>(w.data(), dflt), in.advance(need)};
  };
}

// ---------------------------------------------------------------------------
// cursor kit — scalar reads for hand-rolled walkers (SOME/IP-style TLV cursors)
// ---------------------------------------------------------------------------
// Each is a thin wrapper over gather<N>/advance, replacing `rd_be16(p + off)`-style raw pointer
// arithmetic in consumer code. All return seg_result so short input reports exactly like the
// struct parsers (incomplete on a live cursor, recoverable err otherwise).

namespace detail_seg {
template <std::size_t N, std::endian E>
constexpr seg_result<detail::uint_for_bytes<N>> seg_uint(seg_input in) {
  seg_window<N> w;
  if (!in.gather(w)) return seg_make_incomplete(in, N - in.size());
  using U = detail::uint_for_bytes<N>;
  U u = 0;
  const std::byte* p = w.data();
  if constexpr (E == std::endian::big)
    for (std::size_t i = 0; i < N; ++i) u = U(U(u << 8) | std::uint8_t(p[i]));
  else
    for (std::size_t i = 0; i < N; ++i) u |= U(U(std::uint8_t(p[i])) << (8 * i));
  return seg_done{u, in.advance(N)};
}
}  // namespace detail_seg

constexpr seg_result<std::uint8_t> seg_u8(seg_input in) {
  return detail_seg::seg_uint<1, std::endian::big>(in);
}
constexpr seg_result<std::uint16_t> seg_be16(seg_input in) {
  return detail_seg::seg_uint<2, std::endian::big>(in);
}
constexpr seg_result<std::uint32_t> seg_be32(seg_input in) {
  return detail_seg::seg_uint<4, std::endian::big>(in);
}
constexpr seg_result<std::uint64_t> seg_be64(seg_input in) {
  return detail_seg::seg_uint<8, std::endian::big>(in);
}
constexpr seg_result<std::uint16_t> seg_le16(seg_input in) {
  return detail_seg::seg_uint<2, std::endian::little>(in);
}
constexpr seg_result<std::uint32_t> seg_le32(seg_input in) {
  return detail_seg::seg_uint<4, std::endian::little>(in);
}
constexpr seg_result<std::uint64_t> seg_le64(seg_input in) {
  return detail_seg::seg_uint<8, std::endian::little>(in);
}

/// Skip n bytes (bounds-checked take-nothing).
constexpr seg_result<unit> seg_skip(seg_input in, std::size_t n) {
  if (in.size() < n) return seg_make_incomplete(in, n - in.size());
  return seg_done{unit{}, in.advance(n)};
}

/// Gathering take: copy the next n bytes into caller storage (dst.size() == n).
constexpr seg_result<unit> seg_take(seg_input in, std::span<std::byte> dst) {
  if (!in.gather(dst)) return seg_make_incomplete(in, dst.size() - in.size());
  return seg_done{unit{}, in.advance(dst.size())};
}

/// overlay<T>'s segmented twin: ZERO-COPY OR ERROR, never a hidden copy. When the struct's window
/// lies inside the current part, the returned view<T> points straight at segment memory (arena/gen
/// threaded through when generation tracking is on). When it straddles a boundary, a view would
/// have to point at a temporary — dishonest — so this fails with a recoverable error instead;
/// parse straddling structs by value with strct_seg<T>().
template <Described T>
constexpr auto overlay_seg(std::endian dflt = std::endian::native) {
  static_assert(detail::layout_ok<T>(),
                "nanom: bit fields must pack to byte boundaries and every "
                "non-bit field must start byte-aligned");
  return [dflt](seg_input in) -> seg_result<view<T>> {
    constexpr std::size_t need = wire_size_v<T>;
    if (in.size() < need) return seg_make_incomplete(in, need - in.size());
    if (in.contiguous().size() < need)
      return seg_make_err(in, "contiguous view (struct straddles a segment boundary; use strct_seg)");
#if NANOM_GENERATION
    return seg_done{view<T>{in.contiguous().data(), dflt, in.arena(), in.gen()}, in.advance(need)};
#else
    return seg_done{view<T>{in.contiguous().data(), dflt}, in.advance(need)};
#endif
  };
}

}  // namespace nanom

// SPDX-License-Identifier: Apache-2.0
// nanom/schema.hpp — schemas & debug dumps for a described struct (an "extra", layered on reflect.hpp):
// the walkable schema tree + dkind, Arrow C-Data format strings (arrow_format), Avro JSON
// (avro_schema), and to_json / csv_header / csv_row. Nothing in nom.hpp / reflect.hpp depends on any
// of this — it is cleanly on top.

namespace nanom {

// ---------------------------------------------------------------------------
// 21. schema — walkable description of a struct, for Arrow / Avro / debug
// ---------------------------------------------------------------------------

enum class dkind : std::uint8_t {
  u8, u16, u32, u64, i8, i16, i32, i64, f32, f64,
  fixed_bin,   ///< fixed-size byte array
  list,        ///< fixed-size list of a scalar element
  record       ///< nested described struct
};

struct schema_node;

struct schema_field {
  std::string_view   name;
  dkind              kind;
  std::uint32_t      bits   = 0;        ///< original wire width in bits
  std::uint32_t      size   = 0;        ///< fixed_bin bytes / list length
  dkind              elem   = dkind::u8;///< list element kind
  const schema_node* nested = nullptr;  ///< record only
};

struct schema_node {
  std::string_view              name;
  std::span<const schema_field> fields;
};

namespace detail {

template <class D>
constexpr dkind scalar_kind() {
  if constexpr (std::is_same_v<D, float>)  return dkind::f32;
  else if constexpr (std::is_same_v<D, double>) return dkind::f64;
  else if constexpr (std::is_signed_v<D>) {
    if constexpr (sizeof(D) == 1) return dkind::i8;
    else if constexpr (sizeof(D) == 2) return dkind::i16;
    else if constexpr (sizeof(D) == 4) return dkind::i32;
    else return dkind::i64;
  } else {
    if constexpr (sizeof(D) == 1) return dkind::u8;
    else if constexpr (sizeof(D) == 2) return dkind::u16;
    else if constexpr (sizeof(D) == 4) return dkind::u32;
    else return dkind::u64;
  }
}

template <class F>
  requires CustomWireCodec<F>
constexpr auto custom_column_value(const F& v) {
  using C = wire_codec<std::remove_cvref_t<F>>;
  if constexpr (requires { C::to_arrow(v); }) {
    return C::to_arrow(v);
  } else if constexpr (std::is_enum_v<std::remove_cvref_t<F>>) {
    return static_cast<std::underlying_type_t<std::remove_cvref_t<F>>>(v);
  } else if constexpr (requires { C::encode(v); }) {
    using R = std::remove_cvref_t<decltype(C::encode(v))>;
    if constexpr (requires(const R& r) { r.has_value(); *r; }) {
      using V = std::remove_cvref_t<decltype(*C::encode(v))>;
      auto r = C::encode(v);
      return r ? *r : V{};
    } else {
      return C::encode(v);
    }
  } else {
    return std::bit_cast<std::array<std::byte, sizeof(F)>>(v);
  }
}

template <class F>
  requires CustomWireCodec<F>
using custom_column_t = std::remove_cvref_t<decltype(custom_column_value(std::declval<const F&>()))>;

template <Described T> struct schema_holder;

template <class F>
constexpr schema_field field_schema(std::string_view name) {
  schema_field s{};
  s.name = name;
  s.bits = std::uint32_t(wire<F>::bits);
  if constexpr (CustomWireCodec<F>) {
    using ColT = custom_column_t<F>;
    auto sub = field_schema<ColT>(name);
    sub.bits = std::uint32_t(wire<F>::bits);
    return sub;
  } else if constexpr (Described<F>) {
    s.kind = dkind::record;
    s.nested = &schema_holder<F>::node;
  } else if constexpr (is_std_array_v<F>) {
    using E = typename F::value_type;
    using ED = typename wire<E>::decoded;
    s.size = std::uint32_t(std::tuple_size_v<F>);
    if constexpr (sizeof(ED) == 1 && std::is_integral_v<ED>) {
      s.kind = dkind::fixed_bin;             // byte arrays -> fixed binary
    } else {
      s.kind = dkind::list;
      s.elem = scalar_kind<ED>();
    }
  } else {
    s.kind = scalar_kind<typename wire<F>::decoded>();
  }
  return s;
}

template <Described T>
constexpr auto make_schema_fields() {
  std::array<schema_field, field_count_v<T>> out{};
  std::size_t i = 0;
  for_each_field<T>([&](auto f) {
    out[i++] = field_schema<member_t<decltype(f)::mem_ptr>>(decltype(f)::name.sv());
  });
  return out;
}

template <Described T>
struct schema_holder {
  static constexpr auto fields = make_schema_fields<T>();
  static constexpr schema_node node{describe<T>::name(), fields};
};

}  // namespace detail

/// The schema of a registered struct — a compile-time constant tree.
template <Described T>
constexpr const schema_node& schema_of() { return detail::schema_holder<T>::node; }

// ---------------------------------------------------------------------------
// 22. schema emission — Arrow C data interface, Avro JSON, JSON/CSV debug
// ---------------------------------------------------------------------------

/// Arrow C Data Interface format string for one field ("S"=u16, "w:6"=fixed
/// binary…) — hand these to nanoarrow's ArrowSchemaSetFormat; Lance consumes
/// Arrow schemas directly.
inline std::string arrow_format(const schema_field& f) {
  auto scalar = [](dkind k) -> const char* {
    switch (k) {
      case dkind::u8:  return "C";  case dkind::u16: return "S";
      case dkind::u32: return "I";  case dkind::u64: return "L";
      case dkind::i8:  return "c";  case dkind::i16: return "s";
      case dkind::i32: return "i";  case dkind::i64: return "l";
      case dkind::f32: return "f";  case dkind::f64: return "g";
      default:         return "z";
    }
  };
  switch (f.kind) {
    case dkind::fixed_bin: return "w:" + std::to_string(f.size);
    case dkind::list:      return "+w:" + std::to_string(f.size);  // child: scalar(f.elem)
    case dkind::record:    return "+s";
    default:               return scalar(f.kind);
  }
}

namespace detail {
inline void avro_field_json(const schema_field& f, std::string& out);
inline void avro_record_json(const schema_node& n, std::string& out) {
  out += R"({"type":"record","name":")";
  out += n.name;
  out += R"(","fields":[)";
  bool first = true;
  for (const auto& f : n.fields) {
    if (!first) out += ',';
    first = false;
    out += R"({"name":")";
    out += f.name;
    out += R"(","type":)";
    avro_field_json(f, out);
    out += '}';
  }
  out += "]}";
}
inline void avro_field_json(const schema_field& f, std::string& out) {
  auto scalar = [](dkind k) -> const char* {
    switch (k) {
      case dkind::u8: case dkind::u16: case dkind::i8: case dkind::i16:
      case dkind::i32: return R"("int")";
      // u32 widens to long; u64 is emitted as long (Avro has no unsigned —
      // values above 2^63 wrap; use fixed_bin if that matters)
      case dkind::u32: case dkind::u64: case dkind::i64: return R"("long")";
      case dkind::f32: return R"("float")";
      case dkind::f64: return R"("double")";
      default: return R"("bytes")";
    }
  };
  switch (f.kind) {
    case dkind::fixed_bin:
      out += R"({"type":"fixed","name":")";
      out += f.name;
      out += R"(_fx","size":)" + std::to_string(f.size) + "}";
      break;
    case dkind::list:
      out += R"({"type":"array","items":)";
      out += scalar(f.elem);
      out += '}';
      break;
    case dkind::record: avro_record_json(*f.nested, out); break;
    default: out += scalar(f.kind);
  }
}
}  // namespace detail

/// Avro schema (JSON) for a registered struct.
template <Described T>
std::string avro_schema() {
  std::string out;
  detail::avro_record_json(schema_of<T>(), out);
  return out;
}

// --- JSON / CSV debug dumps -------------------------------------------------

namespace detail {

template <class F>
void json_value(const F& v, std::string& out) {
  if constexpr (CustomWireCodec<F>) {
    json_value(custom_column_value(v), out);
  } else if constexpr (Described<F>) {
    out += '{';
    bool first = true;
    for_each_field<F>([&](auto f) {
      out += first ? "" : ",";
      first = false;
      out += '"';
      out += decltype(f)::name.sv();
      out += "\":";
      json_value(v.*(decltype(f)::mem_ptr), out);
    });
    out += '}';
  } else if constexpr (is_std_array_v<F>) {
    using E = typename F::value_type;
    using ED = typename wire<E>::decoded;
    if constexpr (sizeof(ED) == 1 && std::is_integral_v<ED>) {
      static constexpr char hexd[] = "0123456789abcdef";  // bytes -> hex string
      out += '"';
      for (auto e : v) {
        auto b = std::uint8_t(typename wire<E>::decoded(e));
        out += hexd[b >> 4]; out += hexd[b & 15];
      }
      out += '"';
    } else {
      out += '[';
      bool first = true;
      for (const auto& e : v) {
        if (!first) out += ',';
        first = false;
        json_value(e, out);
      }
      out += ']';
    }
  } else if constexpr (std::floating_point<F>) {
    char buf[32];
    auto [p, ec] = std::to_chars(buf, buf + sizeof buf, double(v));
    out.append(buf, p);
  } else {  // integral / be / le / ubits / ibits — all convert to a number
    using D = typename wire<F>::decoded;
    D d = D(v);
    if constexpr (std::floating_point<D>) {
      char buf[32];
      auto [pe, ec] = std::to_chars(buf, buf + sizeof buf, double(d));
      (void)ec;
      out.append(buf, pe);
    } else if constexpr (std::is_signed_v<D>) {
      out += std::to_string(std::int64_t(d));
    } else {
      out += std::to_string(std::uint64_t(d));
    }
  }
}

template <class F>
void csv_names(std::string prefix, std::string_view name, std::string& out, bool& first) {
  if constexpr (Described<F> && !CustomWireCodec<F>) {
    std::string p2 = prefix + std::string(name) + ".";
    for_each_field<F>([&](auto f) {
      csv_names<member_t<decltype(f)::mem_ptr>>(p2, decltype(f)::name.sv(), out, first);
    });
  } else {
    if (!first) out += ',';
    first = false;
    out += prefix;
    out += name;
  }
}

template <class F>
void csv_value(const F& v, std::string& out, bool& first) {
  if constexpr (Described<F> && !CustomWireCodec<F>) {
    for_each_field<F>([&](auto f) { csv_value(v.*(decltype(f)::mem_ptr), out, first); });
  } else {
    if (!first) out += ',';
    first = false;
    json_value(v, out);  // scalar/array rendering is CSV-safe (no commas)
  }
}

}  // namespace detail

/// One-line JSON object for a parsed struct (debug).
template <Described T>
std::string to_json(const T& v) {
  std::string out;
  detail::json_value(v, out);
  return out;
}
/// CSV header ("dst,src,eth_type" — nested fields dotted) and one data row.
template <Described T>
std::string csv_header() {
  std::string out;
  bool first = true;
  detail::for_each_field<T>([&](auto f) {
    detail::csv_names<detail::member_t<decltype(f)::mem_ptr>>("", decltype(f)::name.sv(), out,
                                                              first);
  });
  return out;
}
template <Described T>
std::string csv_row(const T& v) {
  std::string out;
  bool first = true;
  detail::for_each_field<T>([&](auto f) { detail::csv_value(v.*(decltype(f)::mem_ptr), out, first); });
  return out;
}
}  // namespace nanom

// SPDX-License-Identifier: Apache-2.0
// nanom/soa.hpp — soa<T>, column-oriented (Struct-of-Arrays) chunked storage for a described struct,
// ready to hand to nanoarrow / Lance buffers without a transpose (an "extra", layered on schema.hpp
// for dkind/arrow_format). See also bulk.hpp for the data-parallel (GPU-ready) scatter path.

namespace nanom {

// ---------------------------------------------------------------------------
// 23. soa<T> — columnar chunked storage (SoA) for nanoarrow / nanolance
// ---------------------------------------------------------------------------

namespace detail {

template <fixed_string Name, class LeafType>
struct soa_leaf_col {
  static constexpr auto name = Name;
  using type = LeafType;
};

template <std::size_t NA, std::size_t NB>
consteval auto soa_join_names(fixed_string<NA> a, fixed_string<NB> b) {
  fixed_string<NA + NB> out{};
  std::size_t pos = 0;
  for (std::size_t i = 0; i < NA - 1; ++i) out.data[pos++] = a.data[i];
  out.data[pos++] = '.';
  for (std::size_t i = 0; i < NB - 1; ++i) out.data[pos++] = b.data[i];
  out.data[pos] = '\0';
  return out;
}

template <Described T, fixed_string Prefix, bool HasPrefix>
struct soa_flatten;

template <class Fld, fixed_string Prefix, bool HasPrefix>
struct soa_build_one {
  using M = member_t<Fld::mem_ptr>;

  static consteval auto full_name() {
    if constexpr (HasPrefix) return soa_join_names(Prefix, Fld::name);
    else return Fld::name;
  }

  static consteval auto make() {
    if constexpr (CustomWireCodec<M>) {
      return std::tuple<soa_leaf_col<full_name(), custom_column_t<M>>>{};
    } else if constexpr (Described<M>) {
      return soa_flatten<M, full_name(), true>::make();
    } else {
      return std::tuple<soa_leaf_col<full_name(), typename wire<M>::decoded>>{};
    }
  }
};

template <Described T, fixed_string Prefix, bool HasPrefix>
struct soa_flatten {
  using Flds = decltype(describe<T>::fields());

  template <std::size_t... I>
  static consteval auto build(std::index_sequence<I...>) {
    return std::tuple_cat(soa_build_one<std::tuple_element_t<I, Flds>, Prefix, HasPrefix>::make()...);
  }

  static consteval auto make() { return build(std::make_index_sequence<std::tuple_size_v<Flds>>{}); }
};

template <Described T>
using soa_columns_of_t = decltype(soa_flatten<T, fixed_string{""}, false>::make());

template <class Cols, fixed_string Name, std::size_t... I>
consteval std::size_t soa_col_index_impl(std::index_sequence<I...>) {
  std::size_t idx = std::size_t(-1);
  ((std::tuple_element_t<I, Cols>::name == Name.sv() ? void(idx = I) : void()), ...);
  return idx;
}

template <class Cols, fixed_string Name>
consteval std::size_t soa_col_index() {
  return soa_col_index_impl<Cols, Name>(std::make_index_sequence<std::tuple_size_v<Cols>>{});
}

template <fixed_string Bad, fixed_string... Valid>
struct soa_column_not_found {
  static constexpr bool value = false;
};

template <fixed_string Bad, class... Cols>
consteval void diagnose_unknown_soa_column(std::tuple<Cols...>) {
  static_assert(soa_column_not_found<Bad, Cols::name...>::value,
                "nanom::soa: unknown column name (see soa_column_not_found template args for valid names)");
}

/// Number of leaf columns soa<T> flattens F into (a nested described struct recurses, everything
/// else -- scalars, be/le, bit fields, fixed arrays, CustomWireCodec -- is one column).
template <class F>
consteval std::size_t soa_leaf_count() {
  if constexpr (CustomWireCodec<F>) {
    return 1;
  } else if constexpr (Described<F>) {
    std::size_t n = 0;
    for_each_field<F>([&](auto f) { n += soa_leaf_count<member_t<decltype(f)::mem_ptr>>(); });
    return n;
  } else {
    return 1;
  }
}
/// Index of field I's first leaf column among F's leaf columns.
template <class F, std::size_t I>
consteval std::size_t soa_leaf_offset() {
  return []<std::size_t... J>(std::index_sequence<J...>) {
    return (std::size_t{0} + ... + soa_leaf_count<field_type_at<F, J>>());
  }(std::make_index_sequence<I>{});
}
/// Bytes per row of one leaf column of type F.
template <class F>
consteval std::size_t soa_elem_bytes() {
  if constexpr (CustomWireCodec<F>) {
    return sizeof(custom_column_t<F>);
  } else if constexpr (is_std_array_v<F>) {
    static_assert(!Described<typename F::value_type>,
                  "nanom::soa: arrays of Described structs are not supported as a single leaf column");
    return std::tuple_size_v<F> * sizeof(typename wire<typename F::value_type>::decoded);
  } else {
    return sizeof(typename wire<F>::decoded);
  }
}
}  // namespace detail

/// Column-oriented accumulator: push() decomposes each struct into flat,
/// host-order leaf columns; full chunks are sealed at chunk_rows so buffers
/// can be handed to ArrowArray / Lance fragment writers without a transpose.
/// Nested described structs are flattened with dotted names; byte arrays
/// become fixed-size binary columns; bit fields widen to their decoded type.
///
/// The append path is built for per-packet decoding (nanom_shark pushes several rows into dozens
/// of columns for every packet). The column layout is a compile-time fact, so push() is an
/// unrolled sequence of fixed-size stores at `column base + row * width` -- one per leaf, no
/// per-field size check, no per-column growth. A chunk owns ONE allocation holding every column
/// (each 64-byte aligned); the only per-row branch is "is the open chunk full", and the open chunk
/// grows geometrically (256 rows, doubling) up to chunk_rows, after which each new chunk is
/// allocated at the size the previous one reached. A table that never gets a row allocates
/// nothing.
template <Described T>
class soa {
 public:
  /// Number of leaf columns (compile time).
  static constexpr std::size_t column_count = detail::soa_leaf_count<T>();

  struct column_info {
    std::string  name;        ///< flattened, dotted
    dkind        kind;        ///< scalar kind, or fixed_bin
    std::size_t  elem_bytes;  ///< bytes per row in this column
    std::string  arrow;       ///< Arrow C data interface format string
  };

  class chunk;
  /// One column's bytes inside a chunk: a read-only, contiguous `rows * elem_bytes` byte buffer
  /// (the vector<std::byte> it replaces exposed the same data()/size()/begin()/end()/[] reads).
  /// Its storage belongs to the chunk; data() stays valid when the chunk object is moved (e.g. by
  /// the sealed-chunk vector growing), so a sealed chunk's column pointers are stable for the
  /// lifetime of the soa.
  class column_bytes {
   public:
    const std::byte* data() const noexcept { return data_; }
    std::size_t      size() const noexcept { return (rows_ptr_ ? *rows_ptr_ : fixed_rows_) * elem_; }
    bool             empty() const noexcept { return size() == 0; }
    const std::byte* begin() const noexcept { return data_; }
    const std::byte* end() const noexcept { return data_ + size(); }
    std::byte        operator[](std::size_t i) const noexcept { return data_[i]; }
    std::size_t      elem_bytes() const noexcept { return elem_; }

   private:
    friend class soa;
    friend class chunk;
    std::byte*         data_ = nullptr;
    std::size_t        elem_ = 0;
    const std::size_t* rows_ptr_ = nullptr;  // live pointer while open; null once sealed
    std::size_t        fixed_rows_ = 0;      // row count frozen on seal() (safe across chunk moves)
  };

  class chunk {
   public:
    std::size_t                             rows = 0;
    std::array<column_bytes, column_count>  cols{};  ///< one contiguous buffer per column
    bytes col(std::size_t i) const { return {cols[i].data(), cols[i].size()}; }
    /// Typed access; V must match the column's decoded type.
    template <class V>
    std::span<const V> as(std::size_t i) const {
      return std::span<const V>(reinterpret_cast<const V*>(cols[i].data()), rows);
    }
    /// Compile-time named raw column access (supports top-level and dotted nested names).
    template <fixed_string Name>
    bytes column() const {
      using Cols = detail::soa_columns_of_t<T>;
      constexpr std::size_t I = detail::soa_col_index<Cols, Name>();
      if constexpr (I == std::size_t(-1)) {
        detail::diagnose_unknown_soa_column<Name>(Cols{});
        return {};
      } else {
        return col(I);
      }
    }
    /// Compile-time named typed span access (deduces the column's decoded type V).
    template <fixed_string Name>
    auto span() const {
      using Cols = detail::soa_columns_of_t<T>;
      constexpr std::size_t I = detail::soa_col_index<Cols, Name>();
      if constexpr (I == std::size_t(-1)) {
        detail::diagnose_unknown_soa_column<Name>(Cols{});
        return std::span<const std::byte>{};
      } else {
        using V = typename std::tuple_element_t<I, Cols>::type;
        return as<V>(I);
      }
    }

    chunk() = default;
    chunk(chunk&& o) noexcept
        : rows(o.rows), cols(o.cols), block_(o.block_), block_bytes_(o.block_bytes_), cap_(o.cap_),
          sealed_flag_(o.sealed_flag_) {
      o.release_();
      rebind_();
    }
    chunk& operator=(chunk&& o) noexcept {
      if (this != &o) {
        free_();
        rows = o.rows;
        cols = o.cols;
        block_ = o.block_;
        block_bytes_ = o.block_bytes_;
        cap_ = o.cap_;
        sealed_flag_ = o.sealed_flag_;
        o.release_();
        rebind_();
      }
      return *this;
    }
    chunk(const chunk& o) : rows(o.rows), cols(o.cols), cap_(o.cap_), sealed_flag_(o.sealed_flag_) {
      if (o.block_) {
        block_ = alloc_(o.block_bytes_);
        block_bytes_ = o.block_bytes_;
        std::memcpy(block_, o.block_, o.block_bytes_);
        for (std::size_t c = 0; c < cols.size(); ++c) cols[c].data_ = block_ + (o.cols[c].data_ - o.block_);
      }
      rebind_();
    }
    chunk& operator=(const chunk& o) {
      if (this != &o) *this = chunk(o);
      return *this;
    }
    ~chunk() { free_(); }

   private:
    friend class soa;
    static constexpr std::size_t kAlign = 64;
    static std::byte* alloc_(std::size_t n) {
      return static_cast<std::byte*>(::operator new(n, std::align_val_t{kAlign}));
    }
    void free_() noexcept {
      if (block_) ::operator delete(block_, std::align_val_t{kAlign});
      block_ = nullptr;
    }
    void release_() noexcept {  // a moved-from chunk: empty, owns nothing
      block_ = nullptr;
      block_bytes_ = 0;
      cap_ = 0;
      rows = 0;
      sealed_flag_ = false;
      cols = {};
    }
    void freeze_() noexcept {
      sealed_flag_ = true;
      for (auto& c : cols) {
        c.rows_ptr_ = nullptr;
        c.fixed_rows_ = rows;
      }
    }
    void rebind_() noexcept {
      if (sealed_flag_) {
        freeze_();
      } else {
        for (auto& c : cols) {
          c.rows_ptr_ = &rows;
          c.fixed_rows_ = 0;
        }
      }
    }
    std::byte*  block_ = nullptr;  // every column of this chunk, each kAlign-aligned
    std::size_t block_bytes_ = 0;
    std::size_t cap_ = 0;          // rows the block has room for
    bool        sealed_flag_ = false;
  };

  explicit soa(std::size_t chunk_rows = 65536) : chunk_rows_(chunk_rows ? chunk_rows : 1) {
    build_columns<T>("");
    for (std::size_t c = 0; c < column_count; ++c) elem_[c] = columns_[c].elem_bytes;
    init_open_();
  }
  soa(const soa& o)
      : chunk_rows_(o.chunk_rows_), columns_(o.columns_), elem_(o.elem_), sealed_(o.sealed_), open_(o.open_),
        sealed_rows_(o.sealed_rows_), next_cap_(o.next_cap_) {
    bind_base_();
  }
  soa(soa&& o) noexcept
      : chunk_rows_(o.chunk_rows_), columns_(std::move(o.columns_)), elem_(o.elem_), sealed_(std::move(o.sealed_)),
        open_(std::move(o.open_)), sealed_rows_(o.sealed_rows_), next_cap_(o.next_cap_) {
    bind_base_();
    o.sealed_rows_ = 0;
    o.init_open_();
  }
  soa& operator=(const soa& o) {
    if (this != &o) *this = soa(o);
    return *this;
  }
  soa& operator=(soa&& o) noexcept {
    if (this != &o) {
      chunk_rows_ = o.chunk_rows_;
      columns_ = std::move(o.columns_);
      elem_ = o.elem_;
      sealed_ = std::move(o.sealed_);
      open_ = std::move(o.open_);
      sealed_rows_ = o.sealed_rows_;
      next_cap_ = o.next_cap_;
      bind_base_();
      o.sealed_rows_ = 0;
      o.init_open_();
    }
    return *this;
  }

  const std::vector<column_info>& columns() const { return columns_; }
  std::size_t rows() const { return sealed_rows_ + open_.rows; }
  std::size_t chunk_rows() const { return chunk_rows_; }

  void push(const T& v) {
    if (open_.rows == open_.cap_) [[unlikely]] grow_();
    put_<0>(v, open_.rows);
    if (++open_.rows == chunk_rows_) [[unlikely]] seal();
  }

  /// Decode directly from a zero-copy view<T> into columns without materializing an intermediate T.
  void push(view<T> v) {
    detail::guard_view_pointer(v.p);
#if NANOM_GENERATION
    detail::check_wire_access(v.arena, v.gen, v.p, wire_size_v<T>, "soa::push(view)");
#endif
    if (open_.rows == open_.cap_) [[unlikely]] grow_();
    put_view_<0, T, 0>(v.p, v.dflt, open_.rows);
    if (++open_.rows == chunk_rows_) [[unlikely]] seal();
  }

  /// Parse one T directly from wire `in` into columns without materializing an intermediate T.
  /// Returns done{unit, rest} on success or an error / streaming incomplete on short input.
  result<unit> push_wire(input in, std::endian dflt = std::endian::native) {
    static_assert(detail::layout_ok<T>(),
                  "struct layout invalid: non-bit fields must be byte-aligned, total whole bytes");
    constexpr std::size_t n = wire_size_v<T>;
    if (in.size() < n) return make_incomplete(in, n - in.size());
#if NANOM_GENERATION
    detail::check_wire_access(in.arena, in.gen, in.first, n, "soa::push_wire");
#endif
    if (open_.rows == open_.cap_) [[unlikely]] grow_();
    put_view_<0, T, 0>(in.first, dflt, open_.rows);
    if (++open_.rows == chunk_rows_) [[unlikely]] seal();
    return done{unit{}, in.advance(n)};
  }

  /// Batch-decode every complete packed T record in `in` directly into columns with pre-reservation,
  /// returning the remaining unconsumed trailing bytes (< wire_size_v<T>).
  input push_wire_batch(input in, std::endian dflt = std::endian::native) {
    static_assert(detail::layout_ok<T>(),
                  "struct layout invalid: non-bit fields must be byte-aligned, total whole bytes");
    constexpr std::size_t n = wire_size_v<T>;
    if constexpr (n == 0) return in;
    const std::size_t count = in.size() / n;
    if (count == 0) return in;
#if NANOM_GENERATION
    detail::check_wire_access(in.arena, in.gen, in.first, count * n, "soa::push_wire_batch");
#endif
    reserve(count);
    const std::byte* p = in.first;
    for (std::size_t i = 0; i < count; ++i, p += n) {
      if (open_.rows == open_.cap_) [[unlikely]] grow_();
      put_view_<0, T, 0>(p, dflt, open_.rows);
      if (++open_.rows == chunk_rows_) [[unlikely]] seal();
    }
    return in.advance(count * n);
  }

  /// Make room for `n` more rows in the open chunk now (capped at chunk_rows), so the next pushes
  /// do not grow it. Purely an optimization; pushes work without it.
  void reserve(std::size_t n) {
    const std::size_t room = chunk_rows_ - open_.rows;
    const std::size_t want = n >= room ? chunk_rows_ : open_.rows + n;
    if (want > open_.cap_) regrow_(want);
  }

  /// Visit every chunk (sealed ones, then the open remainder if non-empty).
  template <class F>
  void for_each_chunk(F&& f) const {
    for (const auto& ch : sealed_) f(ch);
    if (open_.rows) f(open_);
  }

  /// Random access to the same chunk sequence `for_each_chunk` visits, in the same order: indices
  /// `[0, chunk_count())` are the sealed chunks followed by the open remainder when it is non-empty.
  ///
  /// `for_each_chunk` is a push-only visitor, which is all a sink writer needs but which cannot be
  /// composed with anything. With an index and a subscript, a caller can build whatever range it
  /// wants over the chunks without this header taking a dependency on <ranges>:
  ///
  ///     auto chunks = std::views::iota(std::size_t{0}, t.chunk_count())
  ///                 | std::views::transform([&](std::size_t i) -> const auto& {
  ///                     return t.chunk_at(i);
  ///                   });
  ///
  /// Deliberately chunk-level, not row-level: `soa<T>` never materializes a `T`, so a row range
  /// would have to reconstruct one per row and undo the whole point of the layout. Filtering
  /// happens over row INDICES inside a chunk, against that chunk's own column spans -- see
  /// docs/NANO_SHARK.md, "Composing with std::views".
  std::size_t chunk_count() const { return sealed_.size() + (open_.rows ? 1 : 0); }
  const chunk& chunk_at(std::size_t i) const {
    return i < sealed_.size() ? sealed_[i] : open_;
  }

  /// Force-seal the open chunk (e.g. before a final flush).
  void seal() {
    if (!open_.rows) return;
    const std::size_t n = open_.rows;
    sealed_.push_back(std::move(open_));
    sealed_.back().freeze_();
    sealed_rows_ += n;
    // the next chunk starts at the size this one reached: a table that fills whole chunks gets
    // chunk_rows at once, one sealed early and often (streaming flushes) stays small
    next_cap_ = std::max(n, kFirstRows);
    init_open_();
  }

 private:
  static constexpr std::size_t kFirstRows = 256;

  void init_open_() noexcept {
    open_ = chunk{};
    for (std::size_t c = 0; c < column_count; ++c) open_.cols[c].elem_ = elem_[c];
    open_.rebind_();
    base_.fill(nullptr);
  }
  void bind_base_() noexcept {
    for (std::size_t c = 0; c < column_count; ++c) base_[c] = open_.cols[c].data_;
  }

  // Cold path: the open chunk is full (or was never allocated).
  void grow_() {
    constexpr std::size_t kMax = std::numeric_limits<std::size_t>::max();
    std::size_t want;
    if (open_.cap_) {
      want = open_.cap_ > kMax / 2 ? chunk_rows_ : open_.cap_ * 2;
    } else {
      want = next_cap_;
    }
    regrow_(std::min(std::max<std::size_t>(want, 1), chunk_rows_));
  }
  void regrow_(std::size_t cap) {
    constexpr std::size_t kMax = std::numeric_limits<std::size_t>::max();
    std::array<std::size_t, column_count> off{};
    std::size_t total = 0;
    for (std::size_t c = 0; c < column_count; ++c) {
      off[c] = total;
      const std::size_t eb = elem_[c];
      if (eb && cap > (kMax - (chunk::kAlign - 1)) / eb) throw std::bad_alloc{};
      const std::size_t bytes_c = cap * eb;
      const std::size_t aligned = ((bytes_c + chunk::kAlign - 1) / chunk::kAlign) * chunk::kAlign;
      if (aligned > kMax - total) throw std::bad_alloc{};
      total += aligned;
    }
    const std::size_t alloc_bytes = total ? total : chunk::kAlign;
    std::byte* nb = chunk::alloc_(alloc_bytes);
    for (std::size_t c = 0; c < column_count; ++c) {
      if (open_.rows && elem_[c]) std::memcpy(nb + off[c], open_.cols[c].data_, open_.rows * elem_[c]);
      open_.cols[c].data_ = nb + off[c];
      base_[c] = nb + off[c];
    }
    open_.free_();
    open_.block_ = nb;
    open_.block_bytes_ = alloc_bytes;
    open_.cap_ = cap;
  }

  // ---- the append path: one fixed-size store per leaf column, unrolled at compile time ----
  template <std::size_t C, class F>
  void put_(const F& v, std::size_t r) noexcept {
    if constexpr (CustomWireCodec<F>) {
      const auto col_v = detail::custom_column_value(v);
      std::memcpy(base_[C] + r * sizeof(col_v), &col_v, sizeof(col_v));
    } else if constexpr (Described<F>) {
      put_fields_<C>(v, r, std::make_index_sequence<detail::field_count_v<F>>{});
    } else if constexpr (detail::is_std_array_v<F>) {
      if constexpr (std::tuple_size_v<F> > 0) {
        using ED = typename detail::wire<typename F::value_type>::decoded;
        std::array<ED, std::tuple_size_v<F>> d;
        for (std::size_t i = 0; i < d.size(); ++i) d[i] = ED(v[i]);
        static_assert(sizeof(d) == detail::soa_elem_bytes<F>());
        std::memcpy(base_[C] + r * sizeof(d), &d, sizeof(d));
      }
    } else {
      using D = typename detail::wire<F>::decoded;
      const D d = D(v);
      std::memcpy(base_[C] + r * sizeof(D), &d, sizeof(D));
    }
  }
  template <std::size_t C, class F, std::size_t... I>
  void put_fields_(const F& v, std::size_t r, std::index_sequence<I...>) noexcept {
    (put_<C + detail::soa_leaf_offset<F, I>()>(
         v.*(std::remove_cvref_t<decltype(std::get<I>(describe<F>::fields()))>::mem_ptr), r),
     ...);
  }

  // the same stores, decoding each leaf straight from the wire bytes at its compile-time offset
  template <std::size_t C, class F, std::size_t BitOff>
  void put_view_(const std::byte* p, std::endian dflt, std::size_t r) noexcept {
    if constexpr (CustomWireCodec<F>) {
      const F decoded_v = detail::decode_field_at<F, BitOff>(p, dflt);
      const auto col_v = detail::custom_column_value(decoded_v);
      std::memcpy(base_[C] + r * sizeof(col_v), &col_v, sizeof(col_v));
    } else if constexpr (Described<F>) {
      put_view_fields_<C, F, BitOff>(p, dflt, r, std::make_index_sequence<detail::field_count_v<F>>{});
    } else if constexpr (detail::is_byte_array_v<F>) {
      if constexpr (std::tuple_size_v<F> > 0) {
        std::memcpy(base_[C] + r * std::tuple_size_v<F>, p + BitOff / 8, std::tuple_size_v<F>);
      }
    } else if constexpr (detail::is_std_array_v<F>) {
      if constexpr (std::tuple_size_v<F> > 0) {
        using E = typename F::value_type;
        using ED = typename detail::wire<E>::decoded;
        constexpr std::size_t eb = detail::wire<E>::bits;
        std::array<ED, std::tuple_size_v<F>> d;
        for (std::size_t i = 0; i < d.size(); ++i)
          d[i] = detail::decode_field_at<E, 0>(p + BitOff / 8 + i * (eb / 8), dflt);
        static_assert(sizeof(d) == detail::soa_elem_bytes<F>());
        std::memcpy(base_[C] + r * sizeof(d), &d, sizeof(d));
      }
    } else {
      using D = typename detail::wire<F>::decoded;
      const D d = detail::decode_field_at<F, BitOff>(p, dflt);
      std::memcpy(base_[C] + r * sizeof(D), &d, sizeof(D));
    }
  }
  template <std::size_t C, class F, std::size_t BaseBitOff, std::size_t... I>
  void put_view_fields_(const std::byte* p, std::endian dflt, std::size_t r, std::index_sequence<I...>) noexcept {
    constexpr auto offs = detail::field_bit_offsets<F>();
    (put_view_<C + detail::soa_leaf_offset<F, I>(), detail::field_type_at<F, I>, BaseBitOff + offs[I]>(p, dflt, r),
     ...);
  }

  // ---- column metadata (runtime names/Arrow formats, built once) ----
  template <class F>
  void build_columns(std::string prefix, std::string_view name = "") {
    if constexpr (Described<F> && !CustomWireCodec<F>) {
      build_nested<F>(name.empty() ? prefix : prefix + std::string(name) + ".");
    } else {
      schema_field s = detail::field_schema<F>(name);
      column_info ci;
      ci.name = prefix + std::string(name);
      if (s.kind == dkind::fixed_bin || s.kind == dkind::list) {
        // store fixed lists as flat fixed-size binary (decoded elem * len bytes per row)
        ci.kind = dkind::fixed_bin;
        ci.elem_bytes = detail::soa_elem_bytes<F>();
        schema_field bin = s;
        bin.kind = dkind::fixed_bin;
        bin.size = std::uint32_t(ci.elem_bytes);
        ci.arrow = arrow_format(bin);
      } else {
        ci.kind = s.kind;
        ci.elem_bytes = detail::soa_elem_bytes<F>();
        ci.arrow = arrow_format(s);
      }
      columns_.push_back(std::move(ci));
    }
  }
  template <class F>
  void build_nested(std::string prefix) {
    detail::for_each_field<F>([&](auto f) {
      build_columns<detail::member_t<decltype(f)::mem_ptr>>(prefix, decltype(f)::name.sv());
    });
  }

  std::size_t                            chunk_rows_;
  std::vector<column_info>               columns_;
  std::array<std::size_t, column_count>  elem_{};
  std::array<std::byte*, column_count>   base_{};  // the open chunk's column starts (hot path)
  std::vector<chunk>                     sealed_;
  chunk                                  open_;
  std::size_t                            sealed_rows_ = 0;
  std::size_t                            next_cap_ = kFirstRows;
};
}  // namespace nanom

// SPDX-License-Identifier: Apache-2.0
// nanom/tagged.hpp — reflected TAGGED messages: self-describing, field-numbered wire formats
// (Thrift compact today; protobuf rides the same model next). An "extra", layered on reflect.hpp.
//
// reflect.hpp describes FIXED-LAYOUT structs: every field at a compile-time bit offset. Columnar file
// formats keep their metadata in TAGGED encodings instead — Parquet's footer and page headers are
// Thrift compact, Lance's manifests and page layouts are protobuf: each value is preceded by a field
// id + wire type, fields may be absent, repeated or unknown, and strings/lists are length-prefixed.
// This header gives those formats the same "the struct IS the schema" treatment:
//
//   struct KeyValue {
//     nm::field<1, std::string_view>                 key;     // required (absent = error)
//     nm::field<2, std::optional<std::string_view>>  value;   // optional (absent = nullopt)
//   };
//   NANOM_DESCRIBE(KeyValue, key, value);   // C++23; under C++26 reflection no registration at all
//
//   auto r = nm::thrift_compact<KeyValue>()(in);          // an ordinary nanom parser
//
// This header only READS. Writing the same model back (nm::thrift_compact_encode) lives in
// nanom/tagged_encode.hpp, which a reader never needs to include.
//
// The field id lives in the TYPE (field<Id, T>), exactly as endianness lives in be<>/le<> — so both
// describe<T> providers (the NANOM_DESCRIBE macro and C++26 P2996 reflection) work unchanged, and
// everything the codec needs is known at compile time:
//
//   * a field-id -> member dispatch table (dense array for ids < 256), built by consteval code;
//   * the expected wire type of every member: a field whose wire type does not match is never
//     reinterpreted — it is skipped like an unknown field (Apache Thrift's own semantics, which
//     real files rely on: old writers reused field ids with other types), and if the member is
//     required the message then fails the required-field check;
//   * the required-field bitmask, checked once when the struct's STOP byte arrives;
//   * id uniqueness / ascending order / ≤ 64 fields — static_asserts, not runtime surprises.
//
// Zero-copy: std::string_view and nm::bytes members point into the input buffer (same lifetime
// contract as every other nanom view; prefer nm::bytes under NANOM_GENERATION — it carries the
// attestation, a string_view cannot). nm::list<E> is a LAZY list (the validated element bytes +
// count; decode on iteration, no allocation) and nm::lazy<M> a lazily decoded nested struct — reading
// one row group out of a 10,000-row-group Parquet footer touches nothing else. std::vector<E> and
// std::string are accepted too when an owning copy is what you want.
//
// Hostile-input posture (all bounded, nothing allocates from a wire count before checking it):
//   * every list count is checked against the remaining bytes (count_fits) before any reserve;
//   * every length prefix is checked against the remaining bytes before any span is formed;
//   * nesting depth (struct-in-list-in-struct…) is capped at max_tagged_depth, for decode and skip;
//   * integers are range-checked into the member's width (an i64 on the wire into an int32_t member
//     is an error, never a silent truncation);
//   * unknown fields are skipped structurally (forward compatibility) under the same limits.

namespace nanom {

// ---------------------------------------------------------------------------
// 24. the tagged-message model (codec-independent)
// ---------------------------------------------------------------------------

/// Nesting cap for tagged decoding and skipping (Thrift's own reference implementation uses 64).
#ifndef NANOM_TAGGED_MAX_DEPTH
#define NANOM_TAGGED_MAX_DEPTH 64
#endif
inline constexpr int max_tagged_depth = NANOM_TAGGED_MAX_DEPTH;

/// What happens when a field does not appear on the wire.
///   required  — the message is rejected (Thrift `required`, and the safe default)
///   defaulted — the member keeps its value-initialized default (Thrift default-requiredness,
///               proto3 implicit presence)
/// A field whose type is std::optional<T> is always optional (absent = nullopt), whatever P says.
enum class presence : std::uint8_t { required, defaulted };

/// The wire bytes of the fields a protobuf message model does not declare (key and value, in the
/// order read), so a read-modify-write keeps what a newer writer added. Declared through pb_unknown.
struct unknown_fields {
  std::vector<std::byte> bytes;
  bool empty() const { return bytes.empty(); }
  bool operator==(const unknown_fields&) const = default;
};
/// One field of a tagged message: the wire field id + the value type, in the type.
template <std::uint16_t Id, class T, presence P = presence::required>
struct field {
  static_assert((Id >= 1 && Id <= 32767) || (Id == 0 && std::is_same_v<T, unknown_fields>),
                "nanom::field: ids are 1..32767 (Thrift i16, positive); 0 is pb_unknown's");
  using value_type = T;
  static constexpr std::uint16_t id = Id;
  static constexpr presence      pres = P;

  T v{};

  constexpr field() = default;
  constexpr field(T x) : v(std::move(x)) {}
  /// Anything T is constructible from (so `f.opt_int = 3;` and `f.name = "x"sv;` read naturally).
  template <class U>
    requires(!std::is_same_v<std::remove_cvref_t<U>, field> && !std::is_same_v<std::remove_cvref_t<U>, T> &&
             std::is_constructible_v<T, U &&>)
  constexpr field(U&& u) : v(std::forward<U>(u)) {}
  constexpr T&       operator*()        { return v; }
  constexpr const T& operator*()  const { return v; }
  constexpr T*       operator->()       { return &v; }
  constexpr const T* operator->() const { return &v; }
  constexpr const T& get()        const { return v; }
  constexpr operator const T&()   const { return v; }
};

/// Opt-in unknown-field preservation for protobuf (nanom/protobuf.hpp): declare `nm::pb_unknown
/// unknown;` as the message's FIRST member (its id is 0, which no protobuf field can have). Reading
/// appends every field the model does not declare (or that arrives with another wire type);
/// writing emits them after the declared fields, unchanged. Not supported by the Thrift codec.
using pb_unknown = field<0, unknown_fields, presence::defaulted>;

/// An optional message held on the heap, for recursive protobuf models (a message that contains
/// one of its own type: `nm::field<1, nm::pb_box<Node>, nm::presence::defaulted> child;`, which a
/// std::optional<Node> member cannot express). Absent = empty. Copies are deep.
template <class M>
class pb_box {
 public:
  using value_type = M;
  pb_box() = default;
  pb_box(M m) : p_(std::make_unique<M>(std::move(m))) {}
  pb_box(const pb_box& o) : p_(o.p_ ? std::make_unique<M>(*o.p_) : nullptr) {}
  pb_box(pb_box&&) noexcept = default;
  pb_box& operator=(const pb_box& o) {
    if (this != &o) p_ = o.p_ ? std::make_unique<M>(*o.p_) : nullptr;
    return *this;
  }
  pb_box& operator=(pb_box&&) noexcept = default;
  pb_box& operator=(M m) {
    p_ = std::make_unique<M>(std::move(m));
    return *this;
  }
  bool has_value() const { return p_ != nullptr; }
  explicit operator bool() const { return p_ != nullptr; }
  M& operator*() { return *p_; }
  const M& operator*() const { return *p_; }
  M* operator->() { return p_.get(); }
  const M* operator->() const { return p_.get(); }
  M& emplace() { return *(p_ = std::make_unique<M>()); }
  void reset() { p_.reset(); }

 private:
  std::unique_ptr<M> p_;
};

/// Thrift `struct Foo {}` (Parquet's StringType, DateType, MilliSeconds, …): no members to reflect.
/// Decoding validates (and skips) whatever fields a newer writer put inside.
struct empty_struct {
  constexpr bool operator==(const empty_struct&) const = default;
};

enum class tagged_wire : std::uint8_t { thrift_compact };

template <class E> class list;
template <class M> class lazy;

namespace detail {
template <class T> struct is_field_t : std::false_type {};
template <std::uint16_t I, class T, presence P> struct is_field_t<field<I, T, P>> : std::true_type {};
template <class T> struct is_optional_t : std::false_type {};
template <class T> struct is_optional_t<std::optional<T>> : std::true_type {};
template <class T> struct unwrap_optional { using type = T; };
template <class T> struct unwrap_optional<std::optional<T>> { using type = T; };
template <class T> using unwrap_optional_t = typename unwrap_optional<T>::type;
template <class T> struct is_vector_t : std::false_type {};
template <class T, class A> struct is_vector_t<std::vector<T, A>> : std::true_type {};
template <class T> struct is_list_t : std::false_type {};
template <class T> struct is_list_t<list<T>> : std::true_type {};
template <class T> struct is_lazy_t : std::false_type {};
template <class T> struct is_lazy_t<lazy<T>> : std::true_type {};
template <class T> struct is_box_t : std::false_type {};
template <class T> struct is_box_t<pb_box<T>> : std::true_type {};

template <class T>
consteval bool all_members_are_fields() {
  bool ok = true;
  for_each_field<T>([&](auto f) { ok = ok && is_field_t<member_t<decltype(f)::mem_ptr>>::value; });
  return ok;
}
}  // namespace detail

/// A tagged message: a described struct whose every member is a nanom::field<>.
template <class T>
concept Message = Described<T> && detail::all_members_are_fields<std::remove_cv_t<T>>();

namespace detail {
template <class M>
using fields_tuple_t = decltype(describe<M>::fields());
template <class M, std::size_t I>
using field_at_t = member_t<std::tuple_element_t<I, fields_tuple_t<M>>::mem_ptr>;

/// Compile-time facts about a message, computed once per type.
template <class M>
struct message_info {
  static constexpr std::size_t n = std::tuple_size_v<fields_tuple_t<M>>;
  static_assert(n <= 64, "nanom: a tagged message may have at most 64 fields");

  static consteval std::array<std::uint16_t, n> make_ids() {
    std::array<std::uint16_t, n> a{};
    std::size_t i = 0;
    for_each_field<M>([&](auto f) { a[i++] = member_t<decltype(f)::mem_ptr>::id; });
    return a;
  }
  static constexpr std::array<std::uint16_t, n> ids = make_ids();

  static consteval bool ascending() {
    for (std::size_t i = 1; i < n; ++i)
      if (ids[i] <= ids[i - 1]) return false;
    return true;
  }
  static_assert(ascending(),
                "nanom: tagged message fields must be declared (and registered) with strictly "
                "ascending, unique ids");

  static consteval std::uint64_t make_required_mask() {
    std::uint64_t m = 0;
    std::size_t i = 0;
    for_each_field<M>([&](auto f) {
      using F = member_t<decltype(f)::mem_ptr>;
      if (F::pres == presence::required && !is_optional_t<typename F::value_type>::value)
        m |= std::uint64_t(1) << i;
      ++i;
    });
    return m;
  }
  static constexpr std::uint64_t required_mask = make_required_mask();
  /// The first member is a pb_unknown (protobuf only).
  static constexpr bool has_unknown = n > 0 && ids[0] == 0;

  static constexpr std::uint16_t max_id = n ? ids[n - 1] : 0;
  static constexpr bool dense = max_id < 256;
  static constexpr std::uint8_t no_slot = 0xff;
  static consteval auto make_slots() {
    std::array<std::uint8_t, dense ? std::size_t(max_id) + 1 : 1> s{};
    for (auto& x : s) x = no_slot;
    if constexpr (dense)
      for (std::size_t i = 0; i < n; ++i) s[ids[i]] = std::uint8_t(i);
    return s;
  }
  static constexpr auto slots = make_slots();

  /// Member index for a wire id, or no_slot (unknown field -> skipped).
  static constexpr std::uint8_t slot_of(std::int32_t id) {
    if (id < 0) return no_slot;
    if constexpr (dense) {
      return std::size_t(id) < slots.size() ? slots[std::size_t(id)] : no_slot;
    } else {
      for (std::size_t i = 0; i < n; ++i)  // sorted ids: binary search is no faster at n <= 64
        if (ids[i] == id) return std::uint8_t(i);
      return no_slot;
    }
  }
};

/// Call f(std::integral_constant<std::size_t, I>) for the I == idx; returns f's bool result
/// (false when idx is out of range). One runtime switch into fully specialized per-field code.
template <class M, class F>
constexpr bool with_field_index(std::size_t idx, F&& f) {
  return [&]<std::size_t... I>(std::index_sequence<I...>) {
    bool ok = false;
    (void)((idx == I ? (ok = f(std::integral_constant<std::size_t, I>{}), true) : false) || ...);
    return ok;
  }(std::make_index_sequence<message_info<M>::n>{});
}
}  // namespace detail

/// A lazily decoded list: the validated element bytes, the element count, and the element wire
/// type. Iteration decodes each element in place; nothing is allocated. The bytes are a view into
/// the input buffer (same lifetime contract as nm::bytes).
template <class E>
class list {
 public:
  using value_type = E;
  constexpr list() = default;
  constexpr list(input region, std::uint32_t count, std::uint8_t elem_wire, std::uint8_t depth,
                 tagged_wire w = tagged_wire::thrift_compact)
      : region_(region), count_(count), elem_wire_(elem_wire), depth_(depth), wire_(w) {}

  /// A list to WRITE (see nanom/tagged_encode.hpp): a view of the caller's elements, which must
  /// outlive it. It iterates, indexes and copies exactly like a decoded list.
  static constexpr list of(std::span<const E> elems) {
    list l;
    l.src_ = elems.data();
    l.src_n_ = elems.size();
    l.src_mode_ = true;
    return l;
  }
  /// True for a list made with of() (elements in memory), false for one decoded from the wire.
  constexpr bool          is_source() const { return src_mode_; }
  constexpr std::span<const E> source() const { return std::span<const E>(src_, src_n_); }

  constexpr std::size_t   size()      const { return src_mode_ ? src_n_ : count_; }
  constexpr bool          empty()     const { return size() == 0; }
  constexpr input         region()    const { return region_; }
  constexpr std::uint8_t  elem_wire() const { return elem_wire_; }

  /// Visit every element in order: f(E) (or f(E) -> bool; returning false stops early).
  template <class F>
  constexpr expected<unit, error> for_each(F&& f) const;
  /// Decode element i (O(i): earlier elements are skipped, not decoded).
  constexpr expected<E, error> at(std::size_t i) const;
  /// Owning copy of every element.
  constexpr expected<std::vector<E>, error> to_vector() const {
    if (src_mode_) return std::vector<E>(src_, src_ + src_n_);
    std::vector<E> out;
    out.reserve(count_);
    auto st = for_each([&](E e) { out.push_back(std::move(e)); });
    if (!st) return unexpected<error>(st.error());
    return out;
  }

 private:
  input         region_{};
  std::uint32_t count_     = 0;
  std::uint8_t  elem_wire_ = 0;
  std::uint8_t  depth_     = 0;
  tagged_wire   wire_      = tagged_wire::thrift_compact;
  bool          src_mode_  = false;  ///< of(): elements in memory, not on the wire
  const E*      src_       = nullptr;
  std::size_t   src_n_     = 0;
};

/// A nested message decoded on demand: holds the struct's (structurally validated) bytes.
template <class M>
class lazy {
 public:
  using value_type = M;
  constexpr lazy() = default;
  constexpr lazy(input region, std::uint8_t depth, tagged_wire w = tagged_wire::thrift_compact)
      : region_(region), depth_(depth), wire_(w) {}
  /// A nested message to WRITE (see nanom/tagged_encode.hpp): a view of the caller's message,
  /// which must outlive it. decode() returns a copy of it.
  static constexpr lazy of(const M& m) {
    lazy l;
    l.src_ = &m;
    return l;
  }
  constexpr const M* source() const { return src_; }
  constexpr input region() const { return region_; }
  /// Neither decoded from the wire nor set with of().
  constexpr bool  empty()  const { return region_.empty() && src_ == nullptr; }
  /// Decode the full message now.
  constexpr expected<M, error> decode() const;

 private:
  input        region_{};
  std::uint8_t depth_ = 0;
  tagged_wire  wire_  = tagged_wire::thrift_compact;
  const M*     src_   = nullptr;  ///< of(): the message in memory
};

// ---------------------------------------------------------------------------
// 25. Thrift compact protocol — decode + encode
// ---------------------------------------------------------------------------
//
// Wire summary (Apache Thrift compact protocol spec):
//   field header : (delta << 4) | type when the id delta is 1..15, else type byte + zigzag-varint i16 id
//   bool field   : value IS the header type (1 = true, 2 = false); in a list it is one byte
//   i8           : one byte;  i16/i32/i64 : zigzag varint;  double : 8 bytes little-endian
//   binary/string: varint length + bytes
//   list/set     : (size << 4) | elem_type when size < 15, else 0xF0 | elem_type + varint size
//   map          : varint size, then (key_type << 4) | value_type when size > 0
//   struct       : fields until a STOP (0x00) byte

namespace thrift {
enum class ctype : std::uint8_t {
  stop = 0, bool_true = 1, bool_false = 2, i8 = 3, i16 = 4, i32 = 5, i64 = 6, dbl = 7,
  binary = 8, list = 9, set = 10, map = 11, strct = 12
};
}  // namespace thrift

namespace detail::tc {

using thrift::ctype;

template <class> inline constexpr bool always_false = false;

/// The compact wire type a member type is carried as.
template <class T>
consteval std::uint8_t type_of() {
  if constexpr (is_optional_t<T>::value)                return type_of<typename T::value_type>();
  else if constexpr (std::is_same_v<T, bool>)           return std::uint8_t(ctype::bool_true);
  else if constexpr (std::is_same_v<T, std::int8_t>)    return std::uint8_t(ctype::i8);
  else if constexpr (std::is_same_v<T, std::int16_t>)   return std::uint8_t(ctype::i16);
  else if constexpr (std::is_same_v<T, std::int32_t>)   return std::uint8_t(ctype::i32);
  else if constexpr (std::is_same_v<T, std::int64_t>)   return std::uint8_t(ctype::i64);
  else if constexpr (std::is_same_v<T, double>)         return std::uint8_t(ctype::dbl);
  else if constexpr (std::is_enum_v<T>) {
    static_assert(sizeof(T) == 4 && std::is_signed_v<std::underlying_type_t<T>>,
                  "nanom thrift: enums travel as i32 — give the enum an int32_t underlying type");
    return std::uint8_t(ctype::i32);
  }
  else if constexpr (std::is_same_v<T, std::string_view> || std::is_same_v<T, std::string> ||
                     std::is_same_v<T, bytes>)
    return std::uint8_t(ctype::binary);
  else if constexpr (is_vector_t<T>::value || is_list_t<T>::value) return std::uint8_t(ctype::list);
  else if constexpr (Message<T> || is_lazy_t<T>::value || std::is_same_v<T, empty_struct>)
    return std::uint8_t(ctype::strct);
  else static_assert(always_false<T>,
                     "nanom thrift: unsupported member type (Thrift has no unsigned integers or "
                     "float; use int8/16/32/64_t, double, bool, int32 enums, string_view/string/"
                     "bytes, nm::list/std::vector, nested messages, nm::lazy, nm::empty_struct)");
}

/// Does a wire type satisfy the member's expected type? (bool: 1 or 2; list members take sets too)
constexpr bool wire_ok(std::uint8_t expected, std::uint8_t wire) {
  if (expected == std::uint8_t(ctype::bool_true))
    return wire == std::uint8_t(ctype::bool_true) || wire == std::uint8_t(ctype::bool_false);
  if (expected == std::uint8_t(ctype::list))
    return wire == std::uint8_t(ctype::list) || wire == std::uint8_t(ctype::set);
  return wire == expected;
}

/// Smallest encoding of one element of a wire type (drives the hostile-count check).
constexpr std::size_t min_elem_bytes(std::uint8_t t) {
  return t == std::uint8_t(ctype::dbl) ? 8 : 1;
}

// ---- decoder ------------------------------------------------------------------------------------
//
// The hot loops run on raw [p, e) byte pointers with ONE fault slot per decode (ctx), instead of
// threading an expected<done<T>, error> through every byte: a Thrift footer is millions of tiny
// values, and the per-value result plumbing dominated the cost. Nothing here is less checked —
// every read is bounds-checked against e, every count and length against the bytes left — the
// error is just built once, at the API boundary (ctx::to_error), from the recorded fault.

enum class fault : std::uint8_t {
  none, truncated, bad_varint, out_of_range, bad_type, type_mismatch, too_deep, bad_count,
  bad_bool, bad_id, missing_required
};

struct ctx {
  input            origin;            ///< the input the decode started from (base, arena, live)
  const std::byte* at    = nullptr;   ///< where the first fault happened
  fault            f     = fault::none;
  std::uint32_t    need  = 0;         ///< for truncated: bytes known to be missing (0 = unknown)
  const char*      where = nullptr;   ///< message name for missing_required

  constexpr bool fail(fault k, const std::byte* p, std::size_t needed = 0) {
    if (f == fault::none) {
      f = k;
      at = p;
      need = std::uint32_t(std::min<std::size_t>(needed, max_incomplete_needed));
    }
    return false;
  }
  constexpr error to_error() const {
    error e;
    e.offset = std::uint32_t(at && origin.base() ? std::size_t(at - origin.base()) : origin.offset());
    switch (f) {
      case fault::truncated:
        e.kind = origin.live() ? errk::incomplete : errk::err;
        e.expected = "more input";
        e.needed = need;
        break;
      case fault::bad_varint:       e.expected = "varint fitting the target width"; break;
      case fault::out_of_range:     e.expected = "integer within the member's range"; break;
      case fault::bad_type:         e.expected = "a valid thrift compact type"; break;
      case fault::type_mismatch:    e.expected = "thrift wire type matching the member's type"; break;
      case fault::too_deep:         e.expected = "thrift nesting within the depth limit"; break;
      case fault::bad_count:        e.expected = "thrift list/map count that fits the remaining bytes"; break;
      case fault::bad_bool:         e.expected = "thrift bool element (0, 1 or 2)"; break;
      case fault::bad_id:           e.expected = "thrift field id within i16"; break;
      case fault::missing_required: e.expected = "every required thrift field"; break;
      case fault::none:             e.expected = "(no fault)"; break;
    }
    if (f == fault::missing_required && where) e.push_context(where, e.offset);
    return e;
  }
};

using ptr = const std::byte*;

constexpr std::uint8_t u8at(ptr p) { return std::uint8_t(*p); }

/// ULEB128 into u64. Fast path: with ≥ 10 bytes left no per-byte bounds check is needed.
constexpr bool varint(ctx& c, ptr& p, ptr e, std::uint64_t& v) {
  const ptr s = p;
  if (e - p >= 10) {
    std::uint64_t b = u8at(p);
    if (b < 0x80) { v = b; p += 1; return true; }
    std::uint64_t r = b & 0x7f;
    for (int i = 1; i < 10; ++i) {
      b = u8at(p + i);
      r |= (b & 0x7f) << (7 * i);
      if (b < 0x80) {
        if (i == 9 && b > 1) return c.fail(fault::bad_varint, s);
        v = r;
        p += i + 1;
        return true;
      }
    }
    return c.fail(fault::bad_varint, s);
  }
  std::uint64_t r = 0;
  for (int i = 0; i < 10; ++i) {
    if (p + i >= e) return c.fail(fault::truncated, e, 1);
    const std::uint64_t b = u8at(p + i);
    r |= (b & 0x7f) << (7 * i);
    if (b < 0x80) {
      if (i == 9 && b > 1) return c.fail(fault::bad_varint, s);
      v = r;
      p += i + 1;
      return true;
    }
  }
  return c.fail(fault::bad_varint, s);
}

/// Step over one ULEB128 value without assembling it (same validity rules as varint()).
constexpr bool skip_varint(ctx& c, ptr& p, ptr e) {
  const ptr s = p;
  const ptr lim = e - p >= 10 ? p + 10 : e;
  for (ptr q = p; q < lim; ++q) {
    if (u8at(q) < 0x80) {
      if (q - s == 9 && u8at(q) > 1) return c.fail(fault::bad_varint, s);
      p = q + 1;
      return true;
    }
  }
  return lim == e && e - s < 10 ? c.fail(fault::truncated, e, 1) : c.fail(fault::bad_varint, s);
}

constexpr bool varint32(ctx& c, ptr& p, ptr e, std::uint32_t& v) {
  const ptr s = p;
  std::uint64_t w = 0;
  if (!varint(c, p, e, w)) return false;
  if (w > 0xffffffffu) return c.fail(fault::bad_varint, s);
  v = std::uint32_t(w);
  return true;
}

template <std::signed_integral S>
constexpr bool zigzag(ctx& c, ptr& p, ptr e, S& v) {
  const ptr s = p;
  std::uint64_t w = 0;
  if (!varint(c, p, e, w)) return false;
  const std::int64_t d = zigzag_decode(w);
  if (d < std::numeric_limits<S>::min() || d > std::numeric_limits<S>::max())
    return c.fail(fault::out_of_range, s);
  v = S(d);
  return true;
}

struct list_header { std::uint32_t count; std::uint8_t elem; };
constexpr bool read_list_header(ctx& c, ptr& p, ptr e, list_header& h) {
  const ptr s = p;
  if (p >= e) return c.fail(fault::truncated, p, 1);
  const std::uint8_t b = u8at(p++);
  h.elem = b & 0x0f;
  h.count = b >> 4;
  if (h.count == 15 && !varint32(c, p, e, h.count)) return false;
  if (h.count > std::size_t(e - p) / min_elem_bytes(h.elem)) return c.fail(fault::bad_count, s);
  return true;
}

constexpr bool skip(ctx& c, ptr& p, ptr e, std::uint8_t type, bool in_container, int depth);
constexpr bool skip_struct(ctx& c, ptr& p, ptr e, int depth);

/// Skip the elements of a list whose header was just read.
constexpr bool skip_elems(ctx& c, ptr& p, ptr e, list_header h, int depth) {
  switch (ctype(h.elem)) {  // fixed-size / scalar elements: no per-element recursion
    case ctype::bool_true: case ctype::bool_false: case ctype::i8:
      p += h.count;  // read_list_header proved count <= bytes left
      return true;
    case ctype::dbl:
      p += std::size_t(h.count) * 8;  // ... and count * 8 <= bytes left for doubles
      return true;
    case ctype::i16: case ctype::i32: case ctype::i64:
      for (std::uint32_t i = 0; i < h.count; ++i)
        if (!skip_varint(c, p, e)) return false;
      return true;
    default:
      for (std::uint32_t i = 0; i < h.count; ++i)
        if (!skip(c, p, e, h.elem, true, depth + 1)) return false;
      return true;
  }
}

constexpr bool skip_struct(ctx& c, ptr& p, ptr e, int depth) {
  if (depth > max_tagged_depth) return c.fail(fault::too_deep, p);
  for (;;) {
    if (p >= e) return c.fail(fault::truncated, p, 1);
    const std::uint8_t h = u8at(p++);
    if (h == 0) return true;
    if ((h >> 4) == 0 && !skip_varint(c, p, e)) return false;  // long-form id: parse, ignore
    // scalars inline (the common case); containers and structs recurse
    switch (ctype(h & 0x0f)) {
      case ctype::bool_true: case ctype::bool_false:
        continue;
      case ctype::i8:
        if (p >= e) return c.fail(fault::truncated, p, 1);
        ++p;
        continue;
      case ctype::i16: case ctype::i32: case ctype::i64:
        if (!skip_varint(c, p, e)) return false;
        continue;
      case ctype::binary: {
        std::uint32_t n = 0;
        if (!varint32(c, p, e, n)) return false;
        if (std::size_t(e - p) < n) return c.fail(fault::truncated, e, n - std::size_t(e - p));
        p += n;
        continue;
      }
      default:
        if (!skip(c, p, e, h & 0x0f, false, depth)) return false;
    }
  }
}

/// Structurally skip one value. `in_container`: a bool inside a list/set/map is one byte; a bool
/// FIELD carries its value in the header and occupies nothing here.
constexpr bool skip(ctx& c, ptr& p, ptr e, std::uint8_t type, bool in_container, int depth) {
  switch (ctype(type)) {
    case ctype::bool_true:
    case ctype::bool_false:
      if (!in_container) return true;
      [[fallthrough]];
    case ctype::i8:
      if (p >= e) return c.fail(fault::truncated, p, 1);
      ++p;
      return true;
    case ctype::i16: case ctype::i32: case ctype::i64:
      return skip_varint(c, p, e);
    case ctype::dbl:
      if (e - p < 8) return c.fail(fault::truncated, e, std::size_t(8 - (e - p)));
      p += 8;
      return true;
    case ctype::binary: {
      std::uint32_t n = 0;
      if (!varint32(c, p, e, n)) return false;
      if (std::size_t(e - p) < n) return c.fail(fault::truncated, e, n - std::size_t(e - p));
      p += n;
      return true;
    }
    case ctype::list: case ctype::set: {
      if (depth > max_tagged_depth) return c.fail(fault::too_deep, p);
      list_header h{};
      return read_list_header(c, p, e, h) && skip_elems(c, p, e, h, depth);
    }
    case ctype::map: {
      if (depth > max_tagged_depth) return c.fail(fault::too_deep, p);
      const ptr s = p;
      std::uint32_t n = 0;
      if (!varint32(c, p, e, n)) return false;
      if (n == 0) return true;
      if (p >= e) return c.fail(fault::truncated, p, 1);
      const std::uint8_t kv = u8at(p++);
      const std::uint8_t kt = kv >> 4, vt = kv & 0x0f;
      if (n > std::size_t(e - p) / (min_elem_bytes(kt) + min_elem_bytes(vt)))
        return c.fail(fault::bad_count, s);
      for (std::uint32_t i = 0; i < n; ++i)
        if (!skip(c, p, e, kt, true, depth + 1) || !skip(c, p, e, vt, true, depth + 1)) return false;
      return true;
    }
    case ctype::strct:
      return skip_struct(c, p, e, depth + 1);
    case ctype::stop:
      break;
  }
  return c.fail(fault::bad_type, p);
}

template <Message M>
constexpr bool read_struct(ctx& c, ptr& p, ptr e, int depth, M& m);

/// Decode one value of member type T whose wire type was already checked against type_of<T>.
template <class T>
constexpr bool read_value(ctx& c, ptr& p, ptr e, int depth, T& out) {
  if constexpr (std::is_same_v<T, bool>) {  // container element; bool fields are handled inline
    if (p >= e) return c.fail(fault::truncated, p, 1);
    const std::uint8_t b = u8at(p);
    if (b > 2) return c.fail(fault::bad_bool, p);
    ++p;
    out = b == 1;
    return true;
  } else if constexpr (std::is_same_v<T, std::int8_t>) {
    if (p >= e) return c.fail(fault::truncated, p, 1);
    out = std::bit_cast<std::int8_t>(u8at(p++));
    return true;
  } else if constexpr (std::is_same_v<T, std::int16_t> || std::is_same_v<T, std::int32_t> ||
                       std::is_same_v<T, std::int64_t>) {
    return zigzag(c, p, e, out);
  } else if constexpr (std::is_same_v<T, double>) {
    if (e - p < 8) return c.fail(fault::truncated, e, std::size_t(8 - (e - p)));
    std::uint64_t u = 0;
    for (int i = 0; i < 8; ++i) u |= std::uint64_t(u8at(p + i)) << (8 * i);
    p += 8;
    out = std::bit_cast<double>(u);
    return true;
  } else if constexpr (std::is_enum_v<T>) {
    std::int32_t v = 0;
    if (!zigzag(c, p, e, v)) return false;
    out = T(v);
    return true;
  } else if constexpr (std::is_same_v<T, std::string_view> || std::is_same_v<T, std::string> ||
                       std::is_same_v<T, bytes>) {
    std::uint32_t n = 0;
    if (!varint32(c, p, e, n)) return false;
    if (std::size_t(e - p) < n) return c.fail(fault::truncated, e, n - std::size_t(e - p));
    const bytes b = c.origin.attested_span(p, n);
    p += n;
    if constexpr (std::is_same_v<T, bytes>) out = b;
    else out = T(as_str(b));
    return true;
  } else if constexpr (is_vector_t<T>::value) {
    using E = typename T::value_type;
    const ptr s = p;
    list_header h{};
    if (!read_list_header(c, p, e, h)) return false;
    if (h.count && !wire_ok(type_of<E>(), h.elem)) return c.fail(fault::type_mismatch, s);
    if (depth > max_tagged_depth) return c.fail(fault::too_deep, s);
    out.clear();
    out.reserve(h.count);  // bounded: read_list_header checked count against the bytes left
    for (std::uint32_t i = 0; i < h.count; ++i) {
      E v{};
      if (!read_value<E>(c, p, e, depth + 1, v)) return false;
      out.push_back(std::move(v));
    }
    return true;
  } else if constexpr (is_list_t<T>::value) {
    using E = typename T::value_type;
    const ptr s = p;
    list_header h{};
    if (!read_list_header(c, p, e, h)) return false;
    if (h.count && !wire_ok(type_of<E>(), h.elem)) return c.fail(fault::type_mismatch, s);
    if (depth > max_tagged_depth) return c.fail(fault::too_deep, s);
    const ptr body = p;
    // structural validation finds the end (Thrift lists carry no byte length); the elements are
    // decoded later, on iteration
    if (!skip_elems(c, p, e, h, depth)) return false;
    out = T(c.origin.with_range(body, p), h.count, h.elem, std::uint8_t(depth + 1));
    return true;
  } else if constexpr (is_lazy_t<T>::value) {
    const ptr s = p;
    if (!skip_struct(c, p, e, depth + 1)) return false;
    out = T(c.origin.with_range(s, p), std::uint8_t(depth + 1));
    return true;
  } else if constexpr (std::is_same_v<T, empty_struct>) {
    return skip_struct(c, p, e, depth + 1);
  } else if constexpr (Message<T>) {
    return read_struct<T>(c, p, e, depth + 1, out);
  } else {
    static_assert(always_false<T>, "nanom thrift: unsupported member type");
  }
}

template <Message M>
constexpr bool read_struct(ctx& c, ptr& p, ptr e, int depth, M& m) {
  using info = message_info<M>;
  static_assert(!info::has_unknown, "nanom thrift: pb_unknown is protobuf-only");
  if (depth > max_tagged_depth) return c.fail(fault::too_deep, p);
  const ptr start = p;
  std::uint64_t seen = 0;
  std::int32_t last = 0;
  for (;;) {
    if (p >= e) return c.fail(fault::truncated, p, 1);
    const ptr hp = p;
    const std::uint8_t hb = u8at(p++);
    if (hb == 0) break;  // STOP
    const std::uint8_t type = hb & 0x0f, delta = hb >> 4;
    if (delta == 0) {
      std::int16_t id = 0;
      if (!zigzag(c, p, e, id)) return false;
      last = id;
    } else {
      last += delta;
      if (last > 32767) return c.fail(fault::bad_id, hp);
    }
    const std::uint8_t slot = info::slot_of(last);
    if (slot == info::no_slot) {  // unknown field: skip, stay forward compatible
      if (!skip(c, p, e, type, false, depth)) return false;
      continue;
    }
    bool matched = true;
    const bool ok = with_field_index<M>(slot, [&]<std::size_t I>(std::integral_constant<std::size_t, I>) {
      using F = field_at_t<M, I>;
      using V = typename F::value_type;
      using T = unwrap_optional_t<V>;
      constexpr auto mp = std::tuple_element_t<I, fields_tuple_t<M>>::mem_ptr;
      if (!wire_ok(type_of<T>(), type)) {  // Thrift semantics: skip, never reinterpret
        matched = false;
        return skip(c, p, e, type, false, depth);
      }
      if constexpr (std::is_same_v<T, bool>) {  // bool field: the value is the header type
        (m.*mp).v = V(type == std::uint8_t(ctype::bool_true));
        return true;
      } else if constexpr (is_optional_t<V>::value) {
        auto& slot_v = (m.*mp).v;
        if (!slot_v) slot_v.emplace();
        return read_value<T>(c, p, e, depth, *slot_v);
      } else {
        return read_value<T>(c, p, e, depth, (m.*mp).v);
      }
    });
    if (!ok) return false;
    if (matched) seen |= std::uint64_t(1) << slot;
  }
  if ((seen & info::required_mask) != info::required_mask) {
    c.where = describe<M>::name();
    return c.fail(fault::missing_required, start);
  }
  return true;
}

}  // namespace detail::tc

/// thrift_compact<M>() — parser: one Thrift compact struct into the message M.
template <Message M>
constexpr auto thrift_compact() {
  return [](input in) -> result<M> {
    detail::tc::ctx c{in};
    detail::tc::ptr p = in.first;
    M m{};
    if (!detail::tc::read_struct<M>(c, p, in.last, 0, m)) return unexp(c.to_error());
    return done{std::move(m), in.advance(std::size_t(p - in.first))};
  };
}

/// Skip one Thrift compact struct without decoding it (validates structure and limits).
inline constexpr auto thrift_compact_skip = [](input in) -> result<unit> {
  detail::tc::ctx c{in};
  detail::tc::ptr p = in.first;
  if (!detail::tc::skip_struct(c, p, in.last, 0)) return unexp(c.to_error());
  return done{unit{}, in.advance(std::size_t(p - in.first))};
};

// ---- list / lazy out-of-line members (need the codec) ------------------------------------------

template <class E>
template <class F>
constexpr expected<unit, error> list<E>::for_each(F&& f) const {
  if (src_mode_) {
    for (std::size_t i = 0; i < src_n_; ++i) {
      if constexpr (std::is_same_v<std::invoke_result_t<F&, E>, bool>) {
        if (!f(E(src_[i]))) break;
      } else {
        f(E(src_[i]));
      }
    }
    return unit{};
  }
  detail::tc::ctx c{region_};
  detail::tc::ptr p = region_.first;
  for (std::uint32_t i = 0; i < count_; ++i) {
    E v{};
    if (!detail::tc::read_value<E>(c, p, region_.last, depth_, v)) return unexpected<error>(c.to_error());
    if constexpr (std::is_same_v<std::invoke_result_t<F&, E>, bool>) {
      if (!f(std::move(v))) break;
    } else {
      f(std::move(v));
    }
  }
  return unit{};
}

template <class E>
constexpr expected<E, error> list<E>::at(std::size_t i) const {
  if (src_mode_) {
    if (i >= src_n_) return unexpected<error>(make_err(region_, "list index in range").error());
    return src_[i];
  }
  detail::tc::ctx c{region_};
  if (i >= count_) {
    error e = make_err(region_, "list index in range").error();
    return unexpected<error>(e);
  }
  detail::tc::ptr p = region_.first;
  for (std::size_t k = 0; k < i; ++k)
    if (!detail::tc::skip(c, p, region_.last, elem_wire_, true, depth_)) return unexpected<error>(c.to_error());
  E v{};
  if (!detail::tc::read_value<E>(c, p, region_.last, depth_, v)) return unexpected<error>(c.to_error());
  return v;
}

template <class M>
constexpr expected<M, error> lazy<M>::decode() const {
  if (src_) return *src_;
  detail::tc::ctx c{region_};
  detail::tc::ptr p = region_.first;
  M m{};
  if (!detail::tc::read_struct<M>(c, p, region_.last, depth_, m)) return unexpected<error>(c.to_error());
  return m;
}

}  // namespace nanom

// nanom/dyn.hpp — parsers composed at RUN TIME (layout read from a spec, a schema,
// a config file, …): a cheap type-erased parser handle plus combinators over
// runtime-length collections of parsers.
//
//   nm::dyn<T>                         type-erased (input) -> result<T>; any parser converts to it
//   nm::alt(range)                     first success over a runtime list (nom 8's alt([..]))
//   nm::seq(range) / nm::seq_fold(..)  every parser of a runtime list, in order
//   nm::length_fold(np, p, init, f)    count prefix, then that many p, folded (no vector)
//   nm::dispatch(key, arms[, other])   parse a key, jump to its arm (tag -> parser table)
//   nm::recursive<T>(build)            tie a recursive runtime grammar without leaking a cycle
//
// Everything here composes with the static combinators of nom.hpp in both
// directions: a dyn<T> is a Parser, and every Parser converts to a dyn<T>.
//
// Design (see docs/RUNTIME_COMPOSE.md for the measurements behind it):
//  * dyn<T> is two words: a function pointer and a pointer to an immutable,
//    heap-allocated node holding the concrete parser. Copies bump a NON-atomic
//    intrusive refcount (like Rust's Rc<dyn Fn>); calling never touches it.
//    Stateless parsers (nm::u8, nm::be_u16, captureless lambdas …) need no node.
//  * Calling is ONE indirect call through a thin convention,
//        bool fn(const void* node, input& in, T* out, error* err)
//    that writes the value / the error into caller-provided storage. A dyn
//    calling a dyn (the runtime combinators below calling their children)
//    never materializes an nm::result; only the outermost operator() does.
//  * The runtime combinators return small static parser objects that share
//    their (immutable) child list through the same refcount, so they are cheap
//    to copy, inline into static code, and convert to dyn<T> with no extra hop.
//
// Lifetime and threading rules:
//  * A dyn<T> owns (shares) its node; the node owns the parser by value.
//    Building a tree and returning the root keeps every node alive; there is no
//    separate arena or grammar object to keep around.
//  * Refcounts are not atomic: copying / destroying handles that share nodes
//    must not race (build a grammar on one thread). CALLING is const and
//    refcount-free: one grammar may be used concurrently from many threads,
//    provided the leaf parsers themselves are stateless (all of nanom's are).
//  * Values a parser returns may view the input (nm::bytes, string_view) as
//    usual; the grammar's lifetime is unrelated to the data's.
//  * nm::recursive: the `self` handle given to the builder does not own the
//    grammar (that would be a refcount cycle); it is valid while the dyn
//    returned by recursive() (or any copy of it) is alive.
//
// SPDX-License-Identifier: Apache-2.0

// The thin entry points are tiny forwarding shims; make sure GCC inlines the
// concrete parser into them (it otherwise sometimes keeps a call per layer).
#if defined(__GNUC__) || defined(__clang__)
# define NANOM_DYN_INLINE [[gnu::always_inline]] inline
#else
# define NANOM_DYN_INLINE inline
#endif

namespace nanom {

template <class T> class dyn;

namespace detail {

// ---------------------------------------------------------------------------
// shared immutable nodes: a header + payload, non-atomic intrusive refcount
// ---------------------------------------------------------------------------
struct dyn_node {
  std::size_t refs = 1;
  void (*destroy)(dyn_node*) noexcept = nullptr;
};
template <class X>
struct dyn_box final : dyn_node {
  X value;
  template <class... A>
  explicit dyn_box(A&&... a) : value(std::forward<A>(a)...) {
    destroy = [](dyn_node* n) noexcept { delete static_cast<dyn_box*>(n); };
  }
};

/// Owning handle to a dyn_node (Rc-like; not thread-safe to copy concurrently).
class node_ref {
  dyn_node* n_ = nullptr;
 public:
  node_ref() = default;
  explicit node_ref(dyn_node* n) noexcept : n_(n) {}
  node_ref(const node_ref& o) noexcept : n_(o.n_) { if (n_) ++n_->refs; }
  node_ref(node_ref&& o) noexcept : n_(std::exchange(o.n_, nullptr)) {}
  node_ref& operator=(node_ref o) noexcept { std::swap(n_, o.n_); return *this; }
  ~node_ref() { if (n_ && --n_->refs == 0) n_->destroy(n_); }
  dyn_node* get() const noexcept { return n_; }
  std::size_t use_count() const noexcept { return n_ ? n_->refs : 0; }
};

/// Typed shared pointer to an immutable payload X (the runtime combinators'
/// child lists / dispatch tables). Copying is one non-atomic increment.
template <class X>
class shared {
  node_ref ref_;
 public:
  shared() = default;
  template <class... A>
  static shared make(A&&... a) {
    shared s;
    s.ref_ = node_ref(new dyn_box<X>(std::forward<A>(a)...));
    return s;
  }
  const X& operator*() const noexcept { return static_cast<const dyn_box<X>*>(ref_.get())->value; }
  const X* operator->() const noexcept { return &**this; }
  std::size_t use_count() const noexcept { return ref_.use_count(); }
};

// ---------------------------------------------------------------------------
// uninitialized storage for the thin calling convention
// ---------------------------------------------------------------------------
template <class T>
union slot {
  T v;
  slot() noexcept {}
  ~slot() requires std::is_trivially_destructible_v<T> = default;
  ~slot() {}
  void destroy() noexcept { if constexpr (!std::is_trivially_destructible_v<T>) v.~T(); }
};

/// Has a native thin entry point producing exactly T.
template <class P, class T>
concept thin_parser = requires(const P& p, input& in, T* out, error* err) {
  { p.parse_into(in, out, err) } -> std::same_as<bool>;
};

/// Run any parser in the thin convention: on success construct *out and
/// advance `in`; on failure construct *err (`in` is then unspecified).
template <class T, class P>
NANOM_DYN_INLINE bool call_into(const P& p, input& in, T* out, error* err) {
  if constexpr (thin_parser<P, T>) {
    return p.parse_into(in, out, err);
  } else {
    auto r = p(in);
    if (!r) { std::construct_at(err, r.error()); return false; }
    std::construct_at(out, std::move(r->value));
    in = r->rest;
    return true;
  }
}

/// Build a result<T> from a thin entry point (the Parser-concept face of the
/// static combinator objects below and of dyn<T>).
template <class T, class F>
inline result<T> as_result(input in, F&& thin) {
  slot<T> v;
  slot<error> e;
  if (thin(in, &v.v, &e.v)) {
    result<T> r{done<T>{std::move(v.v), in}};
    v.destroy();
    return r;
  }
  return unexp(e.v);
}

/// Conversion into T that never narrows an arithmetic value silently.
template <class V, class T>
concept lossless_to = std::convertible_to<V, T> &&
    (!(std::is_arithmetic_v<std::remove_cvref_t<V>> && std::is_arithmetic_v<T>) ||
     requires(V&& v) { T{std::forward<V>(v)}; });

inline unexpected<error> no_alternatives(input in) { return make_err(in, "one of the alternatives"); }

}  // namespace detail

// ===========================================================================
// dyn<T> — type-erased parser handle
// ===========================================================================

/// A type-erased parser `(input) -> result<T>`: nanom's Rc<dyn Fn>. Two words,
/// cheap non-atomic copies, one indirect call per invocation. Any parser whose
/// value converts losslessly to T converts implicitly:
///
///     nm::dyn<std::uint64_t> p = nm::be_u16;                       // no allocation
///     nm::dyn<std::uint64_t> q = nm::map(nm::u8, [](auto b) { return b * 2u; });
///
/// A default-constructed dyn is empty; calling it fails with a recoverable error.
template <class T>
class dyn {
 public:
  using value_type = T;
  /// The thin calling convention (see the header comment): construct *out and
  /// advance `in` on success; construct *err on failure (`in` unspecified).
  using thin_fn = bool (*)(const void* self, input& in, T* out, error* err);

  dyn() = default;

  template <Parser P>
    requires(!std::same_as<std::remove_cvref_t<P>, dyn> &&
             detail::lossless_to<parsed_t<P>, T>)
  dyn(P p) {  // NOLINT(google-explicit-constructor): implicit by design
    if constexpr (std::is_empty_v<P> && std::is_default_constructible_v<P>) {
      fn_ = [](const void*, input& in, T* out, error* err) {
        const P stateless{};
        return detail::call_into<T>(stateless, in, out, err);
      };
    } else {
      node_ = detail::node_ref(new detail::dyn_box<P>(std::move(p)));
      fn_ = [](const void* node, input& in, T* out, error* err) {
        const auto& box = *static_cast<const detail::dyn_box<P>*>(static_cast<const detail::dyn_node*>(node));
        return detail::call_into<T>(box.value, in, out, err);
      };
    }
  }

  /// Parser-concept entry point.
  result<T> operator()(input in) const {
    return detail::as_result<T>(in, [this](input& i, T* o, error* e) { return fn_(node_.get(), i, o, e); });
  }
  /// Thin entry point for combinator authors: on success constructs *out (raw
  /// storage) and advances `in`; on failure constructs *err.
  bool parse_into(input& in, T* out, error* err) const { return fn_(node_.get(), in, out, err); }

  /// False for a default-constructed handle.
  explicit operator bool() const noexcept { return fn_ != &empty_fn; }
  /// Number of handles sharing this node (0 for stateless parsers / empty).
  std::size_t use_count() const noexcept { return node_.use_count(); }

 private:
  static bool empty_fn(const void*, input& in, T*, error* err) {
    std::construct_at(err, make_err(in, "a parser (empty nm::dyn called)").error());
    return false;
  }
  thin_fn fn_ = &empty_fn;
  detail::node_ref node_;
};

/// Alias spelled like the rest of the vocabulary.
template <class T> using dyn_parser = dyn<T>;

// ===========================================================================
// runtime-length combinators
// ===========================================================================

namespace detail {

template <class R>
using range_parser_t = std::remove_cvref_t<std::ranges::range_value_t<R>>;

template <class R>
concept parser_range = std::ranges::input_range<R> && Parser<range_parser_t<R>>;

template <class R>
auto to_shared_vector(R&& r) {
  using P = range_parser_t<R>;
  std::vector<P> v;
  if constexpr (std::ranges::sized_range<R>) v.reserve(std::ranges::size(r));
  for (auto&& p : r) v.emplace_back(std::forward<decltype(p)>(p));
  return shared<const std::vector<P>>::make(std::move(v));
}

/// Static parser objects below derive from this to expose the Parser face.
template <class Self, class T>
struct thin_base {
  using value_type = T;
  result<T> operator()(input in) const {
    return as_result<T>(in, [this](input& i, T* o, error* e) {
      return static_cast<const Self*>(this)->parse_into(i, o, e);
    });
  }
};

template <class P>
struct alt_range final : thin_base<alt_range<P>, parsed_t<P>> {
  using V = parsed_t<P>;
  shared<const std::vector<P>> kids;
  bool parse_into(input& in, V* out, error* err) const {
    bool have = false;
    slot<error> tmp;
    for (const P& k : *kids) {
      input cur = in;
      error* e = have ? &tmp.v : err;
      if (call_into<V>(k, cur, out, e)) { in = cur; return true; }
      if (e->kind != errk::err) {  // Failure / Incomplete: stop, propagate
        if (have) *err = *e;
        return false;
      }
      if (have && tmp.v.offset > err->offset) *err = tmp.v;  // keep the furthest error
      have = true;
    }
    if (!have) { std::construct_at(err, no_alternatives(in).error()); return false; }
    if (err->expected[0] == '\0') err->expected = "one of the alternatives";
    return false;
  }
};

template <class P, class Init, class F>
struct seq_fold_range final
    : thin_base<seq_fold_range<P, Init, F>, std::decay_t<std::invoke_result_t<const Init&>>> {
  using V = parsed_t<P>;
  using Acc = std::decay_t<std::invoke_result_t<const Init&>>;
  shared<const std::vector<P>> kids;
  Init init;
  F f;
  bool parse_into(input& in, Acc* out, error* err) const {
    Acc acc = init();
    for (const P& k : *kids) {
      slot<V> v;
      if (!call_into<V>(k, in, &v.v, err)) return false;
      detail::apply_fold(f, acc, std::move(v.v));
      v.destroy();
    }
    std::construct_at(out, std::move(acc));
    return true;
  }
};

template <class Init, bool = std::invocable<const Init&, std::size_t>>
struct init_result { using type = std::decay_t<std::invoke_result_t<const Init&, std::size_t>>; };
template <class Init>
struct init_result<Init, false> { using type = std::decay_t<std::invoke_result_t<const Init&>>; };

template <class N, class P, class Init, class F>
struct length_fold_parser final
    : thin_base<length_fold_parser<N, P, Init, F>, typename init_result<Init>::type> {
  using V = parsed_t<P>;
  using Acc = typename init_result<Init>::type;
  N np;
  P p;
  Init init;
  F f;
  bool parse_into(input& in, Acc* out, error* err) const {
    using C = parsed_t<N>;
    slot<C> c;
    if (!call_into<C>(np, in, &c.v, err)) return false;
    const auto n = static_cast<std::size_t>(c.v);
    c.destroy();
    Acc acc = [&] {
      if constexpr (std::invocable<const Init&, std::size_t>) return init(n);
      else return init();
    }();
    for (std::size_t i = 0; i < n; ++i) {
      slot<V> v;
      const std::byte* before = in.first;
      if (!call_into<V>(p, in, &v.v, err)) return false;
      if (in.first == before) {  // nom's infinite-loop guard; also stops a hostile 2^64 count
        v.destroy();
        std::construct_at(err, make_err(in, "length_fold: element parser must consume input").error());
        return false;
      }
      detail::apply_fold(f, acc, std::move(v.v));
      v.destroy();
    }
    std::construct_at(out, std::move(acc));
    return true;
  }
};

template <class K>
inline constexpr bool byte_key = sizeof(K) == 1 &&
    (std::is_integral_v<K> || std::is_enum_v<K>);

template <class K>
constexpr std::size_t byte_index(K k) noexcept {
  if constexpr (std::is_enum_v<K>) return static_cast<unsigned char>(static_cast<std::underlying_type_t<K>>(k));
  else return static_cast<unsigned char>(k);
}

/// Lookup table built once from the arms: a 256-slot array for 1-byte keys, a
/// dense offset vector for integral keys spanning <= 4096 values, else a
/// sorted vector (binary search). First arm wins on duplicate keys.
template <class KV, class KK, class T>
struct dispatch_table {
  using arm = std::pair<KK, dyn<T>>;
  static constexpr bool byte_keyed = byte_key<KV>;
  std::conditional_t<byte_keyed, std::array<dyn<T>, 256>, std::array<dyn<T>, 0>> byte_tab{};
  std::vector<dyn<T>> dense;  // integral keys: dense[k - lo]
  long long lo = 0;
  std::vector<arm> sorted;    // everything else
  dyn<T> otherwise;
  bool use_dense = false;

  dispatch_table(std::vector<arm> arms, dyn<T> other) : otherwise(std::move(other)) {
    if constexpr (byte_keyed) {
      for (auto& [k, p] : arms) {
        auto& s = byte_tab[byte_index(KV(k))];
        if (!s) s = std::move(p);
      }
      if (otherwise)
        for (auto& s : byte_tab) if (!s) s = otherwise;
    } else {
      if constexpr (std::is_integral_v<KV> && std::is_integral_v<KK>) {
        if (!arms.empty()) {
          auto [mn, mx] = std::ranges::minmax(arms, {}, [](const arm& a) { return static_cast<long long>(a.first); });
          const auto lo_k = static_cast<long long>(mn.first), hi_k = static_cast<long long>(mx.first);
          if (static_cast<unsigned long long>(hi_k - lo_k) < 4096) {
            use_dense = true;
            lo = lo_k;
            dense.resize(static_cast<std::size_t>(hi_k - lo_k) + 1);
            for (auto& [k, p] : arms) {
              auto& s = dense[static_cast<std::size_t>(static_cast<long long>(k) - lo)];
              if (!s) s = std::move(p);
            }
            if (otherwise)
              for (auto& s : dense) if (!s) s = otherwise;
            return;
          }
        }
      }
      std::ranges::stable_sort(arms, [](const arm& a, const arm& b) { return a.first < b.first; });
      auto dup = std::ranges::unique(arms, [](const arm& a, const arm& b) { return !(a.first < b.first) && !(b.first < a.first); });
      arms.erase(dup.begin(), dup.end());
      sorted = std::move(arms);
    }
  }

  const dyn<T>* find(const KV& k) const {
    if constexpr (byte_keyed) {
      return &byte_tab[byte_index(k)];
    } else {
      if constexpr (std::is_integral_v<KV> && std::is_integral_v<KK>) {
        if (use_dense) {
          const auto i = static_cast<unsigned long long>(static_cast<long long>(k) - lo);
          return i < dense.size() ? &dense[static_cast<std::size_t>(i)] : &otherwise;
        }
      }
      auto it = std::ranges::lower_bound(sorted, k, [](const auto& a, const auto& b) { return a < b; },
                                         &arm::first);
      if (it != sorted.end() && !(k < it->first)) return &it->second;
      return &otherwise;
    }
  }
};

template <class K, class KK, class T>
struct dispatch_parser final : thin_base<dispatch_parser<K, KK, T>, T> {
  using KV = parsed_t<K>;
  K key;
  shared<const dispatch_table<KV, KK, T>> table;
  bool parse_into(input& in, T* out, error* err) const {
    const input at = in;
    slot<KV> k;
    if (!call_into<KV>(key, in, &k.v, err)) return false;
    const dyn<T>* arm = table->find(k.v);
    k.destroy();
    if (!*arm) {
      std::construct_at(err, make_err(at, "a known dispatch key").error());
      return false;
    }
    return arm->parse_into(in, out, err);
  }
};

template <class T>
struct recursive_cell { dyn<T> body; };

template <class T>
struct recursive_ref {  // non-owning: points into a recursive_cell kept alive by the root
  const dyn<T>* target;
  bool parse_into(input& in, T* out, error* err) const { return target->parse_into(in, out, err); }
  result<T> operator()(input in) const { return (*target)(in); }
};
template <class T>
struct recursive_root {
  shared<recursive_cell<T>> cell;
  bool parse_into(input& in, T* out, error* err) const { return cell->body.parse_into(in, out, err); }
  result<T> operator()(input in) const { return cell->body(in); }
};

template <class P, class F>
struct thin_map final
    : thin_base<thin_map<P, F>, std::decay_t<std::invoke_result_t<const F&, parsed_t<P>&&>>> {
  using V = parsed_t<P>;
  using U = std::decay_t<std::invoke_result_t<const F&, V&&>>;
  P p;
  F f;
  bool parse_into(input& in, U* out, error* err) const {
    slot<V> v;
    if (!call_into<V>(p, in, &v.v, err)) return false;
    std::construct_at(out, f(std::move(v.v)));
    v.destroy();
    return true;
  }
};

}  // namespace detail

/// map(p, f) over a dyn<T> (or any runtime combinator below): same meaning as
/// nom.hpp's map, but keeps the thin calling convention so that converting the
/// result back to a dyn costs no intermediate nm::result. Selected
/// automatically (more constrained overload).
template <Parser P, class F>
  requires detail::thin_parser<P, parsed_t<P>>
constexpr auto map(P p, F f) {
  return detail::thin_map<P, F>{{}, std::move(p), std::move(f)};
}

/// alt(range) — nom 8's `alt([p1, p2, …])` over a list built at run time: the
/// first parser that succeeds wins; a recoverable error tries the next one;
/// Failure (cut) and Incomplete stop and propagate. When all fail, the error
/// that got furthest is reported (same as the variadic alt); an empty range
/// fails at the input with "one of the alternatives". The elements are copied
/// once into a shared immutable list, so the returned parser is cheap to copy.
template <class R>
  requires detail::parser_range<R>
auto alt(R&& parsers) {
  using P = detail::range_parser_t<R>;
  return detail::alt_range<P>{{}, detail::to_shared_vector(std::forward<R>(parsers))};
}

/// seq_fold(range, init, f) — run every parser of a runtime list in order,
/// folding the values: acc = init(); accepts either mutating f(acc&, value) -> void
/// or functional f(acc, value) -> acc (like fold_many0). Any error propagates unchanged.
template <class R, class Init, class F>
  requires detail::parser_range<R> && std::invocable<const Init&> &&
           (std::invocable<const F&, std::decay_t<std::invoke_result_t<const Init&>>&,
                           parsed_t<detail::range_parser_t<R>>&&> ||
            std::invocable<const F&, std::decay_t<std::invoke_result_t<const Init&>>&&,
                           parsed_t<detail::range_parser_t<R>>&&>)
auto seq_fold(R&& parsers, Init init, F f) {
  using P = detail::range_parser_t<R>;
  return detail::seq_fold_range<P, Init, F>{
      {}, detail::to_shared_vector(std::forward<R>(parsers)), std::move(init), std::move(f)};
}

/// seq(range) — run every parser of a runtime list in order and collect the
/// values into a std::vector (the runtime-length counterpart of seq(p...)'s
/// tuple). An empty range yields an empty vector without consuming input.
template <class R>
  requires detail::parser_range<R>
auto seq(R&& parsers) {
  using V = parsed_t<detail::range_parser_t<R>>;
  const std::size_t n = std::ranges::sized_range<R> ? std::size_t(std::ranges::size(parsers)) : 0;
  return seq_fold(std::forward<R>(parsers),
                  [n] { std::vector<V> v; v.reserve(n); return v; },
                  [](std::vector<V>& acc, V&& v) { acc.push_back(std::move(v)); });
}

/// length_fold(np, p, init, f) — np yields a count N, then exactly N runs of p
/// folded into an accumulator (the allocation-free sibling of length_count).
/// init is called as init(N) when it accepts the count, else init(). An element
/// that consumes nothing is an error (nom's infinite-loop guard).
template <Parser N, Parser P, class Init, class F>
  requires std::integral<parsed_t<N>>
constexpr auto length_fold(N np, P p, Init init, F f) {
  return detail::length_fold_parser<N, P, Init, F>{{}, std::move(np), std::move(p), std::move(init), std::move(f)};
}

/// dispatch(key, arms[, otherwise]) — parse a key, then run the arm registered
/// for it (tag byte -> payload parser): the runtime `switch`. `arms` is any
/// range of pair-likes {key, parser}; arm parsers convert to dyn<T>. 1-byte
/// keys use a 256-slot table, compact integral keys a dense table, anything
/// else (strings, wide sparse ints) a sorted table with binary search; the
/// first arm wins on duplicates. An unknown key runs `otherwise` if given, else
/// fails (recoverable) at the key's offset with "a known dispatch key". The
/// key parser's own errors and the arm's errors propagate unchanged.
template <Parser K, std::ranges::input_range R, class D = dyn<parsed_t<std::remove_cvref_t<
              std::tuple_element_t<1, std::ranges::range_value_t<R>>>>>>
  requires Parser<std::remove_cvref_t<std::tuple_element_t<1, std::ranges::range_value_t<R>>>>
auto dispatch(K key, R&& arms, D otherwise = {}) {
  using P = std::remove_cvref_t<std::tuple_element_t<1, std::ranges::range_value_t<R>>>;
  using T = parsed_t<P>;
  using KK = std::remove_cvref_t<std::tuple_element_t<0, std::ranges::range_value_t<R>>>;
  using KV = parsed_t<K>;
  using table = detail::dispatch_table<KV, KK, T>;
  std::vector<typename table::arm> v;
  for (auto&& a : arms) v.emplace_back(std::get<0>(a), dyn<T>(std::get<1>(a)));
  return detail::dispatch_parser<K, KK, T>{
      {}, std::move(key), detail::shared<const table>::make(std::move(v), dyn<T>(std::move(otherwise)))};
}
/// dispatch<T>(key, {{k1, p1}, {k2, p2}, …}) — braced-list form (T explicit).
template <class T, Parser K>
auto dispatch(K key, std::initializer_list<std::pair<parsed_t<K>, dyn<T>>> arms, dyn<T> otherwise = {}) {
  return dispatch(std::move(key), std::vector<std::pair<parsed_t<K>, dyn<T>>>(arms), std::move(otherwise));
}

/// recursive<T>(build) — tie a recursive grammar built at run time. `build`
/// receives a handle to the grammar being defined and returns its body:
///
///     nm::dyn<int> depth = nm::recursive<int>([](nm::dyn<int> self) {   // "((7))" -> 2
///       std::vector<nm::dyn<int>> b{
///           nm::map(nm::delimited(nm::chr('('), self, nm::chr(')')), [](int d) { return d + 1; }),
///           nm::value(0, nm::digit1)};
///       return nm::alt(b);
///     });
///
/// `self` does not own the grammar (no refcount cycle, nothing leaks); it is
/// valid as long as the returned dyn (or any copy of it) is alive.
template <class T, class B>
  requires std::invocable<B&, dyn<T>>
dyn<T> recursive(B&& build) {
  auto cell = detail::shared<detail::recursive_cell<T>>::make();
  auto& body = const_cast<dyn<T>&>(cell->body);  // the one write, before anyone can call it
  body = dyn<T>(std::forward<B>(build)(dyn<T>(detail::recursive_ref<T>{&cell->body})));
  return dyn<T>(detail::recursive_root<T>{std::move(cell)});
}

}  // namespace nanom

// SPDX-License-Identifier: Apache-2.0
// nanom/craft.hpp — composable binary crafting / serialization combinators (`nanom::craft`).
//
// Opt-in write-side header (Rule Zero: reading headers like nanom/nom.hpp, nanom/reflect.hpp, and
// nanom/nanom.hpp NEVER include this header).
//
// Four-layer distinction from parser combinators (`nanom::`):
//   1. Dedicated namespace `nanom::craft` (idiomatic alias `namespace nc = nanom::craft;`).
//   2. Non-colliding, write-oriented verbs (`put_*`, `cat`, `frame`, `each`, `when`,
//      `length_prefix`, `align_to`, `framed_by`, `prefixed_with`, `padded_to`, `write`, `size_of`);
//      floats, varints, bit fields, text numbers, C strings, counted lists and variants are in
//      craft_values.hpp, included at the end of this file.
//   3. Disjoint `Crafter` concept (`crafter_tag` + `.write(sink)` instead of `operator()(input)`):
//      a Crafter can NEVER satisfy `nanom::Parser` and vice versa.
//   4. Distinct operators: `+` for byte-stream concatenation (`c1 + c2`), and `|` ONLY with
//      `nanom::craft::craft_adaptor` (strictly disjoint from `nanom::parser_adaptor`).
//
// Zero-temp-vector back-patching: `frame` / `framed_by` and fixed-width `length_prefix` /
// `prefixed_with` reserve their header/length slot directly in `span_sink` or `vector_sink`,
// stream the inner crafter straight into the sink, and back-patch lengths & checksums in place.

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

// SPDX-License-Identifier: Apache-2.0
// nanom/sink.hpp — where encoders write: byte sinks and the encode error type. Shared by the
// write-side headers (nanom/tagged_encode.hpp, nanom/emit.hpp); reading code never includes it.

namespace nanom {

// ---------------------------------------------------------------------------
// 41. byte sinks
// ---------------------------------------------------------------------------

/// Anything bytes can be written to: put() returns false when it cannot take them all (a full
/// buffer, a failed stream); the encoder then stops and reports the error.
template <class S>
concept byte_sink = requires(S& s, const std::byte* p, std::size_t n) {
  { s.put(p, n) } -> std::convertible_to<bool>;
};

/// Appends to a vector (grows as needed).
struct vector_sink {
  std::vector<std::byte>* out;
  bool put(const std::byte* p, std::size_t n) {
    if (n) {
      const std::size_t off = out->size();
      out->resize(off + n);
      std::memcpy(out->data() + off, p, n);
    }
    return true;
  }
  /// Reserve `n` zero-initialized bytes at the end of `*out` and return their starting offset
  /// (safe across subsequent vector reallocations, for back-patching headers or length prefixes).
  std::size_t reserve_slot(std::size_t n) {
    const std::size_t off = out->size();
    out->resize(off + n, std::byte{0});
    return off;
  }
  // patchable_sink: offsets stay valid across reallocation, spans only until the next write.
  std::size_t pos() const { return out->size(); }
  std::optional<std::size_t> reserve_at(std::size_t n) { return reserve_slot(n); }
  std::span<std::byte> span_at(std::size_t off, std::size_t n) { return {out->data() + off, n}; }
};

/// Writes into a fixed buffer; refuses (writing nothing) what does not fit.
struct span_sink {
  std::span<std::byte> out;
  std::size_t used = 0;
  bool put(const std::byte* p, std::size_t n) {
    if (n > out.size() - used) return false;
    if (n) std::memcpy(out.data() + used, p, n);
    used += n;
    return true;
  }
  /// Reserve `n` bytes in-place and return a mutable span over them for back-patching
  /// (returns std::nullopt without advancing `used` if fewer than `n` bytes remain).
  std::optional<std::span<std::byte>> reserve(std::size_t n) {
    if (n > out.size() - used) return std::nullopt;
    auto slot = out.subspan(used, n);
    used += n;
    return slot;
  }
  std::span<std::byte> written() const { return out.first(used); }
  // patchable_sink
  std::size_t pos() const { return used; }
  std::optional<std::size_t> reserve_at(std::size_t n) {
    if (n > out.size() - used) return std::nullopt;
    used += n;
    return used - n;
  }
  std::span<std::byte> span_at(std::size_t off, std::size_t n) const { return {out.data() + off, n}; }
};

/// A sink whose bytes can be read back and patched by offset after they are written (vector_sink,
/// span_sink): pos() is the offset of the next byte, reserve_at(n) skips n bytes to fill in later
/// (std::nullopt if they do not fit), span_at(off, n) is the n bytes at off. Crafters that need a
/// length or a checksum of what follows (framed_by, prefixed_with, with_crc) use it to avoid a copy.
template <class S>
concept patchable_sink = byte_sink<S> && requires(S& s, std::size_t off, std::size_t n) {
  { s.pos() } -> std::convertible_to<std::size_t>;
  { s.reserve_at(n) } -> std::same_as<std::optional<std::size_t>>;
  { s.span_at(off, n) } -> std::same_as<std::span<std::byte>>;
};

/// Counts bytes without storing them (exact encoded size).
struct counting_sink {
  std::size_t count = 0;
  bool put(const std::byte*, std::size_t n) {
    count += n;
    return true;
  }
};

/// Why an encode failed, and where: the struct (describe<M>::name()) and field being written.
struct encode_error {
  const char*      what = "";
  std::string_view message;
  std::string_view field;
};

namespace detail {

/// Shared 256-byte staging buffer for encoders (Thrift compact, Protobuf, etc.).
/// Batches small writes (tags, varints, fixed scalars) and streams large payloads
/// straight through to the sink. Once `err` is set, all subsequent writes are no-ops.
template <byte_sink S>
struct buffered_writer {
  S&           sink;
  const char*& err;
  std::size_t  total = 0;
  std::size_t  len   = 0;
  std::byte    buf[256];

  buffered_writer(S& s, const char*& err_slot) noexcept : sink(s), err(err_slot) {}

  void fail(const char* what) noexcept {
    if (!err) err = what;
  }
  void flush() {
    if (err || !len) return;
    if (!sink.put(buf, len)) return fail("the sink refused the bytes (full or failed)");
    total += len;
    len = 0;
  }
  void u8(std::uint8_t b) {
    if (len == sizeof(buf)) flush();
    if (err) return;
    buf[len++] = std::byte(b);
  }
  void varint(std::uint64_t v) {
    if (sizeof(buf) - len < 10) flush();  // max ULEB128 for uint64_t is 10 bytes
    if (err) return;
    do {
      std::uint8_t b = std::uint8_t(v & 0x7fu);
      v >>= 7;
      if (v) b |= 0x80u;
      buf[len++] = std::byte(b);
    } while (v);
  }
  void fixed_le(std::uint64_t u, std::size_t n) {
    if (sizeof(buf) - len < 8) flush();
    if (err) return;
    for (std::size_t i = 0; i < n; ++i) buf[len++] = std::byte(std::uint8_t(u >> (8 * i)));
  }
  void raw(const std::byte* p, std::size_t n) {
    if (err || !n) return;
    if (n <= sizeof(buf) - len) {
      std::memcpy(buf + len, p, n);
      len += n;
      return;
    }
    flush();
    if (err) return;
    if (!sink.put(p, n)) return fail("the sink refused the bytes (full or failed)");
    total += n;
  }
};

}  // namespace detail

}  // namespace nanom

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
    if constexpr (has_bitfields_v<typename F::value_type>()) {  // one instance for every element
      constexpr std::size_t eb = wire<typename F::value_type>::bits / 8;
      for (std::size_t i = 0; i < std::tuple_size_v<F>; ++i)
        zero_field_bitfields<typename F::value_type, 0>(p + BitOff / 8 + i * eb);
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

template <Described T, std::size_t BaseBitOff, bool AssumeZero>
NANOM_ALWAYS_INLINE constexpr bool emit_fields_at(const T& v, std::byte* p, std::endian dflt,
                                                  const char*& err, std::string_view& bad_field);

template <class F, std::size_t BitOff, bool AssumeZero>
NANOM_ALWAYS_INLINE constexpr const char* emit_array_at(const F& v, std::byte* p, std::endian dflt,
                                                        std::string_view& bad_field);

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
    return emit_array_at<F, BitOff, AssumeZero>(v, p, dflt, bad_field);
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

/// std::array field at byte-aligned BitOff: each element is written through emit_field_at at its
/// byte offset (elements are never bit fields, and each is a whole number of bytes).
template <class F, std::size_t BitOff, bool AssumeZero>
NANOM_ALWAYS_INLINE constexpr const char* emit_array_at(const F& v, std::byte* p, std::endian dflt,
                                                        std::string_view& bad_field) {
  using E = typename F::value_type;
  constexpr std::size_t eb = wire<E>::bits;
  static_assert(eb % 8 == 0, "nanom: array elements must be a whole number of bytes");
  for (std::size_t i = 0; i < v.size(); ++i)
    if (const char* e = emit_field_at<E, 0, AssumeZero>(v[i], p + BitOff / 8 + i * (eb / 8), dflt,
                                                         bad_field)) [[unlikely]]
      return e;
  return nullptr;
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

/// store_calcs for one computed<T> spec S: writes the field back into p if S is a calc<> that the
/// ctx does not keep. Returns false (and sets bad) if the value does not fit.
template <class T, class S, class Ctx>
NANOM_ALWAYS_INLINE constexpr bool store_one_calc(T& v, std::byte* p, std::endian dflt, std::string_view& bad) {
  if constexpr (is_calc<S>::value && !kept_v<Ctx, S::name>) {
    constexpr std::size_t I = field_index<T, S::name>();
    static_assert(I != std::size_t(-1), "nanom: computed<T> names a field T does not have");
    using F = field_type_at<T, I>;
    constexpr std::size_t off = field_bit_offsets<T>()[I];
    std::string_view unused;
    if (emit_field_at<F, off, false>(field_ref<T, S::name>(v), p, dflt, unused)) {
      bad = S::name.sv();
      return false;
    }
  }
  return true;
}

/// recompute step 2: write the calc<> fields of v that are not kept by keep<...>() back into the
/// encoding at p, so checksums are computed over the new values. Returns the first field that
/// does not fit, or "". (A named helper, not a nested lambda: clang 18 crashes on that form here.)
template <class T, class Ctx>
NANOM_ALWAYS_INLINE constexpr std::string_view store_calcs(T& v, std::byte* p, std::endian dflt, const Ctx& ctx) {
  (void)ctx;
  std::string_view bad;
  std::apply(
      [&](const auto&... spec) {
        (void)(store_one_calc<T, std::remove_cvref_t<decltype(spec)>, Ctx>(v, p, dflt, bad) && ...);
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

namespace detail {
// mut_view::set: a value of another type, range-checked into the field's type F. nullptr or what was wrong.
template <class F, class V>
constexpr const char* convert_bits(F& out, const V& val) {
  using VT = typename F::value_type;
  constexpr unsigned N = F::bits;
  if constexpr (std::same_as<V, bool>) {
    out = F{VT(val ? 1 : 0)};
  } else if constexpr (std::is_signed_v<VT>) {
    if (!std::in_range<std::int64_t>(val)) return "a value outside its signed bit field";
    const auto s = std::int64_t(val);
    if constexpr (N < 64) {
      constexpr std::int64_t lo = -(std::int64_t(1) << (N - 1)), hi = (std::int64_t(1) << (N - 1)) - 1;
      if (s < lo || s > hi) return "a value outside its signed bit field";
    }
    out = F{VT(s)};
  } else {
    if (!std::in_range<std::uint64_t>(val)) return "a value wider than its bit field";
    const auto u = std::uint64_t(val);
    if constexpr (N < 64) {
      if ((u >> N) != 0) return "a value wider than its bit field";
    }
    out = F{VT(u)};
  }
  return nullptr;
}

template <class A, class B>
inline constexpr bool both_ints_v = std::integral<A> && std::integral<B> && !std::same_as<A, bool> && !std::same_as<B, bool>;

template <class F, class V>
constexpr const char* convert_for_set(F& out, const V& val) {
  if constexpr (requires { F::order; F::bits; }) {
    return convert_bits(out, val);
  } else if constexpr (requires { typename F::value_type; F::wire_bytes; F::order; }) {
    if constexpr (std::same_as<V, bool>) {
      out.set(typename F::value_type(val ? 1 : 0));
    } else if (!set_computed(out, val)) {
      return "a value that does not fit its wire integer field";
    }
  } else if constexpr (requires { typename F::value_type; F::order; }) {
    using VT = typename F::value_type;
    if constexpr (both_ints_v<VT, V>) {
      if (!std::in_range<VT>(val)) return "a value that does not fit its wire integer field";
    }
    out = F{VT(val)};
  } else {
    if constexpr (both_ints_v<F, V>) {
      if (!std::in_range<F>(val)) return "a value that does not fit its integer field";
    }
    out = static_cast<F>(val);
  }
  return nullptr;
}
}  // namespace detail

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
      } else {
        F tmp{};
        err = detail::convert_for_set(tmp, val);
        if (!err) err = detail::emit_field_at<F, off, false>(tmp, p, dflt, bad_field);
      }
      if (err) [[unlikely]]
        return unexpected<encode_error>(
            encode_error{err, describe<T>::name(), bad_field.empty() ? Name.sv() : bad_field});
      return unit{};
    }
  }

  /// Re-run computed<T> calc and checksum fields directly on the buffer in place, in the same
  /// order as emit_struct: decode, apply calc<> fields, write them back, then apply checksum<>
  /// fields. Calc fields named in a keep<...>() ctx keep the value already in the buffer; the
  /// previous recompute overwrote them, so a keep<> call now changes what it writes.
  template <class Ctx = emit_ctx>
  constexpr expected<unit, encode_error> recompute(const Ctx& ctx = Ctx{}) const {
    detail::guard_view_pointer(p);
    if constexpr (!detail::has_computed_v<T>) {
      (void)ctx;
      return unit{};
    } else {
      constexpr const char* too_wide = "a computed value that does not fit its field";
      constexpr bool has_calc = []<class... Ss>(std::tuple<Ss...>) {
        return (detail::is_calc<Ss>::value || ...);
      }(computed<T>::fields);
      T v{};  // checksums only: nothing reads v but the checksum fields they set
      if constexpr (has_calc) {
        v = detail::decode_struct_at<T, 0>(p, dflt);
        if (auto bad = detail::apply_calcs(v, ctx); !bad.empty()) [[unlikely]]
          return unexpected<encode_error>(encode_error{too_wide, describe<T>::name(), bad});
        if (auto bad = detail::store_calcs(v, p, dflt, ctx); !bad.empty()) [[unlikely]]
          return unexpected<encode_error>(encode_error{too_wide, describe<T>::name(), bad});
      }
      if (auto bad = detail::apply_checksums(v, p, dflt, ctx); !bad.empty()) [[unlikely]]
        return unexpected<encode_error>(encode_error{too_wide, describe<T>::name(), bad});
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

namespace nanom::craft {

// ---------------------------------------------------------------------------
// 45. Crafter tag, concept, and execution entry points
// ---------------------------------------------------------------------------

// [adv:concepts] docs/ADVANCED_CPP.md#concepts (a tag type + concept keep crafters and parsers disjoint)
struct crafter_tag {};

/// A composable serializer: derives from crafter_tag, NEVER satisfies nanom::Parser,
/// and writes into any byte_sink via `.write(sink)`.
template <class C>
concept Crafter =
    std::derived_from<std::remove_cvref_t<C>, crafter_tag> &&
    !::nanom::Parser<std::remove_cvref_t<C>>;

/// Execute a crafter into any byte_sink; returns total bytes written or encode_error.
template <Crafter C, byte_sink S>
expected<std::size_t, encode_error> write(const C& c, S& sink) {
  return c.write(sink);
}

/// Exact encoded byte size of a crafter (via counting_sink, nothing stored).
template <Crafter C>
expected<std::size_t, encode_error> size_of(const C& c) {
  counting_sink s;
  return c.write(s);
}

/// A parser passed where a crafter is expected (to_vector / size_of / write).
template <class P>
  requires(::nanom::Parser<std::remove_cvref_t<P>> && !Crafter<P>)
expected<std::vector<std::byte>, encode_error> to_vector(const P&) {
  static_assert(Crafter<P>, "nanom::craft::to_vector: the argument is a parser (nm::...), which reads "
                            "bytes; to write, build a crafter: nc::put_*(value), nc::put_struct(v), ...");
  return unexpected(encode_error{});
}

/// Convenience helper: execute a crafter into a fresh std::vector<std::byte>.
template <Crafter C>
expected<std::vector<std::byte>, encode_error> to_vector(const C& c) {
  std::vector<std::byte> out;
  vector_sink s{&out};
  auto r = c.write(s);
  if (!r) return unexpected<encode_error>(r.error());
  return out;
}

namespace detail {

inline unexpected<encode_error> sink_refused(std::string_view msg = "craft") {
  return unexpected<encode_error>(
      encode_error{"the sink refused the bytes (full or failed)", msg, {}});
}

template <std::size_t Bytes, std::endian Order>
struct put_uint_crafter : crafter_tag {
  static constexpr std::size_t fixed_size = Bytes;
  std::uint64_t val{};

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if constexpr (Bytes < 8) {
      if ((val >> (8 * Bytes)) != 0)
        return unexpected<encode_error>(
            encode_error{"an integer value wider than its wire width", "craft::put_uint", {}});
    }
    std::byte buf[Bytes];
    if constexpr (Order == std::endian::big) {
      for (std::size_t i = 0; i < Bytes; ++i)
        buf[i] = std::byte(std::uint8_t(val >> (8 * (Bytes - 1 - i))));
    } else {
      for (std::size_t i = 0; i < Bytes; ++i)
        buf[i] = std::byte(std::uint8_t(val >> (8 * i)));
    }
    if (!sink.put(buf, Bytes)) return sink_refused("craft::put_uint");
    return Bytes;
  }
};

/// The wire bits of integer `v` for a field of `Bits` bits: a value that fits as unsigned
/// (0 .. 2^Bits-1) or as signed (-2^(Bits-1) .. -1, written as two's complement) is kept; anything
/// else comes back with bits above `Bits` set, so the crafter reports it instead of truncating.
template <std::size_t Bits, std::integral T>
constexpr std::uint64_t wire_bits(T v) noexcept {
  if constexpr (std::is_signed_v<T>) {
    if (v < 0) {
      if constexpr (Bits >= 64) {
        return std::uint64_t(v);
      } else {
        constexpr std::int64_t lowest = -(std::int64_t(1) << (Bits - 1));
        if (std::int64_t(v) < lowest) return ~std::uint64_t(0);
        return std::uint64_t(v) & ((std::uint64_t(1) << Bits) - 1);
      }
    }
  }
  return std::uint64_t(v);
}

template <std::size_t Bytes, std::endian Order, class ArgT>
struct put_uint_fn {
  static constexpr std::size_t fixed_size = Bytes;

  constexpr put_uint_crafter<Bytes, Order> operator()(ArgT v) const noexcept {
    return {{}, static_cast<std::uint64_t>(v)};
  }
  /// Any other integer type is range-checked instead of narrowed: `put_u8(v.size())` with 300
  /// elements is an encode_error, not a silent 44. Negative values in the signed range are
  /// written as two's complement (`put_be16(-2)` -> FF FE).
  template <std::integral T>
    requires(!std::same_as<T, ArgT>)
  constexpr put_uint_crafter<Bytes, Order> operator()(T v) const noexcept {
    return {{}, wire_bits<8 * Bytes>(v)};
  }

  /// Range-checked factory from std::size_t (used by length_prefix / prefixed_with).
  static constexpr expected<put_uint_crafter<Bytes, Order>, encode_error> from_size(
      std::size_t n) noexcept {
    if constexpr (Bytes < 8) {
      if ((std::uint64_t(n) >> (8 * Bytes)) != 0)
        return unexpected<encode_error>(
            encode_error{"a length prefix that does not fit its wire width", "craft::length_prefix", {}});
    }
    return put_uint_crafter<Bytes, Order>{{}, std::uint64_t(n)};
  }
};

struct put_uleb128_crafter : crafter_tag {
  std::uint64_t val{};

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    std::byte buf[10];
    std::size_t n = 0;
    std::uint64_t v = val;
    do {
      std::uint8_t b = std::uint8_t(v & 0x7fu);
      v >>= 7;
      if (v) b |= 0x80u;
      buf[n++] = std::byte(b);
    } while (v);
    if (!sink.put(buf, n)) return sink_refused("craft::put_uleb128");
    return n;
  }
};

struct put_uleb128_fn {
  constexpr put_uleb128_crafter operator()(std::uint64_t v) const noexcept {
    return {{}, v};
  }
};

struct put_bytes_crafter : crafter_tag {
  std::span<const std::byte> data;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if (!data.empty() && !sink.put(data.data(), data.size()))
      return sink_refused("craft::put_bytes");
    return data.size();
  }
};

struct put_pad_crafter : crafter_tag {
  std::size_t n{};
  std::byte   fill{0};

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if (!n) return std::size_t{0};
    if constexpr (std::is_same_v<S, counting_sink>) {
      sink.put(nullptr, n);
      return n;
    } else {
      std::byte chunk[64];
      std::memset(chunk, std::to_integer<int>(fill), std::min<std::size_t>(n, sizeof(chunk)));
      std::size_t rem = n;
      while (rem) {
        const std::size_t step = std::min<std::size_t>(rem, sizeof(chunk));
        if (!sink.put(chunk, step)) return sink_refused("craft::put_pad");
        rem -= step;
      }
      return n;
    }
  }
};

template <Described H, class Ctx>
struct put_struct_crafter : crafter_tag {
  H           hdr;
  Ctx         ctx;
  std::endian dflt = std::endian::native;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    return ::nanom::emit_to(hdr, sink, ctx, dflt);
  }
};

template <Crafter... Cs>
struct cat_crafter : crafter_tag {
  std::tuple<Cs...> parts;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    std::size_t total = 0;
    std::optional<encode_error> err;
    std::apply(
        [&](const auto&... c) {
          (
              [&] {
                if (err) return;
                auto r = c.write(sink);
                if (!r) err = r.error();
                else total += *r;
              }(),
              ...);
        },
        parts);
    if (err) return unexpected<encode_error>(*err);
    return total;
  }
};

template <Described H, class Ctx, Crafter Body>
struct frame_crafter : crafter_tag {
  H           hdr;
  Ctx         ctx;
  Body        body;
  std::endian dflt = std::endian::native;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    constexpr std::size_t hsz = wire_size_v<H>;
    if constexpr (std::is_same_v<S, counting_sink>) {
      if constexpr (!::nanom::detail::has_computed_v<H>) {
        std::array<std::byte, hsz> tmp{};
        auto hr = ::nanom::emit(hdr, std::span<std::byte>(tmp), ctx, dflt);
        if (!hr) return hr;
      } else {
        // The computed fields need the payload, which counting does not keep; still refuse an
        // out-of-range ordinary field, as writing the same frame would.
        auto hr = ::nanom::detail::check_noncomputed_fields(hdr, dflt);
        if (!hr) return hr;
      }
      if (!sink.put(nullptr, hsz)) return sink_refused(describe<H>::name());
      auto bn = body.write(sink);
      if (!bn) return bn;
      return hsz + *bn;
    } else if constexpr (patchable_sink<S>) {
      // Reserve the header, write the body, then fill the header in place from the body's bytes.
      // Spans are taken only after the body is written (a vector may have reallocated).
      const auto hdr_off = sink.reserve_at(hsz);
      if (!hdr_off) return sink_refused(describe<H>::name());
      const std::size_t body_start = sink.pos();
      auto bn = body.write(sink);
      if (!bn) return bn;
      Ctx actual_ctx = ctx;
      if constexpr (requires { actual_ctx.payload; }) {
        actual_ctx.payload = std::span<const std::byte>(sink.span_at(body_start, *bn));
      }
      auto hr = ::nanom::emit(hdr, sink.span_at(*hdr_off, hsz), actual_ctx, dflt);
      if (!hr) return hr;
      return hsz + *bn;
    } else if constexpr (!::nanom::detail::has_computed_v<H>) {
      auto hr = ::nanom::emit_to(hdr, sink, ctx, dflt);
      if (!hr) return hr;
      auto bn = body.write(sink);
      if (!bn) return bn;
      return *hr + *bn;
    } else {
      // Non-patchable streaming sink with computed header: stage body once to compute length/checksum.
      std::vector<std::byte> staged;
      vector_sink vs{&staged};
      auto bn = body.write(vs);
      if (!bn) return bn;
      Ctx actual_ctx = ctx;
      if constexpr (requires { actual_ctx.payload; }) {
        actual_ctx.payload = staged;
      }
      auto hr = ::nanom::emit_to(hdr, sink, actual_ctx, dflt);
      if (!hr) return hr;
      if (!staged.empty() && !sink.put(staged.data(), staged.size()))
        return sink_refused(describe<H>::name());
      return *hr + staged.size();
    }
  }
};

template <class RangeRef, class Fn>
struct each_crafter : crafter_tag {
  RangeRef range;
  Fn       fn;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    std::size_t total = 0;
    for (const auto& elem : range) {
      auto c = fn(elem);
      static_assert(Crafter<decltype(c)>, "nanom::craft::each: callback must return a Crafter");
      auto r = c.write(sink);
      if (!r) return r;
      total += *r;
    }
    return total;
  }
};

template <Crafter C>
struct when_crafter : crafter_tag {
  bool cond{};
  C    inner;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if (!cond) return std::size_t{0};
    return inner.write(sink);
  }
};

template <class LenFn, Crafter Body>
struct length_prefix_crafter : crafter_tag {
  LenFn len_fn;
  Body  body;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if constexpr (requires { LenFn::fixed_size; LenFn::from_size(std::size_t{0}); }) {
      constexpr std::size_t psz = LenFn::fixed_size;
      if constexpr (patchable_sink<S>) {
        // Reserve the prefix, write the body, then patch the prefix in place with its length.
        const auto off = sink.reserve_at(psz);
        if (!off) return sink_refused("craft::length_prefix");
        auto bn = body.write(sink);
        if (!bn) return bn;
        auto lc = LenFn::from_size(*bn);
        if (!lc) return unexpected<encode_error>(lc.error());
        span_sink patch{sink.span_at(*off, psz)};
        auto ln = lc->write(patch);
        if (!ln) return ln;
        return psz + *bn;
      } else {
        auto bn = ::nanom::craft::size_of(body);
        if (!bn) return bn;
        auto lc = LenFn::from_size(*bn);
        if (!lc) return unexpected<encode_error>(lc.error());
        auto ln = lc->write(sink);
        if (!ln) return ln;
        auto wn = body.write(sink);
        if (!wn) return wn;
        return *ln + *wn;
      }
    } else {
      auto bn = ::nanom::craft::size_of(body);
      if (!bn) return bn;
      auto lc = len_fn(*bn);
      static_assert(Crafter<decltype(lc)>, "nanom::craft::length_prefix: len_fn(size) must return a Crafter");
      auto ln = lc.write(sink);
      if (!ln) return ln;
      auto wn = body.write(sink);
      if (!wn) return wn;
      return *ln + *wn;
    }
  }
};

template <Crafter Body>
struct align_crafter : crafter_tag {
  Body        body;
  std::size_t alignment = 1;
  std::byte   pad{0};

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    auto bn = body.write(sink);
    if (!bn) return bn;
    if (alignment <= 1) return *bn;
    const std::size_t rem = *bn % alignment;
    if (rem == 0) return *bn;
    const std::size_t pad_n = alignment - rem;
    auto pn = put_pad_crafter{{}, pad_n, pad}.write(sink);
    if (!pn) return pn;
    return *bn + *pn;
  }
};

}  // namespace detail

// ---------------------------------------------------------------------------
// 46. Leaf emitters (`put_*`) — function objects so they pass cleanly to prefixed_with(...)
// ---------------------------------------------------------------------------

inline constexpr detail::put_uint_fn<1, std::endian::big,    std::uint8_t>  put_u8{};
inline constexpr detail::put_uint_fn<2, std::endian::big,    std::uint16_t> put_be16{};
inline constexpr detail::put_uint_fn<3, std::endian::big,    std::uint32_t> put_be24{};
inline constexpr detail::put_uint_fn<4, std::endian::big,    std::uint32_t> put_be32{};
inline constexpr detail::put_uint_fn<6, std::endian::big,    std::uint64_t> put_be48{};
inline constexpr detail::put_uint_fn<8, std::endian::big,    std::uint64_t> put_be64{};
inline constexpr detail::put_uint_fn<2, std::endian::little, std::uint16_t> put_le16{};
inline constexpr detail::put_uint_fn<3, std::endian::little, std::uint32_t> put_le24{};
inline constexpr detail::put_uint_fn<4, std::endian::little, std::uint32_t> put_le32{};
inline constexpr detail::put_uint_fn<6, std::endian::little, std::uint64_t> put_le48{};
inline constexpr detail::put_uint_fn<8, std::endian::little, std::uint64_t> put_le64{};
inline constexpr detail::put_uleb128_fn                                     put_uleb128{};

constexpr detail::put_bytes_crafter put_bytes(std::span<const std::byte> data) noexcept {
  return {{}, data};
}
inline detail::put_bytes_crafter put_bytes(std::span<const std::uint8_t> data) noexcept {
  return {{}, std::as_bytes(data)};
}
inline detail::put_bytes_crafter put_lit(std::string_view s) noexcept {
  return {{}, std::span<const std::byte>(reinterpret_cast<const std::byte*>(s.data()), s.size())};
}
constexpr detail::put_pad_crafter put_pad(std::size_t n, std::byte fill = std::byte{0}) noexcept {
  return {{}, n, fill};
}
template <Described H, class Ctx = emit_ctx>
constexpr detail::put_struct_crafter<H, Ctx> put_struct(const H& hdr, const Ctx& ctx = Ctx{},
                                                        std::endian dflt = std::endian::native) {
  return {{}, hdr, ctx, dflt};
}
/// Undescribed H: a fix-it message instead of "no matching function".
template <class H, class... Rest>
  requires(!Described<H>)
constexpr detail::put_bytes_crafter put_struct(const H&, const Rest&...) {
  static_assert(Described<H>, "nanom::craft::put_struct(v): the type of v is not described: add "
                              "NANOM_DESCRIBE(T, field1, field2, ...) after the struct, in the struct's "
                              "namespace or at global scope, listing every field in wire order");
  return {};
}

// ---------------------------------------------------------------------------
// 47. Structural crafters
// ---------------------------------------------------------------------------

/// Concatenate any number of crafters sequentially.
template <Crafter... Cs>
  requires(sizeof...(Cs) >= 1)
constexpr detail::cat_crafter<std::decay_t<Cs>...> cat(Cs&&... cs) {
  return {{}, std::tuple<std::decay_t<Cs>...>{std::forward<Cs>(cs)...}};
}

/// Frame `body` with header `hdr` (with optional custom Ctx), back-patching computed lengths
/// and checksums in place on span_sink / vector_sink with zero intermediate buffer allocations.
template <Described H, Crafter Body>
constexpr detail::frame_crafter<H, emit_ctx, std::decay_t<Body>> frame(
    const H& hdr, Body&& body, std::endian dflt = std::endian::native) {
  return {{}, hdr, emit_ctx{}, std::forward<Body>(body), dflt};
}
template <Described H, class Ctx, Crafter Body>
  requires(!Crafter<Ctx>)
constexpr detail::frame_crafter<H, std::decay_t<Ctx>, std::decay_t<Body>> frame(
    const H& hdr, Ctx&& ctx, Body&& body, std::endian dflt = std::endian::native) {
  return {{}, hdr, std::forward<Ctx>(ctx), std::forward<Body>(body), dflt};
}

/// Emit one crafter per element of `range` (borrows lvalue ranges, moves rvalue ranges).
template <std::ranges::input_range R, class Fn>
constexpr auto each(R&& range, Fn fn) {
  using Store = std::conditional_t<std::is_lvalue_reference_v<R>, R, std::decay_t<R>>;
  return detail::each_crafter<Store, std::decay_t<Fn>>{{}, std::forward<R>(range), std::move(fn)};
}

/// Conditionally emit `inner` when `cond` is true, else 0 bytes.
template <Crafter C>
constexpr detail::when_crafter<std::decay_t<C>> when(bool cond, C&& inner) {
  return {{}, cond, std::forward<C>(inner)};
}

/// Prefix `body` with its byte length encoded by `len_fn` (e.g. nc::put_u8, nc::put_be16, nc::put_uleb128).
template <class LenFn, Crafter Body>
constexpr detail::length_prefix_crafter<std::decay_t<LenFn>, std::decay_t<Body>> length_prefix(
    LenFn&& len_fn, Body&& body) {
  static_assert(!::nanom::Parser<std::decay_t<LenFn>>,
                "nanom::craft::prefixed_with / length_prefix: pass a crafter function such as "
                "nc::put_be16 or nc::put_uleb128 (no call parentheses), not a parser like nm::be_u16");
  return {{}, std::forward<LenFn>(len_fn), std::forward<Body>(body)};
}

/// Emit `body` followed by enough `pad` bytes so the total emitted size is a multiple of `alignment`.
template <Crafter Body>
constexpr detail::align_crafter<std::decay_t<Body>> align_to(std::size_t alignment, Body&& body,
                                                             std::byte pad = std::byte{0}) {
  return {{}, std::forward<Body>(body), alignment, pad};
}

// ---------------------------------------------------------------------------
// 48. Distinct composition operators: `+` (concat) and `|` (craft_adaptor wrapping)
// ---------------------------------------------------------------------------

/// Byte-stream concatenation (`c1 + c2` -> `cat(c1, c2)`). Strictly constrained to Crafter.
template <Crafter C1, Crafter C2>
constexpr auto operator+(C1&& a, C2&& b) {
  return cat(std::forward<C1>(a), std::forward<C2>(b));
}
namespace detail {
struct parser_plus_crafter {};  // what `parser + crafter` names: not a crafter, so it never composes
}  // namespace detail
/// A parser on one side of `+`: say which crafter to use instead.
template <class A, class B>
  requires((Crafter<A> && ::nanom::Parser<std::remove_cvref_t<B>>) ||
           (::nanom::Parser<std::remove_cvref_t<A>> && Crafter<B>))
constexpr detail::parser_plus_crafter operator+(A&&, B&&) {
  static_assert(Crafter<A> && Crafter<B>,
                "nanom::craft: `+` joins crafters, but one side is a parser (nm::...). Parsers read; "
                "to write, use the matching crafter with a value: nm::u8 -> nc::put_u8(v), "
                "nm::be_u16 -> nc::put_be16(v), nm::tag(\"..\") -> nc::put_lit(\"..\"), "
                "nm::strct<T>() -> nc::put_struct(v)");
  return {};
}

/// Wrapping/framing pipe adaptor — strictly disjoint from nanom::parser_adaptor.
template <class F>
struct craft_adaptor {
  F fn;
};
template <class F>
craft_adaptor(F) -> craft_adaptor<F>;

template <Crafter C, class F>
constexpr auto operator|(C&& c, craft_adaptor<F> a) {
  return a.fn(std::forward<C>(c));
}

template <class F, class G>
constexpr auto operator|(craft_adaptor<F> a, craft_adaptor<G> b) {
  return craft_adaptor{[a = std::move(a), b = std::move(b)]<Crafter C>(C&& c) {
    return b.fn(a.fn(std::forward<C>(c)));
  }};
}

/// Wrap a body crafter in header `hdr` (with optional custom `ctx`): `body | nc::framed_by(ip)`
template <Described H>
constexpr auto framed_by(H hdr, std::endian dflt = std::endian::native) {
  return craft_adaptor{[hdr = std::move(hdr), dflt]<Crafter Body>(Body&& body) {
    return frame(hdr, std::forward<Body>(body), dflt);
  }};
}
template <Described H, class Ctx>
  requires(!std::same_as<std::decay_t<Ctx>, std::endian> && !Crafter<Ctx>)
constexpr auto framed_by(H hdr, Ctx ctx, std::endian dflt = std::endian::native) {
  return craft_adaptor{[hdr = std::move(hdr), ctx = std::move(ctx), dflt]<Crafter Body>(Body&& body) {
    return frame(hdr, ctx, std::forward<Body>(body), dflt);
  }};
}

/// Prefix a body crafter with its encoded length: `body | nc::prefixed_with(nc::put_be16)`
template <class LenFn>
constexpr auto prefixed_with(LenFn len_fn) {
  return craft_adaptor{[len_fn = std::move(len_fn)]<Crafter Body>(Body&& body) {
    return length_prefix(len_fn, std::forward<Body>(body));
  }};
}

/// Pad a body crafter to a multiple of `alignment`: `body | nc::padded_to(4)`
constexpr auto padded_to(std::size_t alignment, std::byte pad = std::byte{0}) {
  return craft_adaptor{[alignment, pad]<Crafter Body>(Body&& body) {
    return align_to(alignment, std::forward<Body>(body), pad);
  }};
}

namespace detail {
template <Crafter Body, class PutFn, class CrcFn>
struct crc_trailer_crafter : crafter_tag {
  Body  body;
  PutFn put_crc;
  CrcFn crc_fn;

  template <byte_sink S>
  expected<std::size_t, encode_error> write(S& sink) const {
    if constexpr (std::is_same_v<S, counting_sink>) {  // only the size: the value does not matter
      auto bn = body.write(sink);
      if (!bn) return bn;
      auto cn = put_crc(crc_fn(std::span<const std::byte>{})).write(sink);
      if (!cn) return cn;
      return *bn + *cn;
    } else if constexpr (patchable_sink<S>) {          // checksum the bytes in place
      const std::size_t start = sink.pos();
      auto bn = body.write(sink);
      if (!bn) return bn;
      return trailer(sink, sink.span_at(start, *bn), *bn);
    } else {                                           // any other sink: stage the body once
      std::vector<std::byte> staged;
      vector_sink vs{&staged};
      auto bn = body.write(vs);
      if (!bn) return bn;
      if (!staged.empty() && !sink.put(staged.data(), staged.size())) return sink_refused("craft::with_crc");
      return trailer(sink, std::span<const std::byte>(staged), *bn);
    }
  }

 private:
  template <byte_sink S>
  expected<std::size_t, encode_error> trailer(S& sink, std::span<const std::byte> covered, std::size_t bn) const {
    auto cn = put_crc(crc_fn(covered)).write(sink);
    if (!cn) return cn;
    return bn + *cn;
  }
};
}  // namespace detail

/// `body`, then a checksum of exactly the bytes body wrote, written by `put_crc` (a put_* function such
/// as nc::put_le16 or nc::put_be32). `crc_fn` takes std::span<const std::byte> (a lambda; for nanom's
/// CRCs use the type form below, with_crc<nm::crc32>(body, put_crc)). The read side is nm::with_crc.
template <Crafter Body, class PutFn, class CrcFn>
constexpr detail::crc_trailer_crafter<std::decay_t<Body>, std::decay_t<PutFn>, std::decay_t<CrcFn>> with_crc(
    Body&& body, PutFn&& put_crc, CrcFn&& crc_fn) {
  static_assert(std::invocable<const std::decay_t<CrcFn>&, std::span<const std::byte>>,
                "nanom::craft::with_crc: crc_fn must take std::span<const std::byte> "
                "(e.g. nm::crc32::compute)");
  static_assert(Crafter<std::invoke_result_t<const std::decay_t<PutFn>&,
                                             std::invoke_result_t<const std::decay_t<CrcFn>&, std::span<const std::byte>>>>,
                "nanom::craft::with_crc: put_crc(crc) must return a crafter: pass nc::put_le16 / nc::put_be32 "
                "(no call parentheses), not a parser like nm::le_u16");
  return {{}, std::forward<Body>(body), std::forward<PutFn>(put_crc), std::forward<CrcFn>(crc_fn)};
}

/// with_crc<Crc>(body, put_crc) — the same with a CRC type: `nc::with_crc<nm::crc32>(body, nc::put_be32)`.
template <class Crc, Crafter Body, class PutFn>
constexpr auto with_crc(Body&& body, PutFn&& put_crc) {
  return with_crc(std::forward<Body>(body), std::forward<PutFn>(put_crc), ::nanom::detail::crc_compute_fn<Crc>{});
}

/// Pipe forms: `body | nc::with_crc<nm::crc16_modbus>(nc::put_le16)`, or with a function:
/// `body | nc::with_crc(nc::put_le16, my_crc)`.
template <class PutFn, class CrcFn>
  requires(!Crafter<PutFn>)
constexpr auto with_crc(PutFn put_crc, CrcFn crc_fn) {
  return craft_adaptor{[put_crc = std::move(put_crc), crc_fn = std::move(crc_fn)]<Crafter Body>(Body&& body) {
    return with_crc(std::forward<Body>(body), put_crc, crc_fn);
  }};
}
template <class Crc, class PutFn>
  requires(!Crafter<PutFn>)
constexpr auto with_crc(PutFn put_crc) {
  return with_crc(std::move(put_crc), ::nanom::detail::crc_compute_fn<Crc>{});
}

}  // namespace nanom::craft

// More leaf writers (floats, varints, bit fields, text numbers, C strings, counted lists, variants)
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

// SPDX-License-Identifier: Apache-2.0
// nanom/checksum.hpp — the checksums network and automotive formats carry: the Internet checksum
// (RFC 1071) with the IPv4/IPv6 pseudo-headers and incremental update (RFC 1624), and the CRCs the
// AUTOSAR CRC library (SWS_Crc) defines for E2E protection. Standalone: needs only the standard
// library, so it can be included on its own, and every function is usable in constant expressions.
//
//   Internet checksum (namespace nanom::inet)
//     inet::checksum(bytes)                       one span
//     inet::checksum({hdr, payload})              scatter/gather: any number of spans, any lengths
//     inet::sum s; s.add(a).add(b); s.checksum()  streaming accumulator (odd-length parts handled)
//     inet::pseudo_header_v4(src, dst, proto, len) / pseudo_header_v6(...)  bytes for UDP/TCP
//     inet::update16(csum, old, new) / update32   RFC 1624 eqn. 3: patch a stored checksum when a
//                                                 16-/32-bit field changes, without re-summing
//   CRCs (namespace nanom, table driven, slicing-by-8, tables generated at compile time)
//     crc8_sae_j1850  crc8_h2f  crc16_ccitt_false  crc16_arc  crc32  crc32_p4  crc64
//     crc32::compute(bytes)                       one shot
//     crc32 c; c.update(a).update(b); c.value()   streaming (start / update / finalize)
//     crc32::resume(previous_value)               AUTOSAR's "start value, not first call" chaining
//
// Both plug into emit.hpp's computed fields; see test_checksum.cpp for an IPv4 header checksum,
// a UDP checksum over its pseudo-header (a custom emit context carrying inet::pseudo_header_v4;
// see examples/craft_frame.cpp), and an E2E-style CRC field.

#if defined(__GNUC__) || defined(__clang__)
#  define NANOM_CSUM_INLINE [[gnu::always_inline]] inline
#else
#  define NANOM_CSUM_INLINE inline
#endif

namespace nanom {

namespace detail {
template <class B>
concept checksum_byte = std::same_as<std::remove_cv_t<B>, std::byte> ||
                        std::same_as<std::remove_cv_t<B>, unsigned char> ||
                        std::same_as<std::remove_cv_t<B>, char> ||
                        std::same_as<std::remove_cv_t<B>, signed char>;

// Little-endian 64-bit load (byte i -> bits 8i..8i+7), valid in constant expressions.
template <class B>
constexpr std::uint64_t load_le64(const B* p) noexcept {
  if (std::is_constant_evaluated()) {
    std::uint64_t w = 0;
    for (int i = 7; i >= 0; --i) w = (w << 8) | std::uint8_t(p[i]);
    return w;
  }
  std::uint64_t w;
  std::memcpy(&w, p, 8);
  if constexpr (std::endian::native == std::endian::big) w = std::byteswap(w);
  return w;
}
template <class B>
constexpr std::uint64_t load_be64(const B* p) noexcept {
  if (std::is_constant_evaluated()) {
    std::uint64_t w = 0;
    for (int i = 0; i < 8; ++i) w = (w << 8) | std::uint8_t(p[i]);
    return w;
  }
  std::uint64_t w;
  std::memcpy(&w, p, 8);
  if constexpr (std::endian::native == std::endian::little) w = std::byteswap(w);
  return w;
}
}  // namespace detail

// ===========================================================================
// Internet checksum (RFC 1071)
// ===========================================================================
namespace inet {

namespace detail {
constexpr std::uint16_t fold64(std::uint64_t s) noexcept {
  s = (s & 0xffffffffu) + (s >> 32);
  s = (s & 0xffffffffu) + (s >> 32);
  s = (s & 0xffffu) + (s >> 16);
  s = (s & 0xffffu) + (s >> 16);
  return std::uint16_t(s);
}
constexpr std::uint16_t swap16(std::uint16_t v) noexcept { return std::uint16_t((v >> 8) | (v << 8)); }

/// The one's-complement sum of `n` bytes taken as big-endian 16-bit words starting at an even
/// position (a trailing odd byte is the high half of a zero-padded word), folded to 16 bits.
///
/// The hot loop adds the bytes as LITTLE-endian 32-bit halves of 64-bit loads into a 64-bit
/// accumulator, which cannot overflow for any span shorter than 2^34 bytes (each add is < 2^33),
/// so no carry has to be tracked per word. One's-complement addition is byte-order independent
/// (RFC 1071 section 2(B)): the little-endian sum is the byte swap of the big-endian one.
/// Short runs (a 20-byte IPv4 header, an 8-byte UDP header): byte loads summed as big-endian words,
/// small enough to inline. These bytes were usually just written, often a byte or two at a time
/// (the checksum field zeroed, a counter patched), and a wide load over such fresh narrow stores
/// cannot be store-forwarded -- it stalls for longer than this whole loop takes.
template <class B>
NANOM_CSUM_INLINE constexpr std::uint16_t sum_short(const B* p, std::size_t n) noexcept {
  std::uint32_t s = 0;
  std::size_t i = 0;
  for (; i + 1 < n; i += 2) s += std::uint32_t(std::uint8_t(p[i])) << 8 | std::uint8_t(p[i + 1]);
  if (i < n) s += std::uint32_t(std::uint8_t(p[i])) << 8;
  s = (s & 0xffffu) + (s >> 16);
  s = (s & 0xffffu) + (s >> 16);
  return std::uint16_t(s);
}
inline constexpr std::size_t kShortRun = 64;

template <class B>
constexpr std::uint16_t sum_even(const B* p, std::size_t n) noexcept {
  std::uint64_t acc = 0;
  // fold every 2^30 words so the accumulator never overflows, however long the span
  while (n >= 8) {
    std::size_t blocks = n / 8;
    if (blocks > (std::size_t(1) << 30)) blocks = std::size_t(1) << 30;
    std::uint64_t a0 = 0, a1 = 0;
    std::size_t i = 0;
    for (; i + 2 <= blocks; i += 2) {
      const std::uint64_t w0 = nanom::detail::load_le64(p + 8 * i);
      const std::uint64_t w1 = nanom::detail::load_le64(p + 8 * i + 8);
      a0 += (w0 & 0xffffffffu) + (w0 >> 32);
      a1 += (w1 & 0xffffffffu) + (w1 >> 32);
    }
    if (i < blocks) {
      const std::uint64_t w = nanom::detail::load_le64(p + 8 * i);
      a0 += (w & 0xffffffffu) + (w >> 32);
    }
    acc += fold64(a0);
    acc += fold64(a1);
    p += 8 * blocks;
    n -= 8 * blocks;
  }
  std::uint64_t tail = 0;  // < 8 bytes left, at an even offset: little-endian, zero-padded
  for (std::size_t i = 0; i < n; ++i) tail |= std::uint64_t(std::uint8_t(p[i])) << (8 * i);
  acc += (tail & 0xffffffffu) + (tail >> 32);
  return swap16(fold64(acc));  // little-endian word sum -> the big-endian (network) sum
}
}  // namespace detail

/// Streaming one's-complement accumulator. Add any number of byte runs of any lengths in order;
/// a run that starts at an odd position (because the bytes before it had odd total length) is
/// handled by RFC 1071's swap rule, so the parts never have to be joined.
class sum {
 public:
  constexpr sum() = default;

  /// Add a run of bytes.
  template <nanom::detail::checksum_byte B>
  NANOM_CSUM_INLINE constexpr sum& add(std::span<B> bytes) noexcept {
    if (bytes.empty()) return *this;
    std::uint16_t s = bytes.size() < detail::kShortRun ? detail::sum_short(bytes.data(), bytes.size())
                                                       : detail::sum_even(bytes.data(), bytes.size());
    if (odd_) s = detail::swap16(s);  // this run starts in the low half of a word
    acc_ += s;
    odd_ ^= (bytes.size() & 1) != 0;
    return *this;
  }
  NANOM_CSUM_INLINE constexpr sum& add(std::span<const std::byte> bytes) noexcept { return add<const std::byte>(bytes); }
  /// std::uint8_t bytes (and std::vector<std::uint8_t>, which converts to the span).
  NANOM_CSUM_INLINE constexpr sum& add(std::span<const std::uint8_t> bytes) noexcept { return add<const std::uint8_t>(bytes); }
  constexpr sum& add(std::string_view s) noexcept { return add(std::span<const char>(s.data(), s.size())); }
  /// Add one big-endian 16-bit word at the current (even) position.
  constexpr sum& add16(std::uint16_t w) noexcept {
    acc_ += odd_ ? detail::swap16(w) : w;
    return *this;
  }
  /// Add a 32-bit value as two big-endian words.
  constexpr sum& add32(std::uint32_t w) noexcept { return add16(std::uint16_t(w >> 16)).add16(std::uint16_t(w)); }
  /// Add a previously folded partial sum (e.g. a precomputed pseudo-header sum, word-aligned).
  constexpr sum& add_folded(std::uint16_t partial) noexcept {
    acc_ += partial;
    return *this;
  }

  /// The 16-bit one's-complement sum so far (not inverted).
  [[nodiscard]] constexpr std::uint16_t folded() const noexcept { return detail::fold64(acc_); }
  /// The checksum to store: the one's complement of the sum.
  [[nodiscard]] constexpr std::uint16_t checksum() const noexcept { return std::uint16_t(~folded()); }
  /// True when the bytes added INCLUDE a correct checksum field (the sum is all ones).
  [[nodiscard]] constexpr bool verifies() const noexcept { return folded() == 0xffff; }

 private:
  std::uint64_t acc_ = 0;  // at most ~2^48 16-bit adds before it could overflow
  bool          odd_ = false;
};

/// RFC 1071 checksum of one byte run (the value to store in the header, host order).
template <nanom::detail::checksum_byte B>
constexpr std::uint16_t checksum(std::span<B> bytes) noexcept {
  return sum{}.add(bytes).checksum();
}
NANOM_CSUM_INLINE constexpr std::uint16_t checksum(std::span<const std::byte> bytes) noexcept {
  return sum{}.add(bytes).checksum();
}
/// std::uint8_t bytes, including a std::vector<std::uint8_t> (the template above cannot deduce from a vector).
NANOM_CSUM_INLINE constexpr std::uint16_t checksum(std::span<const std::uint8_t> bytes) noexcept {
  return sum{}.add(bytes).checksum();
}
constexpr std::uint16_t checksum(std::string_view bytes) noexcept { return sum{}.add(bytes).checksum(); }
/// Checksum over several runs taken as one logical buffer (scatter/gather; any lengths).
constexpr std::uint16_t checksum(std::initializer_list<std::span<const std::byte>> parts) noexcept {
  sum s;
  for (auto p : parts) s.add(p);
  return s.checksum();
}
constexpr std::uint16_t checksum(std::span<const std::span<const std::byte>> parts) noexcept {
  sum s;
  for (auto p : parts) s.add(p);
  return s.checksum();
}
/// True if `bytes` (which include the stored checksum) verify.
constexpr bool verify(std::span<const std::byte> bytes) noexcept { return sum{}.add(bytes).verifies(); }
constexpr bool verify(std::span<const std::uint8_t> bytes) noexcept { return sum{}.add(bytes).verifies(); }
constexpr bool verify(std::initializer_list<std::span<const std::byte>> parts) noexcept {
  sum s;
  for (auto p : parts) s.add(p);
  return s.verifies();
}

/// The 12-byte IPv4 pseudo-header UDP and TCP checksums cover (RFC 768 / RFC 9293):
/// src, dst, zero, protocol, L4 length (header + payload).
constexpr std::array<std::byte, 12> pseudo_header_v4(const std::array<std::uint8_t, 4>& src,
                                                     const std::array<std::uint8_t, 4>& dst,
                                                     std::uint8_t protocol, std::uint16_t l4_length) noexcept {
  std::array<std::byte, 12> h{};
  for (std::size_t i = 0; i < 4; ++i) {
    h[i] = std::byte(src[i]);
    h[4 + i] = std::byte(dst[i]);
  }
  h[9] = std::byte(protocol);
  h[10] = std::byte(l4_length >> 8);
  h[11] = std::byte(l4_length);
  return h;
}
/// The 40-byte IPv6 pseudo-header (RFC 8200 section 8.1): src, dst, 32-bit upper-layer length,
/// three zero bytes, next header.
constexpr std::array<std::byte, 40> pseudo_header_v6(const std::array<std::uint8_t, 16>& src,
                                                     const std::array<std::uint8_t, 16>& dst,
                                                     std::uint32_t upper_length, std::uint8_t next_header) noexcept {
  std::array<std::byte, 40> h{};
  for (std::size_t i = 0; i < 16; ++i) {
    h[i] = std::byte(src[i]);
    h[16 + i] = std::byte(dst[i]);
  }
  h[32] = std::byte(upper_length >> 24);
  h[33] = std::byte(upper_length >> 16);
  h[34] = std::byte(upper_length >> 8);
  h[35] = std::byte(upper_length);
  h[39] = std::byte(next_header);
  return h;
}

/// UDP checksum value to store, given the pseudo-header and the UDP header (checksum field zero)
/// and payload parts: a computed 0 is sent as 0xFFFF (RFC 768; 0 means "no checksum" over IPv4).
constexpr std::uint16_t udp_checksum(std::initializer_list<std::span<const std::byte>> parts) noexcept {
  const std::uint16_t c = checksum(parts);
  return c == 0 ? std::uint16_t(0xffff) : c;
}

/// RFC 1624 eqn. 3 incremental update: the new checksum after one 16-bit word covered by `csum`
/// changes from `old_word` to `new_word`: HC' = ~(~HC + ~m + m'). Avoids the -0 pitfall of RFC 1141.
constexpr std::uint16_t update16(std::uint16_t csum, std::uint16_t old_word, std::uint16_t new_word) noexcept {
  std::uint32_t s = std::uint32_t(std::uint16_t(~csum)) + std::uint16_t(~old_word) + new_word;
  s = (s & 0xffffu) + (s >> 16);
  s = (s & 0xffffu) + (s >> 16);
  return std::uint16_t(~s);
}
/// The same for a 32-bit field (an IPv4 address, a TCP sequence number) at an even offset.
constexpr std::uint16_t update32(std::uint16_t csum, std::uint32_t old_value, std::uint32_t new_value) noexcept {
  return update16(update16(csum, std::uint16_t(old_value >> 16), std::uint16_t(new_value >> 16)),
                  std::uint16_t(old_value), std::uint16_t(new_value));
}

}  // namespace inet

// ===========================================================================
// CRCs (Rocksoft model), table driven: slicing-by-8 tables generated at compile time
// ===========================================================================

/// A CRC in the Rocksoft parameter model. `T` is the register (uint8/16/32/64_t, W = its width),
/// `Poly` the normal (MSB-first) polynomial, `Reflected` = refin = refout.
template <class T, T Poly, T Init, bool Reflected, T XorOut, T Check = T{0}>
  requires(std::unsigned_integral<T> && sizeof(T) <= 8)
struct crc_params {
  using type = T;
  static constexpr unsigned width = 8 * sizeof(T);
  static constexpr T poly = Poly, init = Init, xorout = XorOut;
  static constexpr bool reflected = Reflected;
  static constexpr T check = Check;  ///< the CRC of the ASCII string "123456789" (0 if unspecified)
};

namespace detail {
template <class T>
constexpr T reflect_bits(T v) noexcept {
  T r = 0;
  for (unsigned i = 0; i < 8 * sizeof(T); ++i) {
    r = T((r << 1) | (v & 1));
    v = T(v >> 1);
  }
  return r;
}

/// tables[k][b] = the register contribution of byte b followed by k zero bytes.
template <class P>
constexpr auto make_crc_tables() noexcept {
  using T = typename P::type;
  constexpr unsigned W = P::width;
  std::array<std::array<T, 256>, 8> t{};
  for (unsigned b = 0; b < 256; ++b) {
    T r;
    if constexpr (P::reflected) {
      const T rp = reflect_bits<T>(P::poly);
      r = T(b);
      for (int i = 0; i < 8; ++i) r = (r & 1) ? T((r >> 1) ^ rp) : T(r >> 1);
    } else {
      r = T(T(b) << (W - 8));
      for (int i = 0; i < 8; ++i) r = (r >> (W - 1)) & 1 ? T(T(r << 1) ^ P::poly) : T(r << 1);
    }
    t[0][b] = r;
  }
  for (unsigned k = 1; k < 8; ++k)
    for (unsigned b = 0; b < 256; ++b) {
      const T prev = t[k - 1][b];
      if constexpr (P::reflected) {
        if constexpr (W == 8) t[k][b] = t[0][prev & 0xff];
        else t[k][b] = T((prev >> 8) ^ t[0][prev & 0xff]);
      } else {
        if constexpr (W == 8) t[k][b] = t[0][prev];
        else t[k][b] = T(T(prev << 8) ^ t[0][(prev >> (W - 8)) & 0xff]);
      }
    }
  return t;
}
template <class P>
inline constexpr auto crc_tables = make_crc_tables<P>();
}  // namespace detail

/// A streaming CRC: construct (= start), update() any number of times, value() to finalize. The
/// state is just the register, so a crc is cheap to copy (e.g. to fork a common prefix).
template <class P>
class crc {
 public:
  using params     = P;
  using value_type = typename P::type;
  static constexpr unsigned width = P::width;

  constexpr crc() noexcept = default;

  /// Continue a CRC whose finalized value over the earlier bytes was `previous`: AUTOSAR's
  /// Crc_CalculateCRCxx(..., StartValue = previous, IsFirstCall = FALSE).
  [[nodiscard]] static constexpr crc resume(value_type previous) noexcept {
    crc c;
    c.reg_ = value_type(previous ^ P::xorout);  // refin == refout, so no reflection is needed
    return c;
  }

  template <nanom::detail::checksum_byte B>
  constexpr crc& update(std::span<B> bytes) noexcept {
    reg_ = run(reg_, bytes.data(), bytes.size());
    return *this;
  }
  constexpr crc& update(std::span<const std::byte> bytes) noexcept { return update<const std::byte>(bytes); }
  constexpr crc& update(std::span<const std::uint8_t> bytes) noexcept { return update<const std::uint8_t>(bytes); }
  constexpr crc& update(std::string_view s) noexcept { return update(std::span<const char>(s.data(), s.size())); }
  constexpr crc& update(std::uint8_t byte) noexcept {
    reg_ = run(reg_, &byte, 1);
    return *this;
  }

  /// The CRC of everything added so far (does not change the state; keep updating if you like).
  [[nodiscard]] constexpr value_type value() const noexcept { return value_type(reg_ ^ P::xorout); }

  /// One shot.
  template <nanom::detail::checksum_byte B>
  [[nodiscard]] static constexpr value_type compute(std::span<B> bytes) noexcept {
    return crc{}.update(bytes).value();
  }
  [[nodiscard]] static constexpr value_type compute(std::span<const std::byte> bytes) noexcept {
    return crc{}.update(bytes).value();
  }
  [[nodiscard]] static constexpr value_type compute(std::span<const std::uint8_t> bytes) noexcept {
    return crc{}.update(bytes).value();
  }
  [[nodiscard]] static constexpr value_type compute(std::string_view s) noexcept { return crc{}.update(s).value(); }

 private:
  static constexpr value_type initial() noexcept {
    return P::reflected ? detail::reflect_bits<value_type>(P::init) : P::init;
  }

  template <class B>
  static constexpr value_type run(value_type r, const B* p, std::size_t n) noexcept {
    constexpr unsigned W = P::width;
    const auto& t = detail::crc_tables<P>;
    if constexpr (P::reflected) {
      for (; n >= 8; p += 8, n -= 8) {
        const std::uint64_t x = nanom::detail::load_le64(p) ^ std::uint64_t(r);
        r = value_type(t[7][x & 0xff] ^ t[6][(x >> 8) & 0xff] ^ t[5][(x >> 16) & 0xff] ^
                       t[4][(x >> 24) & 0xff] ^ t[3][(x >> 32) & 0xff] ^ t[2][(x >> 40) & 0xff] ^
                       t[1][(x >> 48) & 0xff] ^ t[0][x >> 56]);
      }
      for (; n; ++p, --n) {
        const unsigned idx = (unsigned(r) ^ std::uint8_t(*p)) & 0xff;
        if constexpr (W == 8) r = t[0][idx];
        else r = value_type((r >> 8) ^ t[0][idx]);
      }
    } else {
      for (; n >= 8; p += 8, n -= 8) {
        const std::uint64_t x = nanom::detail::load_be64(p) ^ (std::uint64_t(r) << (64 - W));
        r = value_type(t[7][x >> 56] ^ t[6][(x >> 48) & 0xff] ^ t[5][(x >> 40) & 0xff] ^
                       t[4][(x >> 32) & 0xff] ^ t[3][(x >> 24) & 0xff] ^ t[2][(x >> 16) & 0xff] ^
                       t[1][(x >> 8) & 0xff] ^ t[0][x & 0xff]);
      }
      for (; n; ++p, --n) {
        const unsigned idx = (unsigned(r >> (W - 8)) ^ std::uint8_t(*p)) & 0xff;
        if constexpr (W == 8) r = t[0][idx];
        else r = value_type(value_type(r << 8) ^ t[0][idx]);
      }
    }
    return r;
  }

  value_type reg_ = initial();
};

// The AUTOSAR CRC library (SWS_Crc) set. Check values are the CRCs of "123456789" the spec lists.
// E2E profiles: P1/P11 CRC8 SAE-J1850, P2/P22 CRC8H2F, P4/P44 CRC32P4, P5/P6 CRC16 CCITT-FALSE,
// P7 CRC64. CRC16 ARC (Crc_CalculateCRC16ARC) and the IEEE CRC32 are in SWS_Crc as well.
/// CRC-8/SAE-J1850: poly 0x1D, init 0xFF, xorout 0xFF, not reflected. Check 0x4B.
using crc8_sae_j1850 = crc<crc_params<std::uint8_t, 0x1D, 0xFF, false, 0xFF, 0x4B>>;
/// CRC-8/AUTOSAR ("CRC8H2F"): poly 0x2F, init 0xFF, xorout 0xFF, not reflected. Check 0xDF.
using crc8_h2f = crc<crc_params<std::uint8_t, 0x2F, 0xFF, false, 0xFF, 0xDF>>;
/// CRC-16/CCITT-FALSE (CRC-16/IBM-3740): poly 0x1021, init 0xFFFF, xorout 0, not reflected. Check 0x29B1.
using crc16_ccitt_false = crc<crc_params<std::uint16_t, 0x1021, 0xFFFF, false, 0x0000, 0x29B1>>;
/// CRC-16/ARC: poly 0x8005, init 0, xorout 0, reflected. Check 0xBB3D.
using crc16_arc = crc<crc_params<std::uint16_t, 0x8005, 0x0000, true, 0x0000, 0xBB3D>>;
/// CRC-32 (IEEE 802.3, ISO-HDLC): poly 0x04C11DB7, init/xorout 0xFFFFFFFF, reflected. Check 0xCBF43926.
using crc32 = crc<crc_params<std::uint32_t, 0x04C11DB7, 0xFFFFFFFF, true, 0xFFFFFFFF, 0xCBF43926>>;
/// CRC-32/AUTOSAR ("CRC32P4"): poly 0xF4ACFB13, init/xorout 0xFFFFFFFF, reflected. Check 0x1697D06A.
using crc32_p4 = crc<crc_params<std::uint32_t, 0xF4ACFB13, 0xFFFFFFFF, true, 0xFFFFFFFF, 0x1697D06A>>;
/// AUTOSAR CRC64 = CRC-64/XZ: the ECMA-182 polynomial 0x42F0E1EBA9EA3693, init/xorout all ones,
/// reflected. Check 0x995DC9BBDF1939FA.
using crc64 = crc<crc_params<std::uint64_t, 0x42F0E1EBA9EA3693ull, ~0ull, true, ~0ull, 0x995DC9BBDF1939FAull>>;

/// Define any custom Rocksoft-model CRC (width 8/16/32/64, slicing-by-8 constexpr table) in one line.
template <class T, T Poly, T Init, bool Reflected, T XorOut>
using crc_custom = crc<crc_params<T, Poly, Init, Reflected, XorOut>>;

// Common non-AUTOSAR sensor, serial (UART/RS-485/1-Wire), and storage/network CRCs:
/// CRC-8/MAXIM (1-Wire / Dallas sensors): poly 0x31, init 0x00, reflected, xorout 0x00. Check 0xA1.
using crc8_maxim = crc<crc_params<std::uint8_t, 0x31, 0x00, true, 0x00, 0xA1>>;
/// CRC-16/MODBUS (RS-485 / industrial UART): poly 0x8005, init 0xFFFF, reflected, xorout 0x0000. Check 0x4B37.
using crc16_modbus = crc<crc_params<std::uint16_t, 0x8005, 0xFFFF, true, 0x0000, 0x4B37>>;
/// CRC-16/XMODEM (UART / telemetry): poly 0x1021, init 0x0000, not reflected, xorout 0x0000. Check 0x31C3.
using crc16_xmodem = crc<crc_params<std::uint16_t, 0x1021, 0x0000, false, 0x0000, 0x31C3>>;
/// CRC-32C (Castagnoli — iSCSI / NVMe / Ethernet sensors): poly 0x1EDC6F41, init/xorout ~0, reflected. Check 0xE3069283.
using crc32c = crc<crc_params<std::uint32_t, 0x1EDC6F41u, 0xFFFFFFFFu, true, 0xFFFFFFFFu, 0xE3069283u>>;

}  // namespace nanom

#undef NANOM_CSUM_INLINE


#endif  // NANOM_SINGLE_HPP_INCLUDED
