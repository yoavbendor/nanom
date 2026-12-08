// SPDX-License-Identifier: Apache-2.0
// The few helpers every nanom test program uses. No framework: a failed check prints one line and
// bumps `failures`; main() returns non-zero if it is set.
//
//   CHECK(cond)                       FAIL file:line: cond
//   CHECK_EQ(a, b)                    ... and prints both values (integers, strings, bytes, enums)
//   CHECK_CONTAINS(str, "needle")     substring check, prints the string on failure
//   SECTION("what this proves")       names the following checks in failure messages
//   CHECK_ROUNDTRIP(parser, crafter_of, value)
//       crafter_of(value) crafts bytes; parser reads them back to `value` exactly, consuming them
//       all (and compares equal, if the type has ==); crafting the parsed value gives the same
//       bytes again. Needs <nanom/craft.hpp>.
//   CHECK_BYTES_ROUNDTRIP(parser, crafter_of, bytes)
//       the other direction: known bytes parse completely, and crafting the result reproduces them.
//
// `crafter_of` is any callable value -> crafter, e.g. `[](const hdr& h) { return nc::put_struct(h); }`.
// The value may be a braced initializer (`hdr{1, 2}`); a crafter lambda with a comma outside
// parentheses must be named first, since it is a macro argument.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

inline int failures = 0;

namespace nanom_test {

inline const char* section = nullptr;

inline void fail_line(const char* file, int line, const std::string& msg) {
  if (section) std::printf("FAIL %s:%d: [%s] %s\n", file, line, section, msg.c_str());
  else         std::printf("FAIL %s:%d: %s\n", file, line, msg.c_str());
  ++failures;
}

inline std::string hex(std::span<const std::byte> b, std::size_t max = 48) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string s;
  for (std::size_t i = 0; i < b.size() && i < max; ++i) {
    const auto v = std::to_integer<unsigned>(b[i]);
    if (i) s += ' ';
    s += digits[v >> 4];
    s += digits[v & 15];
  }
  if (b.size() > max) s += " ... (" + std::to_string(b.size()) + " bytes)";
  return s;
}

template <class T>
constexpr bool is_char_v = std::is_same_v<T, char> || std::is_same_v<T, char8_t> ||
                           std::is_same_v<T, char16_t> || std::is_same_v<T, char32_t> ||
                           std::is_same_v<T, wchar_t>;

/// A printable form of a value, or "?" when there is none.
template <class T>
std::string show(const T& v) {
  if constexpr (std::is_same_v<T, bool>) return v ? "true" : "false";
  else if constexpr (std::is_enum_v<T>) return show(std::to_underlying(v));
  else if constexpr (std::is_same_v<T, std::byte>) return "0x" + hex(std::span(&v, 1));
  else if constexpr (is_char_v<T>) return "'" + std::string(1, char(v)) + "'";
  else if constexpr (std::is_integral_v<T> || std::is_floating_point_v<T>) return std::to_string(v);
  else if constexpr (std::is_convertible_v<const T&, std::string_view>)
    return "\"" + std::string(std::string_view(v)) + "\"";
  else if constexpr (requires { std::span(v); requires sizeof(std::span(v)[0]) == 1; })
    return "[" + hex(std::as_bytes(std::span(v))) + "]";
  else if constexpr (requires { static_cast<unsigned long long>(v); })   // be<>, le<>, ubits<>
    return std::to_string(static_cast<unsigned long long>(v));
  else return "?";
}

/// a == b, without sign-compare warnings for mixed integer types.
template <class A, class B>
constexpr bool equal(const A& a, const B& b) {
  if constexpr (std::is_integral_v<A> && std::is_integral_v<B> && !std::is_same_v<A, bool> &&
                !std::is_same_v<B, bool> && !is_char_v<A> && !is_char_v<B>)
    return std::cmp_equal(a, b);
  else
    return a == b;
}

template <class A, class B>
void check_eq(const A& a, const B& b, const char* ea, const char* eb, const char* file, int line) {
  if (!equal(a, b)) fail_line(file, line, std::string(ea) + " == " + eb + "  (left " + show(a) + ", right " + show(b) + ")");
}

inline void check_contains(std::string_view hay, std::string_view needle, const char* file, int line) {
  if (hay.find(needle) == std::string_view::npos)
    fail_line(file, line, "expected to find \"" + std::string(needle) + "\" in: " + std::string(hay));
}

/// Any contiguous range of 1-byte elements (array, vector, string, span; temporaries too) as bytes.
template <class R>
std::span<const std::byte> byte_view(const R& r) {
  static_assert(sizeof(*std::data(r)) == 1, "byte_view: a range of 1-byte elements");
  return {reinterpret_cast<const std::byte*>(std::data(r)), std::size(r)};
}

/// value -> bytes -> value -> bytes. `craft(v)` returns expected<vector<byte>, ...>;
/// `parse(span)` returns a nanom result.
template <class Craft, class Parse, class T>
void roundtrip(const Craft& craft, const Parse& parse, const T& value, const char* what,
               const char* file, int line) {
  const std::string w(what);
  auto bytes = craft(value);
  if (!bytes) return fail_line(file, line, "crafting " + w + " failed");
  auto r = parse(std::span<const std::byte>(*bytes));
  if (!r) return fail_line(file, line, "parsing crafted " + w + " failed: [" + hex(*bytes) + "]");
  if (!r->rest.empty())
    return fail_line(file, line, std::to_string(r->rest.size()) + " crafted byte(s) of " + w + " not parsed");
  if constexpr (requires { r->value == value; })   // without ==, the byte comparison below decides
    if (!equal(r->value, value)) return fail_line(file, line, "parsed value differs from " + w);
  auto again = craft(r->value);
  if (!again || !std::ranges::equal(*again, *bytes))
    fail_line(file, line, "crafting the parsed " + w + " gives different bytes");
}

/// bytes -> value -> bytes.
template <class Craft, class Parse>
void bytes_roundtrip(const Craft& craft, const Parse& parse, std::span<const std::byte> bytes,
                     const char* what, const char* file, int line) {
  const std::string w(what);
  auto r = parse(bytes);
  if (!r) return fail_line(file, line, "parsing " + w + " failed: [" + hex(bytes) + "]");
  if (!r->rest.empty())
    return fail_line(file, line, std::to_string(r->rest.size()) + " byte(s) of " + w + " not parsed");
  auto again = craft(r->value);
  if (!again) return fail_line(file, line, "crafting the value parsed from " + w + " failed");
  if (!std::ranges::equal(*again, bytes))
    fail_line(file, line, "re-crafted " + w + " differs: [" + hex(*again) + "] vs [" + hex(bytes) + "]");
}

}  // namespace nanom_test

#define CHECK(cond)                                                       \
  do {                                                                    \
    if (!(cond)) nanom_test::fail_line(__FILE__, __LINE__, #cond);        \
  } while (0)

#define CHECK_EQ(a, b) nanom_test::check_eq((a), (b), #a, #b, __FILE__, __LINE__)

#define CHECK_CONTAINS(haystack, needle) \
  nanom_test::check_contains((haystack), (needle), __FILE__, __LINE__)

#define SECTION(name) (nanom_test::section = (name))

#define CHECK_ROUNDTRIP(parser, crafter_of, ...)                                            \
  nanom_test::roundtrip(                                                                    \
      [&](const auto& v_) { return ::nanom::craft::to_vector((crafter_of)(v_)); },          \
      [&](std::span<const std::byte> b_) { return (parser)(::nanom::from(b_)); },           \
      (__VA_ARGS__), #__VA_ARGS__, __FILE__, __LINE__)

#define CHECK_BYTES_ROUNDTRIP(parser, crafter_of, bytes)                                    \
  nanom_test::bytes_roundtrip(                                                              \
      [&](const auto& v_) { return ::nanom::craft::to_vector((crafter_of)(v_)); },          \
      [&](std::span<const std::byte> b_) { return (parser)(::nanom::from(b_)); },           \
      nanom_test::byte_view(bytes), #bytes, __FILE__, __LINE__)
