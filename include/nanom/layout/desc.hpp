// SPDX-License-Identifier: Apache-2.0
// nanom/layout/desc.hpp — the layout DESCRIPTION: JSON Lines of scalars + the optional enum file.
//
//   {"raw_file":"/dev/x/gfi.raw","scalar_name":"GFI.grab_index","bit_offset":0,"bit_width":32,"type":"UInt"}
//
// load_description() reads every line (whitespace, key order and extra keys tolerated; blank lines
// and lines starting with '#' or '//' skipped), validates it, and classifies the type string into a
// family (unsigned / signed / float / bool / pointer / enum) plus the declared storage size the
// name implies (UChar=1, Short=2, UInt=4, ULongLong=8, Real*8=8, Logical*4=4 ...). Every error
// carries source:line:column. Nothing here knows about record bytes: that is plan.hpp.
#ifndef NANOM_LAYOUT_DESC_HPP_INCLUDED
#define NANOM_LAYOUT_DESC_HPP_INCLUDED

#include <cmath>
#include <fstream>
#include <map>
#include <sstream>

#include "json.hpp"

namespace nanom::layout {

/// Every layout failure: where (source:line:column, 0 = unknown) and what.
struct layout_error {
  std::string source;
  std::size_t line = 0, column = 0;
  std::string message;

  std::string str() const {
    std::string s = source.empty() ? std::string("layout") : source;
    if (line) {
      s += ':' + std::to_string(line);
      if (column) s += ':' + std::to_string(column);
    }
    return s + ": " + message;
  }
};
template <class T>
using lresult = expected<T, layout_error>;
inline unexpected<layout_error> lfail(std::string source, std::size_t line, std::size_t col,
                                      std::string msg) {
  return unexpected<layout_error>(layout_error{std::move(source), line, col, std::move(msg)});
}

// ---------------------------------------------------------------------------
// type strings
// ---------------------------------------------------------------------------

enum class family : std::uint8_t {
  unsigned_int,  ///< UInt, UChar, UShort, ULong, ULongLong, Unsigned*, UInteger*N, Byte
  signed_int,    ///< Int, Char, Short, Long, LongLong, Integer*N, SChar
  floating,      ///< Float, Double, Real*4, Real*8 (bit_width 32 or 64)
  boolean,       ///< Logical*N, Bool, Boolean — nonzero is true
  pointer,       ///< *Void, *Anything, Foo* — unsigned, printed as hex
  enumeration,   ///< "Enum ref = N" — signed storage, names from the enum file
  raw            ///< unknown type in lenient mode — unsigned bits
};

inline const char* family_name(family f) {
  switch (f) {
    case family::unsigned_int: return "unsigned";
    case family::signed_int: return "signed";
    case family::floating: return "float";
    case family::boolean: return "bool";
    case family::pointer: return "pointer";
    case family::enumeration: return "enum";
    case family::raw: return "raw";
  }
  return "?";
}

struct type_info {
  family fam = family::raw;
  std::uint8_t size = 0;      ///< declared storage bytes the type name implies (0 = unknown)
  std::int64_t enum_ref = 0;  ///< enumeration only
};

namespace desc_detail {
inline std::string squash(std::string_view s) {  // lower-case, no blanks/underscores
  std::string o;
  for (char c : s) {
    if (c == ' ' || c == '\t' || c == '_') continue;
    o += (c >= 'A' && c <= 'Z') ? char(c + 32) : c;
  }
  return o;
}
inline std::optional<std::int64_t> parse_int(std::string_view s) {
  if (s.empty()) return std::nullopt;
  bool neg = false;
  if (s[0] == '-' || s[0] == '+') { neg = s[0] == '-'; s.remove_prefix(1); }
  int base = 10;
  if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s.remove_prefix(2); }
  std::uint64_t v = 0;
  auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
  if (ec != std::errc{} || p != s.data() + s.size() || s.empty()) return std::nullopt;
  if (neg) {
    if (v > std::uint64_t(1) << 63) return std::nullopt;
    return std::int64_t(0 - v);
  }
  if (v > std::uint64_t(std::numeric_limits<std::int64_t>::max())) return std::nullopt;
  return std::int64_t(v);
}
/// "*4" suffix of Logical*4 / Integer*2 / Real*8 (1..8), or nullopt.
inline std::optional<std::uint8_t> star_size(std::string_view rest) {
  if (rest.size() < 2 || rest[0] != '*') return std::nullopt;
  auto n = parse_int(rest.substr(1));
  if (!n || *n < 1 || *n > 16) return std::nullopt;
  return std::uint8_t(*n);
}
/// int family base names (after an optional u/unsigned/signed prefix) -> storage bytes.
inline std::optional<std::uint8_t> int_base(std::string_view s) {
  static constexpr std::pair<std::string_view, std::uint8_t> names[] = {
      {"char", 1},     {"short", 2},   {"shortint", 2},   {"int", 4},       {"integer", 4},
      {"long", 8},     {"longint", 8}, {"longlong", 8},   {"longlongint", 8}, {"int8", 1},
      {"int16", 2},    {"int32", 4},   {"int64", 8},      {"int8t", 1},     {"int16t", 2},
      {"int32t", 4},   {"int64t", 8},  {"wchar", 4},      {"wchart", 4},    {"char16", 2},
      {"char32", 4},   {"size", 8},    {"sizet", 8},      {"ptrdiff", 8},   {"ptrdifft", 8}};
  for (auto [n, sz] : names)
    if (s == n) return sz;
  if (s.starts_with("integer")) return star_size(s.substr(7));
  return std::nullopt;
}
}  // namespace desc_detail

/// Classify a type string. nullopt = unknown (strict mode rejects it, lenient decodes raw bits).
/// Matching ignores case, blanks and underscores, so "unsigned int", "UInt" and "uint" agree.
inline std::optional<type_info> classify_type(std::string_view type) {
  using namespace desc_detail;
  const std::string t = squash(type);
  if (t.empty()) return std::nullopt;
  type_info ti;
  if (t.starts_with("enumref=") || t.starts_with("enumref:")) {
    auto n = parse_int(t.substr(8));
    if (!n) return std::nullopt;
    ti.fam = family::enumeration; ti.size = 0; ti.enum_ref = *n;
    return ti;
  }
  if (t == "enum") { ti.fam = family::enumeration; ti.enum_ref = std::numeric_limits<std::int64_t>::min(); return ti; }
  if (t.front() == '*' || t.back() == '*') { ti.fam = family::pointer; return ti; }
  if (t.starts_with("logical")) {
    if (t.size() == 7) { ti.fam = family::boolean; ti.size = 4; return ti; }
    auto n = star_size(t.substr(7));
    if (!n) return std::nullopt;
    ti.fam = family::boolean; ti.size = *n; return ti;
  }
  if (t == "bool" || t == "boolean" || t == "bool8" || t == "cbool") { ti.fam = family::boolean; ti.size = 1; return ti; }
  if (t == "float" || t == "float32" || t == "single") { ti.fam = family::floating; ti.size = 4; return ti; }
  if (t == "double" || t == "float64") { ti.fam = family::floating; ti.size = 8; return ti; }
  if (t == "real") { ti.fam = family::floating; ti.size = 0; return ti; }
  if (t.starts_with("real")) {
    auto n = star_size(t.substr(4));
    if (!n || (*n != 4 && *n != 8)) return std::nullopt;
    ti.fam = family::floating; ti.size = *n; return ti;
  }
  if (t == "byte" || t == "ubyte") { ti.fam = family::unsigned_int; ti.size = 1; return ti; }
  if (t == "unsigned") { ti.fam = family::unsigned_int; ti.size = 4; return ti; }
  if (t == "signed") { ti.fam = family::signed_int; ti.size = 4; return ti; }
  if (t == "schar" || t == "signedchar") { ti.fam = family::signed_int; ti.size = 1; return ti; }
  if (auto n = int_base(t)) { ti.fam = family::signed_int; ti.size = *n; return ti; }
  for (std::string_view pre : {"unsigned", "u"})
    if (t.starts_with(pre))
      if (auto n = int_base(t.substr(pre.size()))) { ti.fam = family::unsigned_int; ti.size = *n; return ti; }
  if (t.starts_with("signed"))
    if (auto n = int_base(t.substr(6))) { ti.fam = family::signed_int; ti.size = *n; return ti; }
  return std::nullopt;
}

// ---------------------------------------------------------------------------
// the description
// ---------------------------------------------------------------------------

/// Byte order of one signal (AUTOSAR/DBC). `plan` = the plan's compile_options::order (the
/// original description semantics: bit_offset in that order's bit numbering).
enum class byte_order : std::uint8_t { plan, intel, motorola };

/// The optional AUTOSAR I-PDU signal keys of one description line (docs/LAYOUT.md, "AUTOSAR
/// signals"). All absent = a plain layout scalar.
struct signal_desc {
  byte_order order = byte_order::plan;
  std::optional<bool> is_signed;          ///< "signed": overrides the type's signedness
  double factor = 1, offset = 0;          ///< physical = raw * factor + offset
  bool scaled = false;                    ///< "factor" or "offset" present
  std::string unit;
  std::optional<double> min, max;         ///< physical range
  bool multiplexor = false;               ///< this signal selects the multiplexed group
  std::string mux_signal;                 ///< the multiplexor's scalar_name ("" = the PDU's only one)
  std::vector<std::int64_t> mux_values;   ///< valid only when the multiplexor holds one of these
  std::optional<std::uint64_t> update_bit;   ///< Intel bit position of the update bit in the PDU
  std::optional<std::uint64_t> pdu_length;   ///< bytes per PDU (= record stride)
  bool any = false;                       ///< at least one signal key present
  bool multiplexed() const { return !mux_values.empty(); }
};

/// One line of the description.
struct scalar_desc {
  std::string raw_file;
  std::string name;   ///< scalar_name, verbatim
  std::string type;   ///< type string, verbatim
  std::uint64_t bit_offset = 0;
  std::uint32_t bit_width = 0;
  type_info ti;
  bool known_type = true;  ///< false: lenient mode decoded an unknown type as raw bits
  std::size_t line = 0;    ///< 1-based line in the description
  signal_desc sig;         ///< AUTOSAR signal keys (all optional)
  /// The field's offset in its access numbering: bit_offset, except for Motorola signals, whose
  /// bit_offset is the DBC/AUTOSAR start bit (the MSB in sawtooth numbering) and whose linear
  /// MSB-first offset is msb_linear(bit_offset).
  std::uint64_t linear_offset() const;
};

/// Sawtooth (DBC) bit b = bit b % 8 (LSB = 0) of byte b / 8 -> its index when the bits are
/// numbered MSB-first through big-endian bytes (byte 0 bit 7 = 0, byte 0 bit 0 = 7, byte 1 bit 7 = 8).
constexpr std::uint64_t msb_linear(std::uint64_t sawtooth) { return sawtooth / 8 * 8 + 7 - sawtooth % 8; }
inline std::uint64_t scalar_desc::linear_offset() const {
  return sig.order == byte_order::motorola ? msb_linear(bit_offset) : bit_offset;
}

struct description {
  std::string source;
  std::vector<scalar_desc> scalars;     ///< file order
  std::vector<std::string> raw_files;   ///< distinct raw_file values, first-appearance order
  std::vector<std::string> warnings;    ///< lenient mode: what was tolerated
  /// Scalars of one raw_file, in file order.
  std::vector<const scalar_desc*> of(std::string_view raw_file) const {
    std::vector<const scalar_desc*> v;
    for (const auto& s : scalars)
      if (s.raw_file == raw_file) v.push_back(&s);
    return v;
  }
};

struct load_options {
  bool strict = true;  ///< unknown types / inconsistent widths are errors (else: warnings)
  std::uint64_t max_record_bytes = std::uint64_t(1) << 30;  ///< reject offsets past this ("absurd")
  std::string source = "<layout>";  ///< file name used in error messages
};

namespace desc_detail {

inline lresult<std::string> get_string(const json& obj, std::string_view key, const load_options& o,
                                       std::size_t line) {
  const json* v = obj.find(key);
  if (!v)
    return lfail(o.source, line, obj.offset + 1, "missing key \"" + std::string(key) + "\"");
  if (!v->is_string())
    return lfail(o.source, line, v->offset + 1,
                 "\"" + std::string(key) + "\" must be a string, got " + json::type_name(v->t));
  return v->s;
}
inline lresult<std::uint64_t> get_uint(const json& obj, std::string_view key, const load_options& o,
                                       std::size_t line) {
  const json* v = obj.find(key);
  if (!v)
    return lfail(o.source, line, obj.offset + 1, "missing key \"" + std::string(key) + "\"");
  if (v->is_int() && v->i >= 0) return std::uint64_t(v->i);
  if (v->t == json::type::real && v->d >= 0 && v->d < 9.0e15 && v->d == double(std::uint64_t(v->d)))
    return std::uint64_t(v->d);  // 32.0 is still 32
  if (v->is_string())            // "32" is tolerated: some exporters quote everything
    if (auto n = parse_int(v->s); n && *n >= 0) return std::uint64_t(*n);
  return lfail(o.source, line, v->offset + 1,
               "\"" + std::string(key) + "\" must be a non-negative integer, got " +
                   (v->is_int() ? std::to_string(v->i) : std::string(json::type_name(v->t))));
}

inline lresult<double> get_number(const json& v, std::string_view key, const load_options& o,
                                  std::size_t line) {
  if ((v.is_int() || v.t == json::type::real) && std::isfinite(v.d)) return v.d;
  return lfail(o.source, line, v.offset + 1,
               "\"" + std::string(key) + "\" must be a finite number, got " + json::type_name(v.t));
}

/// An error at the value of one key.
inline layout_error key_error(const load_options& o, std::size_t line, const json& v, std::string msg) {
  return layout_error{o.source, line, v.offset + 1, std::move(msg)};
}

inline std::optional<std::int64_t> json_integer(const json& v) {
  if (v.is_int()) return v.i;
  if (v.t == json::type::real && v.d == std::floor(v.d) && std::abs(v.d) < 9.0e15) return std::int64_t(v.d);
  if (v.is_string()) return parse_int(v.s);
  return std::nullopt;
}

inline std::optional<layout_error> read_byte_order(const json& v, signal_desc& g, const load_options& o,
                                                   std::size_t line) {
  if (!v.is_string()) return key_error(o, line, v, "\"byte_order\" must be a string");
  const std::string b = squash(v.s);
  if (b == "intel" || b == "little" || b == "littleendian" || b == "mostsignificantbytelast")
    g.order = byte_order::intel;
  else if (b == "motorola" || b == "big" || b == "bigendian" || b == "mostsignificantbytefirst")
    g.order = byte_order::motorola;
  else
    return key_error(o, line, v, "\"byte_order\" must be \"intel\"/\"little\" or \"motorola\"/\"big\", got \"" + v.s + "\"");
  return std::nullopt;
}

inline std::optional<layout_error> read_mux_values(const json& v, signal_desc& g, const load_options& o,
                                                   std::size_t line) {
  if (v.t != json::type::array) {
    auto n = json_integer(v);
    if (!n) return key_error(o, line, v, "\"mux_value\" must be an integer or an array of integers");
    g.mux_values.push_back(*n);
    return std::nullopt;
  }
  if (v.items.empty()) return key_error(o, line, v, "\"mux_value\" must not be an empty array");
  for (const auto& it : v.items) {
    auto n = json_integer(it);
    if (!n) return key_error(o, line, it, "\"mux_value\" entries must be integers");
    g.mux_values.push_back(*n);
  }
  return std::nullopt;
}

/// factor / offset / min / max.
inline std::optional<layout_error> read_number_key(const json& v, std::string_view k, signal_desc& g,
                                                   const load_options& o, std::size_t line) {
  auto d = get_number(v, k, o, line);
  if (!d) return d.error();
  if (k == "factor" && *d == 0) return key_error(o, line, v, "\"factor\" must not be 0");
  if (k == "factor") g.factor = *d;
  else if (k == "offset") g.offset = *d;
  else (k == "min" ? g.min : g.max) = *d;
  g.scaled |= k == "factor" || k == "offset";
  return std::nullopt;
}

/// signed / multiplexor / unit / mux_signal / motorola_start (resolved later, once byte_order and
/// bit_width are known).
inline std::optional<layout_error> read_flag_key(const json& v, std::string_view k, signal_desc& g,
                                                 const load_options& o, std::size_t line) {
  if (k == "signed" || k == "multiplexor") {
    if (v.t != json::type::boolean) return key_error(o, line, v, "\"" + std::string(k) + "\" must be true or false");
    if (k == "signed") g.is_signed = v.b;
    else g.multiplexor = v.b;
  } else if (k == "unit") {
    if (!v.is_string()) return key_error(o, line, v, "\"unit\" must be a string");
    g.unit = v.s;
  } else if (k == "mux_signal") {
    if (!v.is_string() || v.s.empty())
      return key_error(o, line, v, "\"mux_signal\" must be a non-empty string (the multiplexor's scalar_name)");
    g.mux_signal = v.s;
  } else if (!v.is_string() || (squash(v.s) != "msb" && squash(v.s) != "lsb")) {  // motorola_start
    return key_error(o, line, v, "\"motorola_start\" must be \"msb\" or \"lsb\"");
  }
  return std::nullopt;
}

inline bool key_in(std::string_view k, std::initializer_list<std::string_view> keys) {
  return std::find(keys.begin(), keys.end(), k) != keys.end();
}

/// One member of the line: a signal key (sets `used`) or something else (ignored here).
inline std::optional<layout_error> read_signal_key(const json& obj, const json_member& m, signal_desc& g,
                                                   const load_options& o, std::size_t line, bool& used) {
  const json& v = m.value;
  const std::string_view k = m.key;
  used = true;
  if (k == "byte_order") return read_byte_order(v, g, o, line);
  if (key_in(k, {"factor", "offset", "min", "max"})) return read_number_key(v, k, g, o, line);
  if (k == "mux_value") return read_mux_values(v, g, o, line);
  if (key_in(k, {"signed", "multiplexor", "unit", "mux_signal", "motorola_start"})) return read_flag_key(v, k, g, o, line);
  if (key_in(k, {"update_bit", "pdu_length"})) {
    auto n = get_uint(obj, k, o, line);
    if (!n) return n.error();
    (k == "update_bit" ? g.update_bit : g.pdu_length) = *n;
    return std::nullopt;
  }
  used = false;
  return std::nullopt;
}

/// The rules between signal keys.
inline std::optional<layout_error> check_signal(const json& obj, const signal_desc& g, const load_options& o,
                                                std::size_t line) {
  const auto err = [&](std::string msg) { return layout_error{o.source, line, obj.offset + 1, std::move(msg)}; };
  if (g.multiplexor && g.multiplexed())
    return err("a signal cannot be a multiplexor and multiplexed (nested multiplexing is not supported)");
  if (!g.mux_signal.empty() && !g.multiplexed()) return err("\"mux_signal\" without \"mux_value\"");
  if (g.min && g.max && *g.min > *g.max) return err("\"min\" is greater than \"max\"");
  if (g.pdu_length && (*g.pdu_length == 0 || *g.pdu_length > o.max_record_bytes))
    return err("\"pdu_length\" must be 1.." + std::to_string(o.max_record_bytes));
  return std::nullopt;
}

/// motorola_start "lsb" (COM style): bit_offset names the LSB; store the MSB start bit instead.
inline std::optional<layout_error> apply_motorola_start(const json& obj, scalar_desc& s, const load_options& o,
                                                        std::size_t line) {
  const json* ms = obj.find("motorola_start");
  if (!ms) return std::nullopt;
  if (s.sig.order != byte_order::motorola)
    return key_error(o, line, *ms, "\"motorola_start\" needs \"byte_order\": \"motorola\"");
  if (squash(ms->s) != "lsb") return std::nullopt;
  const std::uint64_t lin_lsb = msb_linear(s.bit_offset);
  if (lin_lsb + 1 < s.bit_width)
    return key_error(o, line, *ms, "Motorola signal with LSB at bit " + std::to_string(s.bit_offset) + " and " +
                                       std::to_string(s.bit_width) + " bits starts before bit 0 of the PDU");
  s.bit_offset = msb_linear(lin_lsb + 1 - s.bit_width);  // msb_linear is its own inverse
  return std::nullopt;
}

/// The optional AUTOSAR signal keys of one line.
inline std::optional<layout_error> read_signal(const json& obj, scalar_desc& s, const load_options& o,
                                               std::size_t line) {
  for (const auto& m : obj.members) {
    bool used = false;
    if (auto e = read_signal_key(obj, m, s.sig, o, line, used)) return e;
    s.sig.any |= used;
  }
  if (auto e = check_signal(obj, s.sig, o, line)) return e;
  return apply_motorola_start(obj, s, o, line);
}

/// The column of `key`'s value on the line (0 if absent).
inline std::size_t col_of(const json& obj, std::string_view key) {
  const json* v = obj.find(key);
  return v ? v->offset + 1 : 0;
}

/// A line with any AUTOSAR signal key.
inline bool is_signal_line(const json& obj) {
  static constexpr std::string_view signal_keys[] = {
      "byte_order", "signed", "factor", "offset", "unit", "min", "max", "multiplexor",
      "mux_signal", "mux_value", "update_bit", "pdu_length", "motorola_start"};
  bool any = false;
  for (auto k : signal_keys) any |= obj.find(k) != nullptr;
  return any;
}

/// "type"; an AUTOSAR signal line may omit it: the smallest C integer type that holds bit_width
/// (unsigned, or signed with "signed": true).
inline lresult<std::string> scalar_type(const json& obj, bool signal_line, const load_options& o, std::size_t line) {
  if (!signal_line || obj.find("type")) return get_string(obj, "type", o, line);
  const json* sg = obj.find("signed");
  const bool neg = sg && sg->t == json::type::boolean && sg->b;
  const json* wj = obj.find("bit_width");
  const double w = wj && (wj->is_int() || wj->t == json::type::real) ? wj->d : 64;
  return std::string(w <= 8 ? (neg ? "SChar" : "UChar") : w <= 16 ? (neg ? "Short" : "UShort")
                     : w <= 32 ? (neg ? "Int" : "UInt") : (neg ? "LongLong" : "ULongLong"));
}

/// Non-empty names, a width of 1..64, inside the record size limit.
inline std::optional<layout_error> check_core_keys(const json& obj, const scalar_desc& s, std::uint64_t width,
                                                   const load_options& o, std::size_t line) {
  const auto err = [&](std::string_view key, std::string msg) {
    return layout_error{o.source, line, col_of(obj, key), std::move(msg)};
  };
  if (s.raw_file.empty()) return err("raw_file", "raw_file is empty");
  if (s.name.empty()) return err("scalar_name", "scalar_name is empty");
  if (s.name.size() > 4096) return err("scalar_name", "scalar_name longer than 4096 bytes");
  if (width == 0 || width > 64) return err("bit_width", "bit_width must be 1..64, got " + std::to_string(width));
  const std::uint64_t max_bits = o.max_record_bytes * 8;
  if (s.bit_offset >= max_bits || s.bit_offset + width > max_bits)
    return err("bit_offset", "bit_offset " + std::to_string(s.bit_offset) + " is beyond the record size limit (" +
                                 std::to_string(o.max_record_bytes) + " bytes)");
  return std::nullopt;
}

/// raw_file, scalar_name, type, bit_offset (or a signal line's "start_bit") and bit_width.
inline std::optional<layout_error> read_core_keys(const json& obj, bool signal_line, const load_options& o,
                                                  std::size_t line, scalar_desc& s) {
  auto rf = get_string(obj, "raw_file", o, line);
  if (!rf) return rf.error();
  auto nm = get_string(obj, "scalar_name", o, line);
  if (!nm) return nm.error();
  auto ty = scalar_type(obj, signal_line, o, line);
  if (!ty) return ty.error();
  auto off = get_uint(obj, signal_line && !obj.find("bit_offset") && obj.find("start_bit") ? "start_bit" : "bit_offset", o, line);
  if (!off) return off.error();
  auto wid = get_uint(obj, "bit_width", o, line);
  if (!wid) return wid.error();
  s.raw_file = std::move(*rf);
  s.name = std::move(*nm);
  s.type = std::move(*ty);
  s.bit_offset = *off;
  if (auto e = check_core_keys(obj, s, *wid, o, line)) return e;
  s.bit_width = std::uint32_t(*wid);
  return std::nullopt;
}

/// The signal keys, and the record limit for where they put the signal.
inline std::optional<layout_error> read_signal_line(const json& obj, scalar_desc& s, const load_options& o,
                                                    std::size_t line) {
  if (auto e = read_signal(obj, s, o, line)) return e;
  const std::uint64_t max_bits = o.max_record_bytes * 8;
  if (s.sig.order == byte_order::motorola && s.linear_offset() + s.bit_width > max_bits)
    return layout_error{o.source, line, col_of(obj, "bit_offset"), "Motorola signal leaves the record size limit"};
  if (s.sig.update_bit && *s.sig.update_bit >= max_bits)
    return layout_error{o.source, line, col_of(obj, "update_bit"), "update_bit is beyond the record size limit"};
  return std::nullopt;
}

/// A problem that is an error in strict mode and a warning otherwise.
inline std::optional<layout_error> warn_or_fail(const json& obj, const load_options& o, std::size_t line,
                                                std::vector<std::string>& warnings, std::string msg) {
  if (o.strict) return layout_error{o.source, line, col_of(obj, "type"), std::move(msg)};
  warnings.push_back(o.source + ':' + std::to_string(line) + ": " + msg);
  return std::nullopt;
}

/// The type's family, adjusted by "signed"; "signed" and factor/offset must make sense for it.
inline std::optional<layout_error> classify_scalar(const json& obj, scalar_desc& s, const load_options& o,
                                                   std::size_t line, std::vector<std::string>& warnings) {
  const auto err = [&](std::string_view key, std::string msg) {
    return layout_error{o.source, line, col_of(obj, key), std::move(msg)};
  };
  if (auto ti = classify_type(s.type)) {
    s.ti = *ti;
  } else {
    if (auto e = warn_or_fail(obj, o, line, warnings, "unknown type \"" + s.type + "\" (decoded as raw unsigned bits)"))
      return e;
    s.ti = type_info{family::raw, 0, 0};
    s.known_type = false;
  }
  const family f = s.ti.fam;
  if (s.sig.is_signed && (f == family::unsigned_int || f == family::signed_int || f == family::raw))
    s.ti.fam = *s.sig.is_signed ? family::signed_int : family::unsigned_int;
  else if (s.sig.is_signed && f != family::enumeration)  // enums: "signed" picks the bit-field signedness
    return err("signed", std::string("\"signed\" does not apply to a ") + family_name(f) + " type");
  if (s.sig.scaled && (s.ti.fam == family::boolean || s.ti.fam == family::pointer))
    return err("factor", std::string("factor/offset do not apply to a ") + family_name(s.ti.fam) + " type");
  return std::nullopt;
}

/// The type's size against bit_width: floats must match it; a wider bit-field is trusted.
inline std::optional<layout_error> resolve_type(const json& obj, scalar_desc& s, const load_options& o,
                                                std::size_t line, std::vector<std::string>& warnings) {
  if (auto e = classify_scalar(obj, s, o, line, warnings)) return e;
  const unsigned w = s.bit_width;
  if (s.ti.fam == family::floating) {
    if ((s.ti.size && w != 8u * s.ti.size) || (w != 32 && w != 64))
      return layout_error{o.source, line, col_of(obj, "bit_width"), "float type \"" + s.type + "\" needs bit_width " +
                                  (s.ti.size ? std::to_string(8 * s.ti.size) : std::string("32 or 64")) +
                                  ", got " + std::to_string(w)};
    s.ti.size = std::uint8_t(w / 8);
  } else if (s.ti.size && w > 8u * s.ti.size) {
    if (auto e = warn_or_fail(obj, o, line, warnings, "type \"" + s.type + "\" holds " + std::to_string(8 * s.ti.size) +
                                                          " bits but bit_width is " + std::to_string(w)))
      return e;
    s.ti.size = 0;  // trust the width
  }
  return std::nullopt;
}

/// Validate one parsed line into a scalar_desc.
inline lresult<scalar_desc> make_scalar(const json& obj, std::size_t line, const load_options& o,
                                        std::vector<std::string>& warnings) {
  if (!obj.is_object())
    return lfail(o.source, line, obj.offset + 1,
                 std::string("each line must be a JSON object, got ") + json::type_name(obj.t));
  scalar_desc s;
  s.line = line;
  const bool signal_line = is_signal_line(obj);
  if (auto e = read_core_keys(obj, signal_line, o, line, s)) return unexpected<layout_error>(*e);
  if (signal_line)
    if (auto e = read_signal_line(obj, s, o, line)) return unexpected<layout_error>(*e);
  if (auto e = resolve_type(obj, s, o, line, warnings)) return unexpected<layout_error>(*e);
  return s;
}

}  // namespace desc_detail

/// Parse a JSON Lines description. A JSON array of the same objects is accepted too.
inline lresult<description> parse_description(std::string_view text, const load_options& o = {}) {
  description d;
  d.source = o.source;
  std::map<std::string, std::size_t, std::less<>> seen_files;
  std::map<std::tuple<std::string, std::string, std::uint64_t>, std::size_t> seen_fields;

  auto add = [&](const json& obj, std::size_t line) -> std::optional<layout_error> {
    auto s = desc_detail::make_scalar(obj, line, o, d.warnings);
    if (!s) return s.error();
    auto key = std::tuple{s->raw_file, s->name, s->bit_offset};
    if (auto it = seen_fields.find(key); it != seen_fields.end()) {
      std::string msg = "duplicate scalar \"" + s->name + "\" at bit_offset " +
                        std::to_string(s->bit_offset) + " (first on line " +
                        std::to_string(it->second) + ")";
      if (o.strict) return layout_error{o.source, line, 1, msg};
      d.warnings.push_back(o.source + ':' + std::to_string(line) + ": " + msg + " — skipped");
      return std::nullopt;
    }
    seen_fields.emplace(std::move(key), line);
    if (seen_files.emplace(s->raw_file, d.raw_files.size()).second) d.raw_files.push_back(s->raw_file);
    d.scalars.push_back(std::move(*s));
    return std::nullopt;
  };

  // Whole-document JSON array form.
  const auto first = text.find_first_not_of(" \t\r\n");
  if (first != std::string_view::npos && text[first] == '[') {
    auto doc = parse_json(text);
    if (!doc) {
      auto [l, c] = line_col(text, doc.error().offset);
      return lfail(o.source, l, c, doc.error().what);
    }
    for (const auto& item : doc->items) {
      auto [l, c] = line_col(text, item.offset);
      json shifted = item;
      // make_scalar reports offset+1 as the column: re-base offsets onto the item's line
      std::size_t line_start = item.offset - (c - 1);
      struct rebase { static void go(json& j, std::size_t base) {
        j.offset -= base; for (auto& m : j.members) { m.key_offset -= base; go(m.value, base); }
        for (auto& i : j.items) go(i, base); } };
      rebase::go(shifted, line_start);
      if (auto e = add(shifted, l)) return unexpected<layout_error>(*e);
    }
    return d;
  }

  std::size_t line = 0, pos = 0;
  while (pos <= text.size()) {
    std::size_t nl = text.find('\n', pos);
    if (nl == std::string_view::npos) nl = text.size();
    std::string_view ln = text.substr(pos, nl - pos);
    ++line;
    pos = nl + 1;
    if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
    const auto nb = ln.find_first_not_of(" \t");
    if (nb == std::string_view::npos || ln[nb] == '#' || ln.substr(nb).starts_with("//")) {
      if (nl == text.size()) break;
      continue;
    }
    auto j = parse_json(ln);
    if (!j) return lfail(o.source, line, j.error().offset + 1, j.error().what);
    if (auto e = add(*j, line)) return unexpected<layout_error>(*e);
    if (nl == text.size()) break;
  }
  return d;
}

inline lresult<std::string> read_text_file(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return lfail(path, 0, 0, "cannot open file");
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

/// Read and parse a description file.
inline lresult<description> load_description(const std::string& path, load_options o = {}) {
  auto t = read_text_file(path);
  if (!t) return unexpected<layout_error>(t.error());
  o.source = path;
  return parse_description(*t, o);
}

// ---------------------------------------------------------------------------
// enum definitions: { raw_file: { "Enum ref = N": { "value": "NAME", ... } } }
// ---------------------------------------------------------------------------

/// value -> name for one enum. Dense ranges use a direct table; sparse ones binary search.
class enum_table {
 public:
  void add(std::int64_t v, std::string name) { entries_.emplace_back(v, std::move(name)); }
  void seal() {
    std::stable_sort(entries_.begin(), entries_.end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });
    // last definition of a value wins
    std::vector<std::pair<std::int64_t, std::string>> u;
    for (auto& e : entries_) {
      if (!u.empty() && u.back().first == e.first) u.back().second = std::move(e.second);
      else u.push_back(std::move(e));
    }
    entries_ = std::move(u);
    dense_.clear();
    if (!entries_.empty()) {
      lo_ = entries_.front().first;
      const auto hi = entries_.back().first;
      if (hi - lo_ < 4096) {
        dense_.assign(std::size_t(hi - lo_ + 1), -1);
        for (std::size_t i = 0; i < entries_.size(); ++i)
          dense_[std::size_t(entries_[i].first - lo_)] = std::int32_t(i);
      }
    }
  }
  /// Name of `v`, or nullptr when the value has no name.
  const std::string* name(std::int64_t v) const {
    if (!dense_.empty()) {
      if (v < lo_ || std::uint64_t(v - lo_) >= dense_.size()) return nullptr;
      const auto i = dense_[std::size_t(v - lo_)];
      return i < 0 ? nullptr : &entries_[std::size_t(i)].second;
    }
    auto it = std::lower_bound(entries_.begin(), entries_.end(), v,
                               [](const auto& e, std::int64_t x) { return e.first < x; });
    return it != entries_.end() && it->first == v ? &it->second : nullptr;
  }
  bool has_negative() const { return !entries_.empty() && entries_.front().first < 0; }
  std::size_t size() const { return entries_.size(); }
  const auto& entries() const { return entries_; }

 private:
  std::vector<std::pair<std::int64_t, std::string>> entries_;
  std::vector<std::int32_t> dense_;
  std::int64_t lo_ = 0;
};

class enum_catalog {
 public:
  /// The enum `ref` of `raw_file`, or nullptr.
  std::shared_ptr<const enum_table> find(std::string_view raw_file, std::int64_t ref) const {
    auto f = files_.find(raw_file);
    if (f == files_.end()) return nullptr;
    auto e = f->second.find(ref);
    return e == f->second.end() ? nullptr : e->second;
  }
  std::size_t size() const {
    std::size_t n = 0;
    for (const auto& [_, m] : files_) n += m.size();
    return n;
  }
  std::map<std::string, std::map<std::int64_t, std::shared_ptr<const enum_table>>, std::less<>> files_;
};

/// Parse the enum file. Enum keys may be "Enum ref = N" or just "N"; value keys are decimal (or
/// 0x hex) integers, possibly negative; names must be strings.
inline lresult<enum_catalog> parse_enums(std::string_view text, std::string source = "<enums>") {
  auto doc = parse_json(text);
  auto fail_at = [&](std::size_t off, std::string msg) {
    auto [l, c] = line_col(text, off);
    return lfail(source, l, c, std::move(msg));
  };
  if (!doc) return fail_at(doc.error().offset, doc.error().what);
  if (!doc->is_object()) return fail_at(doc->offset, "the enum file must be a JSON object keyed by raw_file");
  enum_catalog cat;
  for (const auto& file : doc->members) {
    if (!file.value.is_object())
      return fail_at(file.value.offset, "enums of \"" + file.key + "\" must be an object keyed by \"Enum ref = N\"");
    auto& per_file = cat.files_[file.key];
    for (const auto& en : file.value.members) {
      std::string_view k = en.key;
      std::string sq = desc_detail::squash(k);
      if (sq.starts_with("enumref=")) sq = sq.substr(8);
      auto ref = desc_detail::parse_int(sq);
      if (!ref) return fail_at(en.key_offset, "enum key \"" + en.key + "\" is not \"Enum ref = <integer>\"");
      if (!en.value.is_object())
        return fail_at(en.value.offset, "enum \"" + en.key + "\" must be an object of \"value\": \"NAME\"");
      auto t = std::make_shared<enum_table>();
      for (const auto& kv : en.value.members) {
        auto v = desc_detail::parse_int(kv.key);
        if (!v) return fail_at(kv.key_offset, "enum value \"" + kv.key + "\" is not an integer");
        if (!kv.value.is_string())
          return fail_at(kv.value.offset, std::string("enum name must be a string, got ") +
                                              json::type_name(kv.value.t));
        t->add(*v, kv.value.s);
      }
      t->seal();
      per_file[*ref] = std::move(t);
    }
  }
  return cat;
}

inline lresult<enum_catalog> load_enums(const std::string& path) {
  auto t = read_text_file(path);
  if (!t) return unexpected<layout_error>(t.error());
  return parse_enums(*t, path);
}

}  // namespace nanom::layout

#endif
