// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft), text: an INI file with typed values.
//   parse: [section] headers and "key = value" lines; each value is tried as an integer, then a
//          floating-point number, then kept as text (alt into a std::variant).
//   craft: put_dec / put_float / put_lit per alternative, so a parsed file is written back as it was.
// Checked against a file written by Python's configparser: parse -> craft gives the same text.
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <cctype>
#include <string>
#include <variant>
#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;

using value = std::variant<std::int64_t, double, std::string>;
struct entry { std::string key; value v; };
struct section { std::string name; std::vector<entry> entries; };

std::string text(nm::bytes b) { return std::string(nm::as_str(b)); }
std::string text(std::string_view s) { return std::string(s); }

auto as_value = [](auto v) { return value{v}; };
auto at_eol = nm::peek(nm::line_ending);                    // a number must fill the whole value
auto value_p = nm::alt(nm::map(nm::terminated(nm::dec<std::int64_t>(), at_eol), as_value),
                       nm::map(nm::terminated(nm::double_, at_eol), as_value),
                       nm::map(nm::not_line_ending, [](auto s) { return value{text(s)}; }));
auto key_p = nm::take_while1([](std::uint8_t c) { return std::isalnum(c) || c == '_'; });
auto entry_p = nm::map(nm::terminated(nm::separated_pair(key_p, nm::tag(" = "), value_p), nm::line_ending),
                       [](auto kv) { return entry{text(kv.first), kv.second}; });
auto name_p = nm::take_till1([](std::uint8_t c) { return c == ']'; });
auto header_p = nm::delimited(nm::tag("["), name_p, nm::tag("]\n"));
auto entries_p = nm::terminated(nm::many0(entry_p), nm::many0(nm::line_ending));  // then blank lines
auto section_p = nm::map(nm::pair(header_p, entries_p),
                         [](auto p) { return section{text(p.first), p.second}; });
auto ini_p = nm::all_consuming(nm::many0(section_p));

auto put_value(std::int64_t i) { return nc::put_dec(i); }
auto put_value(double d) { return nc::put_float(d); }      // shortest text that reads back exactly
auto put_value(const std::string& s) { return nc::put_lit(s); }
auto put_entry(const entry& e) {
  auto v = nc::put_variant(e.v, [](const auto& x) { return put_value(x); });
  return nc::put_lit(e.key) + nc::put_lit(" = ") + v + nc::put_lit("\n");
}
auto write_ini(const std::vector<section>& file) {
  return nc::to_vector(nc::each(file, [](const section& s) {
    auto header = nc::put_lit("[") + nc::put_lit(s.name) + nc::put_lit("]\n");
    return header + nc::each(s.entries, put_entry) + nc::put_lit("\n");
  }));
}

int main() {
  // Python: configparser.ConfigParser(); c["server"] = {...}; c["limits"] = {...}; c.write(f)
  const std::string_view golden = "[server]\nhost = example.org\nport = 8080\n\n"
                                  "[limits]\nratio = 0.75\nretries = -3\n\n";
  auto r = ini_p(nm::from(golden));
  EXPECT(r && r->value.size() == 2 && r->value[0].entries.size() == 2);
  EXPECT(std::get<std::string>(r->value[0].entries[0].v) == "example.org");
  EXPECT(std::get<std::int64_t>(r->value[0].entries[1].v) == 8080);
  EXPECT(std::get<double>(r->value[1].entries[0].v) == 0.75);
  EXPECT(std::get<std::int64_t>(r->value[1].entries[1].v) == -3);

  auto again = write_ini(r->value);                        // parse -> craft: the same text
  EXPECT(again && same_bytes(*again, std::as_bytes(std::span(golden))));

  // values chosen in code survive a write -> read round trip with their types
  std::vector<section> cfg{{"tuning", {{"gain", 0.1}, {"offset", std::int64_t{-40}}, {"mode", "fast"}}}};
  auto written = write_ini(cfg);
  auto back = ini_p(nm::from(*written));
  EXPECT(back && std::get<double>(back->value[0].entries[0].v) == 0.1);
  EXPECT(std::get<std::string>(back->value[0].entries[2].v) == "fast");
  std::puts("ini OK");
  return 0;
}
