#pragma once
// Parses CSV text of decimal numbers with nanom's nom.hpp combinators.
// Rows are separated by '\n' (one final '\n' optional), values by ','.

#include <nanom/nom.hpp>

#include <cmath>
#include <optional>
#include <string_view>
#include <vector>

// Rows separated by '\n' (a final '\n' is optional); values in a row separated by ','; every value
// is a decimal floating-point number such as 1, -2.5, 3e2, 0.25. No spaces, quotes or empty values.
// Return std::nullopt on anything else, including empty input.
inline std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text) {
  // double_ accepts inf/nan (from_chars does), so verify rejects non-finite values.
  // verify also keeps out overflowing exponents, since double_ reports out-of-range as an error.
  auto number = nanom::verify(nanom::double_, [](double d) { return std::isfinite(d); });
  // rows: number (',' number)* separated by '\n'; one optional trailing '\n';
  // all_consuming rejects any leftover input (e.g. "1,,2", "1,2\n\n", "1;2").
  auto csv_rows = nanom::all_consuming(nanom::terminated(
      nanom::separated_list1(nanom::chr('\n'),
                             nanom::separated_list1(nanom::chr(','), number)),
      nanom::opt(nanom::chr('\n'))));

  auto r = csv_rows(nanom::from(text));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
