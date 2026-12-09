#pragma once

#include <nanom/nom.hpp>

#include <optional>
#include <string_view>
#include <vector>

namespace csv_parse_detail {

namespace nm = nanom;

// Rows of finite decimal numbers: rows separated by '\n' (one final '\n' allowed), values by ','.
// finite_double rejects inf and nan; all_consuming rejects any trailing bytes.
inline constexpr auto number = nm::finite_double;

inline constexpr auto csv_rows = nm::all_consuming(nm::terminated(
    nm::separated_list1(nm::chr('\n'), nm::separated_list1(nm::chr(','), number)),
    nm::opt(nm::chr('\n'))));

}  // namespace csv_parse_detail

// Rows separated by '\n' (a final '\n' is optional); values in a row separated by ','; every value
// is a decimal floating-point number such as 1, -2.5, 3e2, 0.25. No spaces, quotes or empty values.
// Return std::nullopt on anything else, including empty input.
inline std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text) {
  auto r = csv_parse_detail::csv_rows(nanom::from(text));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
