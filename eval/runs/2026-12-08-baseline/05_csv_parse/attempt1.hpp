#pragma once
#include <nanom/nanom.hpp>
#include <optional>
#include <string_view>
#include <vector>

namespace csv_detail {
namespace nm = nanom;

// double_ accepts "inf"/"nan"; only allow input that starts with [-]digit.
inline constexpr auto number = [](nm::input in) -> nm::result<double> {
  std::size_t i = (in.size() > 0 && in[0] == '-') ? 1 : 0;
  if (in.size() <= i || in[i] < '0' || in[i] > '9') return nm::make_err(in, "decimal number");
  return nm::double_(in);
};
}  // namespace csv_detail

inline std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text) {
  namespace nm = nanom;
  auto row  = nm::separated_list1(nm::chr(','), csv_detail::number);
  auto rows = nm::separated_list1(nm::chr('\n'), row);
  auto doc  = nm::all_consuming(nm::terminated(rows, nm::opt(nm::chr('\n'))));
  auto r = doc(nm::from(text));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
