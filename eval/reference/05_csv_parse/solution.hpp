#pragma once
#include <nanom/nanom.hpp>
#include <optional>
#include <string_view>
#include <vector>
namespace nm = nanom;

inline std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text) {
  auto row  = nm::separated_list1(nm::chr(','), nm::double_);
  auto rows = nm::terminated(nm::separated_list1(nm::chr('\n'), row), nm::opt(nm::chr('\n')));
  auto r = nm::all_consuming(rows)(nm::from(text));
  if (!r) return std::nullopt;
  return std::move(r->value);
}
