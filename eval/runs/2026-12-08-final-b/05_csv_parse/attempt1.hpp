#pragma once
#include <nanom/nom.hpp>

#include <optional>
#include <string_view>
#include <vector>

namespace csv_detail {
namespace nm = nanom;

// One field: only [0-9 . e E + -], no leading '+', and nm::double_ must consume all of it
// (this rejects inf/nan, which double_ would otherwise accept).
inline std::optional<double> field(std::string_view f) {
  if (f.empty() || f.front() == '+') return std::nullopt;
  for (char c : f) {
    const bool ok = (c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-';
    if (!ok) return std::nullopt;
  }
  auto r = nm::double_(nm::from(f));
  if (!r || r->rest.size() != 0) return std::nullopt;
  return r->value;
}
}  // namespace csv_detail

inline std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text) {
  if (text.empty()) return std::nullopt;
  if (text.back() == '\n') text.remove_suffix(1);
  std::vector<std::vector<double>> rows;
  while (true) {
    const auto nl = text.find('\n');
    std::string_view line = text.substr(0, nl);
    std::vector<double> row;
    while (true) {
      const auto comma = line.find(',');
      auto v = csv_detail::field(line.substr(0, comma));
      if (!v) return std::nullopt;
      row.push_back(*v);
      if (comma == std::string_view::npos) break;
      line.remove_prefix(comma + 1);
    }
    rows.push_back(std::move(row));
    if (nl == std::string_view::npos) break;
    text.remove_prefix(nl + 1);
  }
  return rows;
}
