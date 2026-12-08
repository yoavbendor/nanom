#pragma once
#include <nanom/nom.hpp>

#include <optional>
#include <string_view>
#include <vector>

inline std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text) {
  if (text.empty()) return std::nullopt;
  // double_ wraps std::from_chars, which also accepts "inf"/"nan"/"infinity"; restrict the alphabet first.
  for (char c : text) {
    const bool ok = (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E' ||
                    c == ',' || c == '\n';
    if (!ok) return std::nullopt;
  }
  std::vector<std::vector<double>> rows;
  nanom::input in = nanom::from(text);
  while (true) {
    std::vector<double> row;
    while (true) {
      auto r = nanom::double_(in);
      if (!r) return std::nullopt;
      row.push_back(r->value);
      in = r->rest;
      if (!in.empty() && *in.first == std::byte{','}) { in = in.advance(1); continue; }
      break;
    }
    rows.push_back(std::move(row));
    if (in.empty()) break;
    if (*in.first != std::byte{'\n'}) return std::nullopt;  // e.g. "1e" leaves a stray 'e'
    in = in.advance(1);
    if (in.empty()) break;  // optional final newline
  }
  return rows;
}
