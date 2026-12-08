#pragma once
#include <charconv>
#include <optional>
#include <string_view>
#include <vector>

// Whitelist chars first: from_chars-based nanom::double_ would accept inf/nan, which we must reject.
inline std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text) {
  if (text.empty()) return std::nullopt;
  if (text.back() == '\n') text.remove_suffix(1);
  if (text.empty()) return std::nullopt;
  std::vector<std::vector<double>> rows;
  std::size_t pos = 0;
  while (true) {
    std::size_t end = text.find('\n', pos);
    std::string_view line = text.substr(pos, end == std::string_view::npos ? end : end - pos);
    if (line.empty()) return std::nullopt;
    std::vector<double> row;
    std::size_t p = 0;
    while (true) {
      std::size_t c = line.find(',', p);
      std::string_view tok = line.substr(p, c == std::string_view::npos ? c : c - p);
      if (tok.empty()) return std::nullopt;
      for (char ch : tok) {
        bool ok = (ch >= '0' && ch <= '9') || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E';
        if (!ok) return std::nullopt;
      }
      if (tok.front() == '+') return std::nullopt;
      double v = 0;
      auto r = std::from_chars(tok.data(), tok.data() + tok.size(), v);
      if (r.ec != std::errc{} || r.ptr != tok.data() + tok.size()) return std::nullopt;
      row.push_back(v);
      if (c == std::string_view::npos) break;
      p = c + 1;
    }
    rows.push_back(std::move(row));
    if (end == std::string_view::npos) break;
    pos = end + 1;
  }
  return rows;
}
