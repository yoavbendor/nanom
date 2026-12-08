// SPDX-License-Identifier: Apache-2.0
// Shared by the two-way examples: golden bytes written as hex (produced by an independent tool,
// named in each example) and EXPECT, which prints the failed condition and makes main() return 1.
#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <span>
#include <string_view>
#include <vector>

#define EXPECT(cond)                                                        \
  do {                                                                      \
    if (!(cond)) {                                                          \
      std::printf("FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
      return 1;                                                             \
    }                                                                       \
  } while (0)

/// "89504e47 0d0a" -> bytes; spaces are ignored.
inline std::vector<std::byte> unhex(std::string_view h) {
  auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
  std::vector<std::byte> out;
  for (std::size_t i = 0; i + 1 < h.size(); ++i) {
    if (h[i] == ' ') continue;
    out.push_back(std::byte(nib(h[i]) << 4 | nib(h[i + 1])));
    ++i;
  }
  return out;
}

/// Byte-for-byte equality of two byte ranges.
inline bool same_bytes(std::span<const std::byte> a, std::span<const std::byte> b) {
  return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}
