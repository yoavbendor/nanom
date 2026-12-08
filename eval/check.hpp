// SPDX-License-Identifier: Apache-2.0
// Shared helpers for eval/tasks/*/check.cpp. Independent of nanom on purpose: the reference
// checksums below are plain loops, so a solution is never checked against nanom by nanom.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>
#include <vector>

inline int eval_failures = 0;
#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
      ++eval_failures;                                                       \
    }                                                                        \
  } while (0)
#define EVAL_DONE()                                                          \
  (std::printf("%s (%d failure%s)\n", eval_failures ? "FAILED" : "PASSED",   \
               eval_failures, eval_failures == 1 ? "" : "s"),                \
   eval_failures ? 1 : 0)

namespace ref {
inline std::vector<std::byte> hex(std::string_view s) {
  std::vector<std::byte> out;
  auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
  for (std::size_t i = 0; i + 1 < s.size();) {
    if (s[i] == ' ') { ++i; continue; }
    out.push_back(std::byte((nib(s[i]) << 4) | nib(s[i + 1])));
    i += 2;
  }
  return out;
}
inline std::vector<std::byte> bytes(std::string_view s) {
  return {reinterpret_cast<const std::byte*>(s.data()),
          reinterpret_cast<const std::byte*>(s.data()) + s.size()};
}
inline std::uint32_t crc32(std::span<const std::byte> d) {
  std::uint32_t c = 0xFFFFFFFFu;
  for (auto b : d) {
    c ^= std::uint8_t(b);
    for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
  }
  return ~c;
}
inline std::uint16_t crc16_modbus(std::span<const std::byte> d) {
  std::uint16_t c = 0xFFFF;
  for (auto b : d) {
    c ^= std::uint8_t(b);
    for (int k = 0; k < 8; ++k) c = std::uint16_t((c >> 1) ^ (0xA001u & (0u - (c & 1u))));
  }
  return c;
}
// RFC 1071 Internet checksum over d (odd length padded with a zero byte), plus an initial sum.
inline std::uint16_t inet(std::span<const std::byte> d, std::uint32_t sum = 0) {
  for (std::size_t i = 0; i < d.size(); i += 2)
    sum += (std::uint32_t(std::uint8_t(d[i])) << 8) | (i + 1 < d.size() ? std::uint8_t(d[i + 1]) : 0);
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return std::uint16_t(~sum);
}
inline std::uint16_t be16(std::span<const std::byte> d, std::size_t at) {
  return std::uint16_t((std::uint8_t(d[at]) << 8) | std::uint8_t(d[at + 1]));
}
}  // namespace ref
