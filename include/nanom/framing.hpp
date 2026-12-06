// SPDX-License-Identifier: Apache-2.0
// nanom/framing.hpp — serial / byte-stream packet framing codecs for UART, RS-485, and SPI streams:
//   - COBS (Consistent Overhead Byte Stuffing, 0x00 frame delimiter)
//   - SLIP (RFC 1055: END=0xC0, ESC=0xDB, ESC_END=0xDC, ESC_ESC=0xDD)
//   - HDLC (byte-oriented: FLAG=0x7E, ESC=0x7D, XOR 0x20)
//
// Each protocol provides:
//   - `<proto>_encode(payload, sink)` -> expected<std::size_t, encode_error> (writes framed bytes)
//   - `<proto>_decode(framed)`        -> expected<std::vector<std::byte>, error> (unstuffs payload)
//   - `<proto>_frame()`               -> streaming-aware nanom::Parser<std::vector<std::byte>>
//                                        (returns errk::incomplete when delimiter not yet received)
//
// Opt-in header (depends only on nom.hpp + sink.hpp).
#ifndef NANOM_FRAMING_HPP_INCLUDED
#define NANOM_FRAMING_HPP_INCLUDED

#include "nom.hpp"
#include "sink.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace nanom {

// ===========================================================================
// 1. COBS — Consistent Overhead Byte Stuffing (0x00 delimiter)
// ===========================================================================

/// Encode `payload` using COBS and write the stuffed bytes plus trailing 0x00 delimiter to `sink`.
template <byte_sink S>
expected<std::size_t, encode_error> cobs_encode(std::span<const std::byte> payload, S& sink,
                                                bool write_delimiter = true) {
  auto refuse = [] {
    return unexpected<encode_error>(encode_error{"sink refused COBS bytes", "cobs_encode", {}});
  };
  std::size_t written = 0;
  std::size_t i = 0;
  const std::size_t n = payload.size();
  // Emit blocks of up to 254 non-zero bytes preceded by their code byte (1..255).
  do {
    std::size_t start = i;
    while (i < n && i - start < 254 && payload[i] != std::byte{0}) ++i;
    const std::size_t block_len = i - start;
    const std::byte code = std::byte(std::uint8_t(block_len + 1));
    if (!sink.put(&code, 1)) return refuse();
    ++written;
    if (block_len > 0) {
      if (!sink.put(payload.data() + start, block_len)) return refuse();
      written += block_len;
    }
    if (block_len < 254 && i < n && payload[i] == std::byte{0}) {
      ++i;  // zero byte is implicitly represented by code < 255
      if (i == n) {
        // Trailing zero in payload requires a final code=1 block.
        const std::byte one{1};
        if (!sink.put(&one, 1)) return refuse();
        ++written;
      }
    }
  } while (i < n);

  if (write_delimiter) {
    const std::byte zero{0};
    if (!sink.put(&zero, 1)) return refuse();
    ++written;
  }
  return written;
}

/// Decode a COBS-stuffed frame (without the trailing 0x00 delimiter).
inline expected<std::vector<std::byte>, error> cobs_decode(std::span<const std::byte> stuffed) {
  std::vector<std::byte> out;
  out.reserve(stuffed.size());
  std::size_t i = 0;
  const std::size_t n = stuffed.size();
  while (i < n) {
    const std::uint8_t code = std::uint8_t(stuffed[i++]);
    if (code == 0) {
      return unexpected<error>(error{"cobs: unexpected zero byte", std::uint32_t(i - 1), 0, errk::err});
    }
    const std::size_t count = std::size_t(code - 1);
    if (i + count > n) {
      return unexpected<error>(error{"cobs: code exceeds frame length", std::uint32_t(i), 0, errk::err});
    }
    for (std::size_t k = 0; k < count; ++k) {
      if (stuffed[i + k] == std::byte{0}) {
        return unexpected<error>(error{"cobs: unexpected zero inside block", std::uint32_t(i + k), 0, errk::err});
      }
      out.push_back(stuffed[i + k]);
    }
    i += count;
    if (code < 0xFF && i < n) out.push_back(std::byte{0});
  }
  return out;
}

/// Streaming parser for one COBS frame terminated by 0x00. Consumes the delimiter.
inline auto cobs_frame() {
  return [](input in) -> result<std::vector<std::byte>> {
    const std::size_t n = in.size();
    std::size_t pos = 0;
    while (pos < n && in[pos] != 0) ++pos;
    if (pos == n) return make_incomplete(in, 1);
    auto decoded = cobs_decode(std::span<const std::byte>(in.first, pos));
    if (!decoded) {
      error e = decoded.error();
      e.offset += std::uint32_t(in.offset());
      return unexp(e);
    }
    return done{std::move(*decoded), in.advance(pos + 1)};
  };
}

// ===========================================================================
// 2. SLIP — Serial Line IP (RFC 1055)
// ===========================================================================

inline constexpr std::byte kSlipEnd{0xC0};
inline constexpr std::byte kSlipEsc{0xDB};
inline constexpr std::byte kSlipEscEnd{0xDC};
inline constexpr std::byte kSlipEscEsc{0xDD};

/// Encode `payload` using SLIP (leading END optional, trailing END always written).
template <byte_sink S>
expected<std::size_t, encode_error> slip_encode(std::span<const std::byte> payload, S& sink,
                                                bool leading_end = false) {
  auto refuse = [] {
    return unexpected<encode_error>(encode_error{"sink refused SLIP bytes", "slip_encode", {}});
  };
  std::size_t written = 0;
  if (leading_end) {
    if (!sink.put(&kSlipEnd, 1)) return refuse();
    ++written;
  }
  for (std::byte b : payload) {
    if (b == kSlipEnd) {
      const std::byte seq[2] = {kSlipEsc, kSlipEscEnd};
      if (!sink.put(seq, 2)) return refuse();
      written += 2;
    } else if (b == kSlipEsc) {
      const std::byte seq[2] = {kSlipEsc, kSlipEscEsc};
      if (!sink.put(seq, 2)) return refuse();
      written += 2;
    } else {
      if (!sink.put(&b, 1)) return refuse();
      ++written;
    }
  }
  if (!sink.put(&kSlipEnd, 1)) return refuse();
  return written + 1;
}

/// Decode a SLIP-escaped payload (without framing END bytes).
inline expected<std::vector<std::byte>, error> slip_decode(std::span<const std::byte> escaped) {
  std::vector<std::byte> out;
  out.reserve(escaped.size());
  for (std::size_t i = 0; i < escaped.size(); ++i) {
    if (escaped[i] == kSlipEnd) {
      return unexpected<error>(error{"slip: unexpected END byte", std::uint32_t(i), 0, errk::err});
    }
    if (escaped[i] == kSlipEsc) {
      if (i + 1 >= escaped.size()) {
        return unexpected<error>(error{"slip: truncated escape sequence", std::uint32_t(i), 0, errk::err});
      }
      const std::byte nxt = escaped[++i];
      if (nxt == kSlipEscEnd) out.push_back(kSlipEnd);
      else if (nxt == kSlipEscEsc) out.push_back(kSlipEsc);
      else return unexpected<error>(error{"slip: invalid escape byte", std::uint32_t(i), 0, errk::err});
    } else {
      out.push_back(escaped[i]);
    }
  }
  return out;
}

/// Streaming parser for one SLIP frame (skips any leading empty END delimiters, consumes trailing END).
inline auto slip_frame() {
  return [](input in) -> result<std::vector<std::byte>> {
    // Skip any leading END synchronization bytes (RFC 1055 double-END framing).
    while (!in.empty() && in.first[0] == kSlipEnd) in = in.advance(1);
    const std::size_t n = in.size();
    if (n == 0) return make_incomplete(in, 1);
    std::size_t pos = 0;
    while (pos < n && in.first[pos] != kSlipEnd) ++pos;
    if (pos == n) return make_incomplete(in, 1);
    auto decoded = slip_decode(std::span<const std::byte>(in.first, pos));
    if (!decoded) {
      error e = decoded.error();
      e.offset += std::uint32_t(in.offset());
      return unexp(e);
    }
    return done{std::move(*decoded), in.advance(pos + 1)};
  };
}

// ===========================================================================
// 3. HDLC — Byte-oriented framing (FLAG=0x7E, ESC=0x7D, XOR 0x20)
// ===========================================================================

inline constexpr std::byte kHdlcFlag{0x7E};
inline constexpr std::byte kHdlcEsc{0x7D};
inline constexpr std::uint8_t kHdlcXor = 0x20;

/// Encode `payload` using HDLC byte-stuffing wrapped in leading and trailing 0x7E flags.
template <byte_sink S>
expected<std::size_t, encode_error> hdlc_encode(std::span<const std::byte> payload, S& sink) {
  auto refuse = [] {
    return unexpected<encode_error>(encode_error{"sink refused HDLC bytes", "hdlc_encode", {}});
  };
  std::size_t written = 0;
  if (!sink.put(&kHdlcFlag, 1)) return refuse();
  ++written;
  for (std::byte b : payload) {
    if (b == kHdlcFlag || b == kHdlcEsc) {
      const std::byte seq[2] = {kHdlcEsc, std::byte(std::uint8_t(b) ^ kHdlcXor)};
      if (!sink.put(seq, 2)) return refuse();
      written += 2;
    } else {
      if (!sink.put(&b, 1)) return refuse();
      ++written;
    }
  }
  if (!sink.put(&kHdlcFlag, 1)) return refuse();
  return written + 1;
}

/// Decode an HDLC-escaped payload (between 0x7E flags).
inline expected<std::vector<std::byte>, error> hdlc_decode(std::span<const std::byte> escaped) {
  std::vector<std::byte> out;
  out.reserve(escaped.size());
  for (std::size_t i = 0; i < escaped.size(); ++i) {
    if (escaped[i] == kHdlcFlag) {
      return unexpected<error>(error{"hdlc: unexpected FLAG byte", std::uint32_t(i), 0, errk::err});
    }
    if (escaped[i] == kHdlcEsc) {
      if (i + 1 >= escaped.size()) {
        return unexpected<error>(error{"hdlc: truncated escape sequence", std::uint32_t(i), 0, errk::err});
      }
      out.push_back(std::byte(std::uint8_t(escaped[++i]) ^ kHdlcXor));
    } else {
      out.push_back(escaped[i]);
    }
  }
  return out;
}

/// Streaming parser for one HDLC frame delimited by 0x7E flags (skips repeated idle 0x7E flags).
inline auto hdlc_frame() {
  return [](input in) -> result<std::vector<std::byte>> {
    if (in.empty()) return make_incomplete(in, 1);
    if (in.first[0] != kHdlcFlag) return make_err(in, "hdlc: expected opening 0x7E flag");
    while (!in.empty() && in.first[0] == kHdlcFlag) in = in.advance(1);
    const std::size_t n = in.size();
    if (n == 0) return make_incomplete(in, 1);
    std::size_t pos = 0;
    while (pos < n && in.first[pos] != kHdlcFlag) ++pos;
    if (pos == n) return make_incomplete(in, 1);
    auto decoded = hdlc_decode(std::span<const std::byte>(in.first, pos));
    if (!decoded) {
      error e = decoded.error();
      e.offset += std::uint32_t(in.offset());
      return unexp(e);
    }
    return done{std::move(*decoded), in.advance(pos + 1)};
  };
}

}  // namespace nanom

#endif  // NANOM_FRAMING_HPP_INCLUDED
