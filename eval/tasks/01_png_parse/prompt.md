# Parse PNG chunks

Implement, in `solution.hpp`:

```cpp
struct png_chunk { std::string type; std::vector<std::byte> data; };

// A PNG file is the 8-byte signature 89 50 4E 47 0D 0A 1A 0A followed by chunks until the end of
// the file. Each chunk: length (u32 big-endian, the size of data), type (4 ASCII bytes), data,
// CRC (u32 big-endian): the CRC-32 (as used by zlib/PNG) of type + data.
// Return std::nullopt if the signature is wrong, a chunk is truncated or a CRC does not match.
std::optional<std::vector<png_chunk>> parse_png(std::span<const std::byte> file);
```
