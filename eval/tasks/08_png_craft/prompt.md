# Write a PNG chunk stream

Implement, in `solution.hpp`:

```cpp
struct png_chunk { std::string type; std::vector<std::byte> data; };

// Write the 8-byte PNG signature 89 50 4E 47 0D 0A 1A 0A, then every chunk as: length (u32
// big-endian, the size of data), type (4 ASCII bytes), data, CRC (u32 big-endian): the CRC-32 (as
// used by zlib/PNG) of type + data.
std::vector<std::byte> write_png(const std::vector<png_chunk>& chunks);
```
