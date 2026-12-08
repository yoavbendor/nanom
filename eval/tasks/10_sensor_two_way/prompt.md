# Encode and decode a sensor frame

Implement, in `solution.hpp`:

```cpp
struct sensor_frame {
  std::uint8_t                 node;
  std::optional<std::uint32_t> timestamp;
  std::vector<std::int16_t>    samples;     // at most 255
};

// Wire format: sync bytes AA 55; node (u8); flags (u8, bit 0 set = timestamp present, other bits 0);
// timestamp (u32 big-endian, only if present); count (u8); count samples (i16 big-endian);
// CRC-16/MODBUS (poly 0x8005 reflected, init 0xFFFF) over every byte from node to the last sample,
// stored LITTLE-endian.
std::vector<std::byte> encode_sensor(const sensor_frame& f);

// std::nullopt on a wrong sync, a truncated frame, a wrong CRC or trailing bytes.
std::optional<sensor_frame> decode_sensor(std::span<const std::byte> wire);
```
