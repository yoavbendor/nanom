# Parse MIDI track events

Implement, in `solution.hpp`:

```cpp
struct midi_event { std::uint32_t delta; std::array<std::uint8_t, 3> msg; };

// A simplified MIDI track body: repeated (delta-time, 3-byte message) until the end of the input.
// delta-time is a MIDI variable-length quantity: 1 to 4 bytes, big-endian groups of 7 bits, the high
// bit set on every byte except the last (00 -> 0, 81 00 -> 128, FF FF FF 7F -> 0x0FFFFFFF).
// Return std::nullopt if the input does not split exactly into such events or a quantity is longer
// than 4 bytes.
std::optional<std::vector<midi_event>> parse_midi(std::span<const std::byte> track);
```
