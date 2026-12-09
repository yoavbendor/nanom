---
title: nanom — parse and craft binary formats in C++23, the nom way
---

# nanom

**Parse and craft binary formats in C++23, with Rust [nom](https://github.com/rust-bakery/nom)'s
vocabulary.** Describe a header once as a plain struct and nanom reads it, writes it, checks it, and
turns many of them into Arrow columns. Header-only, no dependencies, zero-copy, and as fast as Rust nom
on an equal-work benchmark.

[Get started](getting-started.md){ .md-button .md-button--primary }
[Recipes](RECIPES.md){ .md-button .md-button--primary }
[Cheat sheet](CHEATSHEET.md){ .md-button }
[Crafting](CRAFTING.md){ .md-button }
[Safety and speed](TRUST.md){ .md-button }
[API reference](https://yoavbendor.github.io/nanom/api/){ .md-button }

<!-- snippet: tests/recipes.cpp#tour -->
```cpp
#include <nanom/nanom.hpp>
#include <nanom/craft.hpp>      // only if you also write bytes
namespace nm = nanom;
namespace nc = nanom::craft;

struct vlan_tag {                         // describe the wire format once, as a struct
  nm::ubits<3>          pcp;              // bit fields, network (msb0) order
  nm::ubits<1>          dei;
  nm::ubits<12>         vid;
  nm::be<std::uint16_t> eth_type;         // big-endian on the wire
};
NANOM_DESCRIBE(vlan_tag, pcp, dei, vid, eth_type);  // after the struct; not needed under C++26

bool tour() {
  // parse: bytes -> struct (or an error that points at the offending byte)
  const std::array<std::uint8_t, 4> wire = {0xA0, 0x64, 0x08, 0x00};
  nm::input in = nm::from(wire);
  auto r = nm::strct<vlan_tag>()(in);
  if (!r) { std::puts(r.error().render(in).c_str()); return false; }
  vlan_tag tag = r->value;                // tag.vid == 100, tag.eth_type == 0x0800

  // craft: struct -> bytes, with the same description
  tag.vid = 200;
  auto bytes = nc::to_vector(nc::put_struct(tag));                 // {0xA0, 0xC8, 0x08, 0x00}
  auto back  = nm::strct<vlan_tag>()(nm::from(*bytes));            // round trip
  return back && back->value.vid == 200u && back->value.eth_type == 0x0800;
}
```

Compose bigger formats with the nom names you already know:

<!-- snippet: tests/recipes.cpp#compose -->
```cpp
auto item = nm::pair(nm::u8, nm::length_data(nm::u8));          // type, len, value
auto msgs = nm::all_consuming(nm::many0(item));                  // ...to the end of the input
auto req  = nm::seq(nm::alt(nm::tag("GET"), nm::tag("POST")), nm::preceded(nm::space1, nm::take_until(" ")));
```

The examples on the Home, Recipes, Crafting and Extending pages are copied from code the test suite
compiles and runs.

## What's in the box

Five layers; take only what you use. Read headers never pull in the write side. Code lines exclude
comments and blanks (`python3 tools/metrics.py`); the [header map](HEADERS.md) lists every header.

| layer | you get | headers | code lines |
|---|---|---:|---:|
| **Core parser** | every nom combinator under its nom name, binary + text numbers, bits, varints, streaming, runtime-composed parsers (`dyn<T>`), parsing across split buffers | 6 | 3,006 |
| **Structs & schemas** | `strct<T>()` / zero-copy `overlay<T>()`, Arrow / Avro / JSON / CSV, columnar `soa<T>`, Arrow C Data export, `explain<T>()` debugging, round-trip property tests | 9 | 2,546 |
| **Write & craft** | write structs, compose frames, computed lengths and checksums, in-place patching, two-way variable-length records, CRCs, COBS/SLIP/HDLC | 6 | 2,298 |
| **Data formats** | Thrift compact and protobuf (read + write), Parquet / Lance metadata, columnar page codecs, Snappy / LZ4, FSST | 15 | 4,249 |
| **Domain modules** (optional) | JSONL layouts and AUTOSAR signals + E2E, `nanom_shark` (PCAP/PCAPNG, L2–L4, defrag, SOME/IP, gPTP, LLDP) | 32 | 6,125 |

## Why trust it

- **Safe by default**: bounds-checked reads, stale-buffer detection, a
  [strict profile](COMPILE_TIME_SAFETY.md) that turns misuse into compile errors at no runtime cost,
  continuous fuzzing and sanitizers. [Details](TRUST.md).
- **Fast, measured honestly**: the same streaming pcapng parse in nanom and Rust nom, output checked
  byte-identical before timing, ~84 vs ~83 ns/packet ([method](BENCH_RUST_NOM.md)).
- **Checked against other tools**: pyarrow, protobuf, cantools, autosar-e2e, scapy, and nom's own
  test suite ([parity audit](NOM_PARITY_AUDIT.md)).
- **Small functions**: CI blocks any new function over 60 lines or complexity 15.

## For AI assistants

[`llms.txt`](https://yoavbendor.github.io/nanom/llms.txt) is the index,
[`llms-full.txt`](https://yoavbendor.github.io/nanom/llms-full.txt) has the gotchas, recipes, docs
and the full single-file source in one fetch,
[`llms-mini.txt`](https://yoavbendor.github.io/nanom/llms-mini.txt) is the compact version for smaller
models (skill, gotchas, compiled recipes, cheat sheet), and
[`skills/nanom/SKILL.md`](https://github.com/yoavbendor/nanom/blob/main/skills/nanom/SKILL.md) is a
drop-in skill.
