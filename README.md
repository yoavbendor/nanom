# nanom

[![ci](https://github.com/yoavbendor/nanom/actions/workflows/ci.yml/badge.svg)](https://github.com/yoavbendor/nanom/actions/workflows/ci.yml) [![fuzz](https://github.com/yoavbendor/nanom/actions/workflows/fuzz.yml/badge.svg)](https://github.com/yoavbendor/nanom/actions/workflows/fuzz.yml) [![bench](https://github.com/yoavbendor/nanom/actions/workflows/bench.yml/badge.svg)](https://github.com/yoavbendor/nanom/actions/workflows/bench.yml) [![docs](https://img.shields.io/badge/docs-yoavbendor.github.io%2Fnanom-indigo)](https://yoavbendor.github.io/nanom/)

**Parse and craft binary formats in C++23, with Rust [nom](https://github.com/rust-bakery/nom)'s
vocabulary.** Describe a header once as a plain struct and nanom reads it, writes it, checks it, and
turns many of them into Arrow columns. Header-only, no dependencies, zero-copy, and as fast as Rust nom
on an equal-work benchmark.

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

**What nanom can parse, it can write.** Every parser building block has a crafter, a described
struct is written exactly as it is read, and the format modules are two-way; the few read-only ones
(compressors, some `nanom_shark` writers) are listed in [Read ↔ write symmetry](docs/SYMMETRY.md),
which a test keeps true.

Every C++ block in this README and in the [recipes](docs/RECIPES.md) is compiled and run by the
test suite. When a format is more than one struct, compose with the nom names you already know:

<!-- snippet: tests/recipes.cpp#compose -->
```cpp
auto item = nm::pair(nm::u8, nm::length_data(nm::u8));          // type, len, value
auto msgs = nm::all_consuming(nm::many0(item));                  // ...to the end of the input
auto req  = nm::seq(nm::alt(nm::tag("GET"), nm::tag("POST")), nm::preceded(nm::space1, nm::take_until(" ")));
```

## Get it

```sh
# CMake: add_subdirectory(nanom) + target_link_libraries(app PRIVATE nanom::nanom)
# or copy include/ into your project, or grab the single file nanom-single.hpp
g++-13 -std=c++23 -I nanom/include app.cpp        # gcc >= 13 or clang >= 18
```

No setup at all: the [Compiler Explorer tour](try/godbolt.cpp) runs in the browser
(`python3 tools/make_godbolt.py` mints the link). Under C++26 reflection (P2996) the `NANOM_DESCRIBE`
lines disappear: the struct *is* the description ([details](docs/P2996_COMPAT.md)).

## What's in the box

Five layers; take only what you use. Each header compiles on its own, and the read headers never pull
in the write side. Line counts are code lines (no comments or blanks), measured by
[`tools/metrics.py`](tools/metrics.py); the [header map](docs/HEADERS.md) lists every header.

<!-- metrics:begin -->
| layer | you get | headers | code lines |
|---|---|---:|---:|
| **Core parser** | every nom combinator under its nom name, binary + text numbers, bits, varints, streaming, runtime-composed parsers (`dyn<T>`), parsing across split buffers | 5 | 3,074 |
| **Structs & schemas** | `strct<T>()` / zero-copy `overlay<T>()`, Arrow / Avro / JSON / CSV, columnar `soa<T>`, Arrow C Data export, `explain<T>()` debugging, round-trip property tests | 9 | 2,555 |
| **Write & craft** | write structs, a crafter for every parser, compose frames (`+`, `framed_by`, `prefixed_with`, `each`), computed lengths and checksums (or wrong ones on purpose), in-place patching, two-way variable-length records, CRCs, COBS/SLIP/HDLC | 7 | 2,858 |
| **Data formats** | Thrift compact and protobuf (read + write), Parquet / Lance metadata, columnar page codecs, Snappy / LZ4, FSST | 15 | 4,291 |
| **Domain modules** | (optional) JSONL layouts and AUTOSAR signals + E2E, `nanom_shark` (PCAP/PCAPNG, L2–L4, defrag, SOME/IP, gPTP, LLDP) | 37 | 6,570 |
<!-- metrics:end -->

The parser core is one header, [`nom.hpp`](include/nanom/nom.hpp); `#include <nanom/nanom.hpp>`
gives you everything for reading, and `craft.hpp` / `emit.hpp` / `record.hpp` add writing.

## Why trust it

- **Safe by default.** Every read is bounds-checked; stale-buffer and null-view detection are on by
  default; the [strict profile](docs/COMPILE_TIME_SAFETY.md) turns misuse into compile errors at no
  runtime cost. Continuous fuzzing, ASan/UBSan/TSan in CI. [Safety at a glance](docs/TRUST.md).
- **Fast, measured honestly.** The same streaming pcapng parse in nanom and Rust nom, with
  byte-identical output checked before timing: ~84 vs ~83 ns/packet
  ([method](docs/BENCH_RUST_NOM.md)).
- **Checked against other tools.** Differential tests against pyarrow, protobuf, cantools,
  autosar-e2e, scapy and nom's own test suite ([parity audit](docs/NOM_PARITY_AUDIT.md)).
- **Small functions.** CI blocks any new function over 60 lines or complexity 15
  (`python3 tools/metrics.py`).

## Learn

| | |
|---|---|
| [Getting started](docs/getting-started.md) | install, first parser, safety knobs |
| [Recipes](docs/RECIPES.md) | TLV, dispatch, CRCs, computed fields, records, varints, streaming, text, columns |
| [Cheat sheet](docs/CHEATSHEET.md) | every nom name → nanom name → crafting counterpart |
| [Crafting](docs/CRAFTING.md) | writing and patching frames, what is two-way today |
| [Gotchas](docs/GOTCHAS.md) | the mistakes people (and AIs) make first |
| [Extending](docs/EXTENDING.md) | your own parser, crafter, wire type or sink, in a few lines each |
| [Examples](examples/) | read **and** write PNG, WAV, MIDI, MQTT, INI, DNS (name compression), ZIP, IPv4 fragments, SOME/IP-SD, bad packets, each checked against an independent tool; plus Ethernet → UDP, ELF, FAT16, AUTOSAR + E2E, Parquet metadata |
| [Design](DESIGN.md) | the model, the layers, what was borrowed from where |
| [Python](bindings/python/) | parse in C++, hand Python a zero-copy Arrow table (~35× dpkt) |

**For AI assistants:** [`llms.txt`](llms.txt) (index), `llms-full.txt` on the
[docs site](https://yoavbendor.github.io/nanom/llms-full.txt) (everything in one fetch),
[`llms-mini.txt`](https://yoavbendor.github.io/nanom/llms-mini.txt) (skill, gotchas, recipes; for smaller models),
[`skills/nanom/SKILL.md`](skills/nanom/SKILL.md) (a drop-in skill) and [`AGENTS.md`](AGENTS.md)
(working on nanom itself). In the [AI first-try benchmark](eval/README.md#results), fresh agents with
only the docs and no compiler wrote ten parsers and crafters (PNG, DNS, IPv4, MIDI, CSV, MQTT, UDP,
...). All ten compiled and passed on the first attempt in runs A and B. In run C, two failed on
one library limitation, which has since been fixed.

## Build and test

```sh
cmake -B build && cmake --build build -j && ctest --test-dir build -j
```

CI runs gcc 13/14 and clang 18 in Debug and Release with `-Werror`, sanitizers, fuzzing, benchmarks,
an installed-package consumer and the downstream projects; [`AGENTS.md`](AGENTS.md) lists the jobs
and how to reproduce each locally.

Licensed under [Apache-2.0](LICENSE): see [NOTICE](NOTICE) and [THIRD-PARTY.md](THIRD-PARTY.md). The
library depends on the C++ standard library only.
