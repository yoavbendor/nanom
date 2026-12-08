# Testing

How nanom is tested, how to run the tests quickly, and how to add one. Every test is a plain C++
program (or a Python oracle) registered with ctest: no framework.

## Run

```sh
cmake -B build -G Ninja && cmake --build build -j
ctest --test-dir build -L quick -j        # ~70 tests, a few seconds: the edit-compile-test loop
ctest --test-dir build -j                 # everything (~1 min): adds fuzz smoke runs, oracles, benches
ctest --test-dir build -R craft           # by name (regex)
ctest --test-dir build -L fuzz            # by kind: strict, nogen, example, fuzz, bench, oracle
```

`-DNANOM_TEST_VARIANTS=OFF` skips building the `_strict` / `_nogen` copies of the unit tests (about
a fifth fewer compiles) for a faster local build. CI always builds them.

Tests that need an optional oracle (pyarrow, protobuf, cantools, pylance, Rust) skip themselves
(exit 77) when it is missing.

## What proves what

| area | tests | checked against |
|---|---|---|
| core combinators (`nom.hpp`) | `nanom_tests`, `nanom_dyn_tests`, `nanom_nom_parity_tests` | hand-written expectations; ports of the *behaviour* of Rust nom's own test files |
| structs, overlays, bit fields (`reflect.hpp`) | `nanom_tests`, `emit_fuzz` | random bytes: `emit(strct<T>(b)) == b` for every layout |
| writing structs (`emit.hpp`) | `nanom_emit_tests` (+ strict) | random bytes round trip for every layout kind; computed fields against a textbook IPv4/UDP packet; range errors |
| crafting (`craft.hpp`) | `nanom_craft_tests` (+ strict) | Eth/VLAN/IPv4/UDP/TLV round trip, RFC 768 checksum by hand, zero heap allocations |
| records (`record.hpp`), COBS/SLIP/HDLC framing, wire codecs, Arrow export, `testing.hpp` | `nanom_extensions_tests` (+ strict) | parse ↔ emit round trips, encode ↔ decode of every framing, Arrow C Data layout |
| checksums (`checksum.hpp`) | `nanom_checksum_tests` (+ strict) | byte-pair RFC 1071 reference; AUTOSAR check values; bit-at-a-time CRC reference on random data |
| memory safety | `nanom_memory_safety_tests`, `nanom_generation_tests`, gap tests, strict-rejects (compile must fail) | documented hazards in [THREAT_MODEL.md](THREAT_MODEL.md) |
| streaming | `nanom_streaming_safety_tests`, `streaming_defrag_fuzz` | one-byte growth, refill boundaries |
| segmented input | `nanom_segmented_tests` | every segmentation of the same bytes agrees with contiguous input |
| Thrift / Parquet | `nanom_tagged_tests`, `nanom_tagged_encode_tests`, `thrift_fuzz`, `parquet_differential` | **pyarrow** writes real Parquet files |
| columnar kernels, codecs | `nanom_columnar_tests`, `nanom_columnar_encode_tests`, `columnar_fuzz`, `columnar_encode_fuzz`, `codec_differential` | reference kernels; **pyarrow**'s Snappy / LZ4 |
| protobuf | `nanom_protobuf_tests`, `protobuf_fuzz`, `protobuf_differential` | spec golden bytes; **Google's protobuf runtime** |
| FSST | `nanom_fsst_tests` | encoder output pinned to stored bytes, every malformed table refused |
| layouts, AUTOSAR signals, E2E | `nanom_layout_tests`, `nanom_layout_autosar_tests`, `layout_oracle`, `layout_autosar_oracle`, `layout_arrow_lance` | stdlib-only Python oracle; **cantools**; **pylance** |
| nanom_shark | `nanom_shark_*_tests`, golden JSON, `self_fuzz` | hand-checked fixtures, generated fragment patterns |
| docs | `recipes` (+ strict) | every code block in README and docs, compiled and run |
| public API | `nanom_api_surface` (+ strict) | fails to *compile* if a documented name changes |
| examples | `example_*` | each example checks its own output; the two-way gallery (PNG … SOME/IP-SD) also against bytes from an independent tool (Python zlib / wave / zipfile / configparser, mido, dnspython, scapy) |

Continuous fuzzing (libFuzzer, ASan+UBSan) of the pcap scan and L2–L4 walk runs in the **fuzz**
workflow; the `*_fuzz` ctest entries are fixed-seed smoke runs of the same properties.

## Write a test

Include `tests/check.hpp` and use its macros; a failed check prints one line and the program keeps
going, so one run shows every failure.

| macro | prints on failure |
|---|---|
| `CHECK(cond)` | the condition |
| `CHECK_EQ(a, b)` | both expressions and both values (`left 2, right 3`) |
| `CHECK_CONTAINS(str, "needle")` | the string searched |
| `SECTION("what this proves")` | tags the following failures with the sentence |
| `CHECK_ROUNDTRIP(parser, crafter_of, value)` | which step broke: crafting, parsing, leftover bytes, value, re-crafted bytes |
| `CHECK_BYTES_ROUNDTRIP(parser, crafter_of, bytes)` | the same, starting from known bytes; hex of both on a mismatch |

The two round-trip checks are the quickest way to prove a format works both ways. For a described
fixed-layout struct, the library's own `nm::test::check_roundtrip<T>()` (`<nanom/testing.hpp>`) goes
further: random values, every too-small output buffer, every truncated input, and the computed
fields. That one is public API, for your tests too.

<!-- snippet: tests/recipes.cpp#roundtrip_test -->
```cpp
static void test_roundtrip() {
  SECTION("vlan_tag survives struct -> bytes -> struct and bytes -> struct -> bytes");
  auto crafter = [](const vlan_tag& t) { return nc::put_struct(t); };
  CHECK_ROUNDTRIP(nm::strct<vlan_tag>(), crafter, vlan_tag{5, 0, 100, 0x0800});
  const std::array<std::uint8_t, 4> wire = {0xA0, 0x64, 0x08, 0x00};
  CHECK_BYTES_ROUNDTRIP(nm::strct<vlan_tag>(), crafter, wire);
}
```

A new test file starts with the SPDX line and two or three lines saying **what it proves and against
which reference**. Register it in `CMakeLists.txt` with `nanom_exe` + `add_test`, and also with
`nanom_exe_strict` (and `nanom_exe_generation(... 0 ...)` if it touches `bytes` or views) for the
`_strict` / `_nogen` variants. It is labelled `quick` automatically unless its name marks it as an
oracle, fuzz or bench run.
