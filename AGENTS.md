# Working on nanom

For people and coding agents changing nanom itself. To *use* nanom, start with
[docs/getting-started.md](docs/getting-started.md), [docs/RECIPES.md](docs/RECIPES.md) and
[docs/GOTCHAS.md](docs/GOTCHAS.md), or the drop-in skill [skills/nanom/SKILL.md](skills/nanom/SKILL.md).

## What is where

| path | what |
|---|---|
| `include/nanom/` | the library, header-only. Five layers (`python3 tools/metrics.py` lists them): core parser (`nom.hpp`), structs and schemas (`reflect.hpp`, `schema.hpp`, `soa.hpp`, ...), write and craft (`emit.hpp`, `craft.hpp`, `record.hpp`, ...), data formats, domain modules. Every header is in [docs/HEADERS.md](docs/HEADERS.md). |
| `include/nanom_shark/`, `include/nanom/formats/`, `include/nanom/layout/` | domain modules. **Other repositories (nanolance, nanowire, nanocraft) include these paths directly: never move or rename them without a forwarding header at the old path.** |
| `tests/` | one test program per header or feature, plain macros from `tests/check.hpp` (`CHECK`, `CHECK_EQ`, `CHECK_ROUNDTRIP`, ...), no framework. `tests/recipes.cpp` holds every code block shown in README and docs. `tests/api_surface.cpp` pins the public API. Map and how-to: [docs/TESTING.md](docs/TESTING.md). |
| `examples/` | complete, self-checking programs ([examples/README.md](examples/README.md)) |
| `bench/`, `fuzz/` | benchmarks (`python3 bench/collect.py build`) and libFuzzer targets |
| `tools/` | `metrics.py` (size and complexity ratchet), `check_snippets.py` (docs = compiled code), `amalgamate.py` (single header), `gen_llms.py` (`llms-full.txt`), `make_godbolt.py`, `build_pitch_deck.sh`, `nanom_layout.cpp` (CLI) |
| `docs/` | the MkDocs site (nav in `mkdocs.yml`); `DESIGN.md` at the root is copied in as `design.md` |

## Build and test

```sh
cmake -B build -G Ninja && cmake --build build -j && ctest --test-dir build -j
ctest --test-dir build -R recipes            # one test by name (regex)
ctest --test-dir build -L quick -j           # the fast loop: ~70 tests, a few seconds
python3 tools/metrics.py --check             # no new function over 60 lines / complexity 15
python3 tools/check_snippets.py              # README/docs code blocks match tests/recipes.cpp
```

A Debug build of everything takes about 2.5 min on 4 cores; the full ctest run about 60 s, of which
`layout_oracle`, `columnar_encode_fuzz` and `bench_smoke_safety` take ~105 s of CPU between them.
Tests skip themselves (exit 77) when an optional oracle (pyarrow, protobuf, cantools, Rust) is missing.

Many tests are built three ways: default, `_strict` (`-DNANOM_STRICT=1`: the compile-time-safe API
subset) and `_nogen` (`NANOM_GENERATION=0`). Code must compile and pass in all three
(`-DNANOM_TEST_VARIANTS=OFF` skips the copies for a faster local build; CI always builds them).

Reproduce CI modes locally:

```sh
cmake -B b -DNANOM_WERROR=ON                          # warnings are errors (CI default)
cmake -B b -DNANOM_SANITIZER=address,undefined        # or =thread
cmake -B b -DCMAKE_CXX_COMPILER=clang++-18 -DCMAKE_CXX_FLAGS=-stdlib=libc++ -DCMAKE_EXE_LINKER_FLAGS=-stdlib=libc++   # libc++ (macOS stdlib)
cmake -B b -DNANOM_BUILD_FUZZERS=ON -DCMAKE_CXX_COMPILER=clang++-18
cmake -B b -DNANOM_CXX26_REFLECTION=ON -DCMAKE_CXX_COMPILER=<clang-p2996>/bin/clang++
python3 bench/collect.py b                             # benchmark numbers as JSON
python3 bench/compare_rust.py --build --safety both    # vs Rust nom, output checked identical
```

CI (`.github/workflows/`):

| workflow | what it does |
|---|---|
| **ci** | full `ctest` across `{g++-13, g++-14, clang-18} × {Debug, Release}` with `-Werror`, plus clang-18 with libc++ (the macOS standard library); safety-first, strict profile, ASan+UBSan and TSan runs; installed-package `find_package` consumer; the downstream repositories; each header compiles standalone; amalgamation + `llms-full.txt`; metrics and doc snippets; macOS, extra warnings, clang-tidy, coverage and C++26 reflection as advisory jobs |
| **fuzz** | coverage-guided libFuzzer over the pcap scan + L2–L4 walk (ASan+UBSan), 2 min per push, 15 min nightly |
| **bench** | Release benchmarks tracked over time with regression alerts |
| **bench-rust** | nanom vs Rust nom on streaming pcapng, identical output asserted (advisory) |
| **pages** | builds the docs site, API reference, `nanom-single.hpp` and `llms-full.txt` on `main` |

## Rules

1. **Read headers never include write headers** ("Rule Zero"): `nanom.hpp`, `nom.hpp`, `reflect.hpp`
   and the other read headers must not pull in `emit.hpp`, `craft.hpp`, `*_encode.hpp`.
2. **Every header compiles on its own** (the `header-selfcontained` CI job) and depends only on
   headers in the same or a lower layer. `nom.hpp` depends on `prelude.hpp` and `generation.hpp` only.
3. **No dependencies** beyond the C++23 standard library. gcc ≥ 13 and clang ≥ 18 must both work.
4. **Small functions**: `tools/metrics.py --check` fails on any new function over 60 lines or
   complexity 15. Existing ones are listed in `tools/metrics_budget.json`; that list may only shrink
   (`--update-budget` after a refactor). A function that is long for a good reason (a table, a
   state machine) can be argued for in review.
5. **Docs show only compiled code.** A C++ block in README.md or docs/ that is not illustrative must
   be a `<!-- snippet: file#name -->` region of a compiled source (`tests/recipes.cpp`, an example);
   edit the source, then `python3 tools/check_snippets.py --write`.
6. **No public API removal or signature change** without updating `tests/api_surface.cpp`, which
   fails to compile otherwise. Adding is fine.
7. **No speed regressions**: the bench job alerts; `bench/compare_rust.py --max-overhead 1.20` gates
   the safety profiles.
8. **Advanced C++** at a spot readers may not know gets a one-line `// [adv:name]` comment pointing
   at [docs/ADVANCED_CPP.md](docs/ADVANCED_CPP.md) (add an entry there if the name is new).

## Adding a module

- [ ] header in the right layer and directory, SPDX line, a top comment saying what it is for
- [ ] a tier entry in `TIERS` in `tools/metrics.py` (`--check` fails on an unknown header)
- [ ] a test file registered in `CMakeLists.txt` (default + `_strict`, + `_nogen` if it touches
      `bytes`/views), and, if there is a reference implementation, a differential test
- [ ] a row in [docs/HEADERS.md](docs/HEADERS.md) and a line in `llms.txt`
- [ ] if it reads a format: its writer, or a line under "Read-only today" in
      [docs/CRAFTING.md](docs/CRAFTING.md)
- [ ] public names added to `tests/api_surface.cpp`

## Maintainer tasks

- **Compiler Explorer link**: `python3 tools/make_godbolt.py` prints a `godbolt.org/z/…` permalink
  for `try/godbolt.cpp` + the amalgamated header; put it on the "Compiler Explorer tour" line in
  README.md.
- **Single header**: `python3 tools/amalgamate.py --out nanom-single.hpp` (generated, gitignored).
- **LLM context**: `python3 tools/gen_llms.py` writes `llms-full.txt` (generated, gitignored);
  `llms.txt` is curated by hand.
- **Pitch deck**: `./tools/build_pitch_deck.sh out.html` (self-contained, no network).
