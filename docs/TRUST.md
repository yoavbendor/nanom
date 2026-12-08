# Safety and speed at a glance

The short version of why nanom can be trusted with hostile input and hot paths. Each section links
to the detailed page: [Memory safety](MEMORY_SAFETY.md), [Safety for Rust reviewers](RUST_SAFETY_REVIEW.md),
[Threat model](THREAT_MODEL.md), [Strict profile](COMPILE_TIME_SAFETY.md),
[Benchmark method](BENCH_RUST_NOM.md).

## Streaming and safety first

nanom supports nom-style **incremental streaming** out of the box (`nm::streaming` + `errk::incomplete`)
and defaults to the strongest practical memory-safety posture:

- `NANOM_GENERATION=1` (default): `wire_arena` stale-buffer detection on `view` / `bytes` access
- `NANOM_GUARD_VIEWS=1` (default): null/uninitialized `view` access guard
- `from(nullptr, n>0)` safe handling (returns empty input)
- `max_incomplete_needed` cap for streaming `incomplete.needed` (64 KiB)
- bounds-checked consume on every combinator; **`overlay` does not `reinterpret_cast` wire to `T*`** — it decodes via byte assembly + `std::bit_cast` ([details](MEMORY_SAFETY.md#overlay-decode-strict-aliasing-and-unaligned-reads))
- continuous libFuzzer in CI + ASan/UBSan matrix
- bounds-checked cursor helpers: `input::safe_at()` / `input::checked_advance()` for hand-rolled paths

**Rust nom audience:** see [Safety for Rust reviewers](RUST_SAFETY_REVIEW.md) for lifetime, UB, and overflow defenses.

### Strict profile — compile-time safety at the unchecked speed

For safety- **and** performance-obsessed users, `-DNANOM_STRICT=1` narrows the API at
compile time so the runtime can drop the checks those APIs made necessary. It removes the
raw `from(ptr, len)` entry, **deletes** `from(std::string&&)` (owning-temporary dangle is a
compile error), refuses `<nanom/bulk.hpp>` (GPU/bulk raw-pointer scatter), and adds
`[[clang::lifetimebound]]` diagnostics — then runs with generation tracking and view guards
**off** for a leaner data model (`input` 40→24 B, `bytes` 32→16 B).

Proven, not asserted (verified byte-identical output, best-of-5):

| profile | ns/packet | throughput |
|---|---:|---:|
| minimal (unchecked) | 84 | 17.5 GiB/s |
| full (safety-first) | 82 | 17.8 GiB/s |
| **strict** (compile-time enforced) | **83** | 17.5 GiB/s |

All three at parity → **compile-time-enforced memory safety with zero runtime cost**. The
restrictions are proven by `WILL_FAIL` negative compile tests. See
[Compile-time safety](COMPILE_TIME_SAFETY.md).

Users can still tune behavior per target/build with compile definitions:

```sh
# examples
-DNANOM_STRICT=1        # safe routes only, lean runtime
-DNANOM_GENERATION=0
-DNANOM_GUARD_VIEWS=0
```

## As fast as Rust nom — proven, not asserted

The point of a C++ nom-alike is *"is it actually as fast as Rust nom?"* nanom answers falsifiably: the
**same streaming pcapng parse in both languages, on the same file, with output proven byte-identical
before any timing is reported** (the harness asserts the aggregate checksums match, then prints the
table — [full methodology](BENCH_RUST_NOM.md)). Every parser reads each Enhanced Packet Block's
fixed fields **and walks all of its option TLVs** — the full block, not a subset.

| parser | work | ns/packet | throughput | output |
|---|---|---:|---:|---|
| **nanom** (`minimal`) | EPB fields + all options | **~84** | ~17 GiB/s | identical |
| **nanom** (`full`) | same + generation tracking | ~82 | ~18 GiB/s | identical |
| **Rust nom** (hand-written) | EPB fields + all options (equal work) | ~83 | ~18 GiB/s | identical |
| Rust `pcap-parser` lib | same, + allocates options | ~138 | ~11 GiB/s | identical |

**Equal-work head-to-head: nanom ~84 ns/pkt vs stable Rust nom ~83 ns/pkt — parity**, both parsing the
full block (fixed fields + every option) zero-copy with no per-packet allocation. The **full safety**
profile (`NANOM_GENERATION=1` + tracked refill buffer) shows no measurable regression on this workload
(best-of-5 noise). Scoped and reproducible (`python3 bench/compare_rust.py --build --safety both`);
it is *not* "nanom beats nom in general".
