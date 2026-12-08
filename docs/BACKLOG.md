# Backlog

Ideas that came up and were deliberately not done yet. Each entry says what is missing today, why
it would matter, and the smallest next step. Nothing here is promised; an entry moves into a PR when
a real use case asks for it.

## 1. Arrow → `soa<T>` → craft (the reverse of the Arrow export)

**Today.** The read direction is complete: parse → `soa<T>::push` → `nanom/arrow.hpp` exports Arrow
without copying. Nothing goes the other way:

- there is no Arrow importer: nothing in `include/` reads an `ArrowArray` / `ArrowSchema`;
- `soa<T>` cannot give a row back: it has `push`, `for_each_chunk` and `chunk_at`, but no `row(i)`.

The struct → bytes step exists (`emit`, `craft`, `record_rules`). [SYMMETRY.md](SYMMETRY.md) lists
`soa.hpp` and `arrow.hpp` as outputs, not wire formats, so `check_symmetry.py` does not ask for a
writer.

**Is it needed?** Not yet. No repository in the family (nanom, nanowire, nanocraft, nanolance) turns
Arrow into packets today; symmetry is the only reason so far. It would matter when the table is what
gets edited and the original capture is gone or no longer fits:

- a recording stored in Lance or Parquet (nanolance), filtered, anonymised or changed in
  pandas/polars, then sent again as packets;
- test scenarios (sensor traces, a fuzzing corpus) produced as tables and turned into a pcap.

**Steps, smallest first.**

1. `soa<T>::row(i)` and `for_each_row`: rebuild `T` from the leaf columns, the inverse of `push`.
   Bit fields are widened when pushed, so a value too wide for its field must be an error on the way
   back. This alone gives columns → structs → `craft` → bytes.
2. `import_arrow<T>(ArrowSchema*, ArrowArray*) -> result<soa<T>>` (or an `ArrowArrayStream` reader).
   - Check names and format strings against what the export produces for `T`.
   - Refuse nulls, or map them to a chosen default.
   - Copy the buffers into `soa` chunks; zero-copy can come later.
3. Round-trip test: parse → `soa` → export → import → rows → craft returns the original bytes. Run
   it on a `nanom_shark` table, on a recipe struct, and on a pyarrow-built table as an independent
   source.
4. Optional: `layout::plan` encoding from Arrow columns. Today `plan.encode` takes `signal_value`s.

Until then, say in [SYMMETRY.md](SYMMETRY.md) that the Arrow export is one-way.

## 2. Parse and craft in one pass: edit captures and live streams by field name

**Goal.** An editcap / tcprewrite for every PDU nanom can decode:

- read a capture or a live stream;
- set fields by name (`"ipv4.dst"`, `"someip.session_id"`, `"sensor.ts"`);
- fix every length and checksum the edit affects;
- write the result or send it.

**Today: fixed stacks work, in nanocraft.** `nanocraft/replay.hpp` does this for packets that match
a fixed header stack:

- `capture_reader` reads pcap and pcapng without copying.
- `replay(reader, sink, {.speed = s}, rewrite)` replays with the original timing, a scaled timing,
  or as fast as possible.
- Inside the rewrite callback, `shape.matches(pkt)` and `frame_ref(shape, pkt).set<"layer.field">(v)`
  patch the copy. IPv4 and UDP checksums are updated incrementally (RFC 1624).
- The sink writes pcap or pcapng, or sends through an AF_PACKET TX ring or `sendmmsg`.

The rewrite runs after the replay has waited for the packet's send time and just before the sink.
A timestamp written there is the real send time, within the spin window (`replay_stats::max_late_ns`
reports the worst lateness).

Any `NANOM_DESCRIBE`d struct can be a nanocraft layer, so an application payload can be patched by
name too.

**Use case that already works: sensor simulation.** A predefined stream is replayed, and each frame
gets a real-time timestamp (and, for example, a renumbered sequence) just before it is sent.

- Stack: `eth / ipv4 / udp / sensor_rec`.
- `replay` runs at speed 1.
- The rewrite does `f.set<"sensor.ts">(now)`; the UDP checksum stays correct.

Smallest next step: a nanocraft example (`examples/sensor_replay`) that does exactly this. Write to
pcapng and check that the checksums are valid and the timestamps increase, close to the schedule.

**What is missing for "every PDU".**

| piece | gap |
|---|---|
| field name → bit offset, width, byte order inside a known struct | Exists at compile time (`describe<T>`, `field_bit_offsets<T>()`, `set<"f">`). The runtime `schema_field` has name, kind and bit width, but no bit offset. |
| which struct sits at which byte offset in *this* packet | Decided at runtime (EtherType, IP protocol, port, SOME/IP service). `nanom_shark`'s decode walk knows it but does not expose a (layer, struct, offset) list to edit through. |
| cross-layer fix-ups | Editing `ipv4.src` also changes the UDP checksum (pseudo-header) and the IPv4 header checksum. `computed<T>` covers rules inside one struct. nanocraft has the cross-layer rules, but only for fixed stacks. |
| variable layouts | IPv4 options, several VLAN tags, TLV lists (LLDP), SOME/IP-SD entries. `record_rules` handles them per struct, but nothing ties them into one packet. |

**What C++26 reflection gives, and what it doesn't.** Reflection gives the first row without a
registration line per struct, so a runtime setter can be generated for every struct. `describe<T>`
already allows the same in C++23, and nanom builds both ways, so the design must not depend on
reflection. Reflection does not give the other three rows: they are runtime dispatch and protocol
rules, not field names.

**Steps.**

1. Add bit offsets to `schema_field`, filled the same way from reflection or the macro. Then add a
   runtime setter, `set(field_name, value)` on a struct view built from that schema; it should be
   range-checked like `mut_view::set`.
2. Have `nanom_shark`'s decode walk record each layer's struct and byte offset, so a path like
   `"udp.dst"` resolves at runtime.
3. Add a fix-up pass after edits: run each layer's `recompute()` from the innermost layer outward,
   so lengths and checksums are correct before the packet is sent or written. Reuse nanocraft's
   checksum rules where they fit.
4. Add a streaming editor over `nanom_shark/streaming.hpp` and `pcap_write.hpp`, or have nanocraft's
   `replay` use the by-name path when a packet matches no fixed shape.
