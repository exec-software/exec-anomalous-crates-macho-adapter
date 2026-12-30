# ADR 0001 — Discover Darwin runtime dependencies and place all three images

- Status — Proposed
- Date — 2026-12-28
- Related work — [Anomalous ADR 0277](https://github.com/exec-software/exec-anomalous/blob/c900f8d005081d430bd11df0745ca747b8e13ea6/docs/adr/0277-initialize-darwin-library-dependencies.md)

## Context

The existing startup profile expects three imports from two named
libraries. A C program can call `write` and `_exit` without reading
errno. That program needs only the bindings library directly. The
bindings still import a Ny function from reply. A different link can
also move section boundaries, change the local symbol count and put
the entry away from the start of the instructions.

## Decision

Give the allocation-free Rust adapter a separate `darwin_discovery`
feature. Keep the existing profiles strict. Use the same validated
LLD section, chain and export readers across all three profiles. Count
locals from the diagnostic symbol table within the link-edit page.
Match every load by its complete install name in a two-file catalog.
An install name is an opaque key of the form `@rpath/name.dylib`.
The adapter opens no files and performs no path expansion.

Clang 18 and LLD produced two valid client code alignments from the
same C source. The `-Os` build used a one-byte boundary and entry
offset `0x3f8`. The `-O0` and `-O2` builds used a 16-byte boundary
and entry offset `0x400`. Accept only exponents 0 and 4 for discovery
client `__TEXT,__text`. Check the file offset against that alignment,
require the matching VM address and keep all section, page and entry
bounds. Keep the original link and startup client policies unchanged.

The graph must contain exactly one distinct library-to-library edge
ending at a leaf. Follow that edge for startup order, then match each
client import ordinal to its own load command. Only the three-import
client may bind `___error` directly. Return the original catalog
indices, section extents, initializer PCs, slid entry and all pointer
updates. The owner checks provenance, placement against other user
reservations, page protections, stack conventions and execution policy.

Use a reproducible seed to select one of several placements per image
inside a single 2 MiB page-table window above the four-GiB reservation.
For a seed `s`, the image bases in 4 KiB pages above `0x100000000` are
`1 + s % 167`, `171 + ((s % 163) * 3) % 163` and
`341 + ((s % 157) * 5) % 157`. Separate ranges bound all arithmetic
and leave space for each unmapped link-edit page. Different periods
also vary the distances between the three images.

## Tradeoffs

A fixed catalog gives bounded work and makes ambiguity and dependency
cycles easy to reject. It omits filesystem search, additional providers,
new symbol sets and arbitrary Mach-O layouts. The seed exercises sliding
and supplies no entropy guarantee. Retaining exact earlier profiles lets
their tests detect changes to the original links.

## Verification

Run the [unit and real-file tests](../../readme.md#build-and-test).
Exercise consistent renames, variable diagnostic counts, reversed
catalog and load order, shifted entry and section addresses, and both
allowed import sets. Reject missing, duplicate, unreachable and cyclic
providers, misdirected ordinals and out-of-section entries. The real
LLD checks compare both clients at seeds 96 and 320 in both catalog
orders. Repeat with a three-import client compiled at `-O0`, `-O2`
and `-Os`. Confirm that changing only the declared alignment cannot
admit a misaligned section or an unsupported exponent. Run Clippy
for the host and the freestanding target.
