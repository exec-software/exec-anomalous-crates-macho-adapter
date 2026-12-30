# ADR 0002 — Recognize the returning Darwin C entry

- Status — Proposed
- Date — 2026-12-29
- Related decision — [0001](0001-discover-darwin-runtime-dependencies.md)

## Context

A C program can return an integer from `main(void)` after a successful
write. Earlier discovery clients call `_exit` themselves after a refused
write and a retry. These programs can have identical imports. The owner
needs a way to select the correct sequence and check where the runtime
expects control to return if the exit call fails to terminate the guest.

## Decision

Add `discovery_plan::main_return` to the existing allocation-free Rust
reader. It uses the plan's relocated entry, code, stubs and resolved
import slots. It checks the same immutable snapshot as `resolve`.
The 63-byte x86-64 shim sets a guard, checks and initializes the marker
through R12 and R13, and clears both registers. Its first relative call
must land in client code beyond the shim. The next instructions transfer
EAX to EDI and call a six-byte stub whose indirect jump addresses the
slot bound to `__exit`. Both marker failures and a returning exit lead
to the same UD2 instruction. Return that instruction's slid address.
Leave the earlier profiles and general graph resolution independent of
this recognition step.

Clang 18 uses byte alignment for a 14-byte static message followed by
NUL and 16-byte alignment for a 15-byte message followed by NUL.
Accept exponents zero and four independently for discovery client code
and constants. Check each actual offset and VM address against its own
alignment. Preserve the byte-alignment rule for the earlier pair and
startup clients.

## Tradeoffs

Exact recognition ties this check to a reviewed startup implementation.
It supports varying function placement, stub order and import layout.
It cannot authenticate the client, prove that the C body will return,
or establish which instructions actually executed. The owner must keep
the snapshot immutable and check the live stack, traps, output, exit
and teardown. A missing match gives no evidence for the returning path.

## Verification

Run the [unit and linked-file tests](../../readme.md#build-and-test).
Check the two older clients, then returning clients with and without
the errno accessor at both placements and in both provider orders.
Change each shim and exit-stub byte in the single-target synthetic
image. Try clipped inputs, a call into the shim, a call beyond the code
and an indirect jump to the write slot. Verify correctly aligned constants
and reject false alignment claims. Compile 1-, 14-, 15- and 256-byte
messages with Clang at `-O0`, `-Os` and `-O2` to exercise the layout
transition.
