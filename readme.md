# Anomalous Mach-O adapter

This pre-alpha Rust crate reads Mach-O images and describes what an
Anomalous loader would need to run them. It works without allocation,
unsafe code or a standard library. The crate mounts at
`crates/macho-adapter` in [Anomalous](https://github.com/exec-software/exec-anomalous).

The default API inspects thin images, universal archives and identity
commands. Enable `darwin_trap` for the x86-64 trap and carry conventions.
The separate `darwin_link` feature resolves a single pair of project-built
images in memory. Enable `darwin_startup` for the two-library profile.
It includes `darwin_link`. Enable `darwin_discovery` for in-memory
dependency discovery and sliding. It includes `darwin_startup`.
No feature opens files, maps pages or runs guest code.

## Dynamic client and library

`darwin_link::resolve(client, library, library_base)` checks the LLD
command layout of an x86-64 executable and one
[Darwin dimension](https://github.com/exec-software/exec-anomalous-grimoire-darwin)
dylib. The executable uses its preferred base of `0x100000000`.
The library occupies one aligned page above the client text and global
offset table (GOT). The caller supplies the complete files and the
library placement. Install names are checked as data, never searched.

The resolver reads the client's `LC_MAIN` and `LC_DYLD_CHAINED_FIXUPS`,
checks the one dependency against the library's `LC_ID_DYLIB` and
walks its `LC_DYLD_EXPORTS_TRIE`. Each of `___error`, `__exit` and
`_write` must occur once as an ordinary, strong definition inside the
library's code. A successful result contains the absolute entry and all
three (slot, target, symbol) bindings in increasing GOT order.

The owner must authenticate both files independently, check address
space reservations and apply all bindings before exposing the GOT as
read-only and non-executable. The two text pages require read and
execute permission. Both link-edit segments stay outside the guest.
The profile excludes lazy binding, rebases, additional dependencies,
re-exports, initializers, weak symbols and arbitrary application loading.
Changes to the linker layout require a fresh review.

## Ordered startup with two libraries

`darwin_startup::resolve(client, [(bindings, d), (reply, r)])` accepts
the complete files and the two library bases. Either library may come
first if its base travels with it. Each image needs two pages, one for
code and one for constant data. The resolver checks alignment, range
and overlap, then returns absolute addresses for the entry, five
pointer updates and two initializer calls.

The resolver matches `LC_LOAD_DYLIB` ordinals to `LC_ID_DYLIB` names
and reads ordinary definitions from each export trie. The client gets
`_write` and `__exit` from `libanomalous_darwin.dylib` and `___error`
from `libanomalous_reply.dylib`. The bindings import the Ny write result
function from the reply library. Its own chained pointer rebases to
the start of its eight-byte constant in `__TEXT`.

The reply library has no dependencies. The plan places its initializer
first, followed by the bindings initializer, even when the client lists
the bindings first. Each PC comes from a single `__init_offsets` entry
in its defining library and must fall inside that library's code.
Only this graph, these imports and these pointer roles are supported.

The owner authenticates all three files, checks its other reservations,
installs every pointer, seals all three constant data pages read-only
and non-executable, and keeps link-edit data out of the guest. The
startup shim at the executable entry receives the two PCs in R12 and
R13 and calls them once in plan order before entering C.

## Dependency discovery and image placement

`darwin_discovery::resolve(client, [first, second], seed)` accepts a
complete x86-64 PIE and an unordered catalog of the two runtime
libraries. A client can import just `__exit` and `_write` from bindings
or import `___error` from reply as well. In both cases bindings requires
reply, so the reply initializer runs first. The resolver follows each
ordinal to an exact catalog key and returns both library indices.

The executable entry and section extents come from the files. The
discovery client may declare one-byte or 16-byte alignment independently
for `__TEXT,__text` and `__TEXT,__const`. Each file offset and virtual
address must respect the declared alignment. All three bases slide within one 2 MiB window
above `0x100000000`. The returned `images` array holds the client,
bindings and reply placements in address order. Each `span` contains
absolute user addresses with an exclusive end. The `constant` span
covers the entire `__TEXT,__const` section, including any string
terminator. Use `plan.client()` for the client slots, `plan.ny` for the
library import, and `plan.rebase` for the local pointer.
The caller must validate its own reservations and apply every update
before publication.

[ADR 0001](docs/adr/0001-discover-darwin-runtime-dependencies.md)
explains the placement formula and catalog restrictions. Seeds are
for reproducibility. No address randomization guarantee is implied.

### Returning C entry

Call `plan.main_return(client)` with the same immutable executable bytes
passed to `resolve`. For the runtime's `link-main` shim the result is
`Some(pc)`, where `pc` is the slid address immediately after its call
to `__exit`. The adapter checks the two initializer calls and guards,
the direct call into C, the transfer of the return value and the jump
through the exit import slot. Earlier clients return `None`. The owner
must still check the program's identity, live return address and result.
[ADR 0002](docs/adr/0002-recognize-returning-c-entry.md) describes the
limits of this check.

## Build and test

Run `./setup.sh --components` in the Anomalous root to fetch the reviewed
revisions. The root supplies the workspace, toolchain selection and integration
targets. Follow its prerequisites for the selected target. Run these commands from the mounted unit directory.

```sh
../../djinn run -- crate-build macho-adapter
../../djinn run -- crate-test macho-adapter
```

To exercise the optional link profile, run the following commands from
the Anomalous root. The unit tests construct inert images with independent
entry and symbol offsets, reorder import records and reject inconsistent
headers, chains, exports and placement.

```sh
cargo test --locked -p anomalous-macho-adapter --all-features
cargo clippy --locked -p anomalous-macho-adapter --all-features --target x86_64-unknown-none -- -D warnings
```

Three opt-in tests read actual LLD output from the Darwin dimension.
Build its `check-dynamic`, `check-startup` and `check-discovery` targets
in separate output directories. Set the variables below to those absolute directories
and run from the Anomalous root. These tests check the linked offsets
at two placements and exercise both orders of the library inputs.

```sh
export DARWIN_PAIR_DIR=/path/to/target/dynamic
export DARWIN_STARTUP_DIR=/path/to/target/startup
export DARWIN_DISCOVERY_DIR=/path/to/target/discovery
cargo test --locked -p anomalous-macho-adapter --features darwin_discovery --test linked -- --ignored
```

For the returning entry, point `DARWIN_MAIN_DIR` at the output directory
of the Darwin runtime's `link-main` target. It must contain the executable
and both providers from that link.

```sh
export DARWIN_MAIN_DIR=/path/to/target/main
cargo test --locked -p anomalous-macho-adapter --features darwin_discovery --test returning -- --ignored
```

## Package the source

Use the [Execute Starter Kit](https://github.com/exec-software/exec/blob/b1544f1ca078d34c90cca51ac9e07c5f2b9795e1/docs/projects.md)
with `KIT` set to its absolute checkout path. Inspection, checking and
source packaging work in a standalone clone. The build and test recipes
use the commands above.

```sh
"$KIT/.execute/djinn.an" inspect --project "$PWD"
"$KIT/.execute/djinn.an" check --project "$PWD"
"$KIT/.execute/djinn.an" package --project "$PWD"
```

The initial commit preserves the exact [original source tree](https://github.com/exec-software/exec-anomalous/tree/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/crates/anomalous-macho-adapter).
Earlier changes remain in the [Anomalous history](https://github.com/exec-software/exec-anomalous/commits/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/crates/anomalous-macho-adapter).
