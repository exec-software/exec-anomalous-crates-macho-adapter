# Anomalous Mach-O adapter

This pre-alpha Rust crate reads Mach-O images and describes what an
Anomalous loader would need to run them. It works without allocation,
unsafe code or a standard library. The crate mounts at
`crates/macho-adapter` in [Anomalous](https://github.com/exec-software/exec-anomalous).

The default API inspects thin images, universal archives and identity
commands. Enable `darwin_trap` for the x86-64 trap and carry conventions.
The separate `darwin_link` feature resolves a single pair of project-built
images in memory. No feature opens files, maps pages or runs guest code.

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
