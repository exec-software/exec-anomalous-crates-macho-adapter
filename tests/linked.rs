//! Exercise real LLD output supplied by the Darwin runtime build.
#![cfg(feature = "darwin_link")]

use anomalous_macho_adapter::darwin_link::{self, symbol};

use std::{env, fs, path::PathBuf};

fn image(directory: &str, name: &str) -> Vec<u8> {
    let dir = env::var_os(directory).expect("set the fixture directory to an absolute path");
    fs::read(PathBuf::from(dir).join(name)).unwrap()
}

#[test]
#[ignore = "requires DARWIN_PAIR_DIR from the runtime build"]
fn linked_pair() {
    let c = image("DARWIN_PAIR_DIR", "consumer.macho");
    let b = image("DARWIN_PAIR_DIR", "libanomalous_darwin.dylib");
    for base in [0x1_0000_3000, 0x2_0001_0000] {
        let plan = darwin_link::resolve(&c, &b, base).unwrap();
        assert_eq!(plan.entry, 0x1_0000_03c0);
        assert_eq!(
            plan.bindings.map(|v| v.symbol),
            [symbol::exit, symbol::error, symbol::write]
        );
        assert_eq!(
            plan.bindings.map(|v| v.target),
            [base + 0x23f, base + 0x257, base + 0x210]
        );
    }
}

#[cfg(feature = "darwin_startup")]
#[test]
#[ignore = "requires DARWIN_STARTUP_DIR from the runtime build"]
fn linked_startup() {
    use anomalous_macho_adapter::darwin_startup::{fixup, resolve};
    let read = |name| image("DARWIN_STARTUP_DIR", name);
    let c = read("consumer.macho");
    let b = read("libanomalous_darwin.dylib");
    let r = read("libanomalous_reply.dylib");
    for (d, p) in [
        (0x1_0000_3000, 0x1_0000_6000),
        (0x2_0001_0000, 0x1_1234_5000),
    ] {
        let plan = resolve(&c, [(&b, d), (&r, p)]).unwrap();
        assert_eq!(plan, resolve(&c, [(&r, p), (&b, d)]).unwrap());
        assert_eq!(plan.entry, 0x1_0000_03f8);
        assert_eq!(plan.initializers, [p + 0x386, d + 0x3bf]);
        assert_eq!(
            plan.client.map(|v| v.slot),
            [0x1_0000_1000, 0x1_0000_1008, 0x1_0000_1010]
        );
        assert_eq!(
            plan.client.map(|v| v.symbol),
            [symbol::exit, symbol::error, symbol::write]
        );
        assert_eq!(
            plan.client.map(|v| v.target),
            [d + 0x3a7, p + 0x340, d + 0x378]
        );
        assert_eq!(
            plan.bindings,
            [fixup {
                slot: d + 4096,
                target: p + 0x350
            }]
        );
        assert_eq!(
            plan.reply,
            [fixup {
                slot: p + 4096,
                target: p + 0x3b0
            }]
        );
        assert!(darwin_link::resolve(&c, &b, d).is_err());
    }
}
