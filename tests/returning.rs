//! Exercise a C main program linked by the Darwin runtime.
#![cfg(feature = "darwin_discovery")]

use anomalous_macho_adapter::darwin_discovery::resolve;
use std::{env, fs, path::PathBuf};

#[test]
#[ignore = "requires DARWIN_MAIN_DIR from the runtime link-main target"]
fn linked_main() {
    let dir = PathBuf::from(env::var_os("DARWIN_MAIN_DIR").expect("set DARWIN_MAIN_DIR"));
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    let c = read("consumer.macho");
    let b = read("libanomalous_darwin.dylib");
    let r = read("libanomalous_reply.dylib");
    for seed in [96, 320] {
        for catalog in [[&b[..], &r[..]], [&r[..], &b[..]]] {
            let plan = resolve(&c, catalog, seed).unwrap();
            assert_eq!(plan.main_return(&c), Some(plan.entry + 61));
        }
    }
}
