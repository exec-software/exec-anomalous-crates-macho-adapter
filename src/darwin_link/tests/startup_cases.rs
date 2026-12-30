//! Inert startup images. The entry, initializer, exported code and rebased
//! constant all use different offsets from the project's linked outputs.
use super::*;
use crate::darwin_startup as graph;

const reply_base: u64 = base + 2 * page_bytes;
const reply_id: &[u8] = b"@rpath/libanomalous_reply.dylib";
const ny: &[u8] = b"_anomalous_darwin_system__exec_anomalous_darwin_write_result";
const size: usize = 0x2200;

fn executable() -> [u8; client_size] {
    let mut c = client();
    fields(&mut c, 16, &[13, 952]);
    fields(&mut c, 928, &[lc_load_dylib, 56, 24]);
    string(&mut c, 952, reply_id);
    c[8276] = 2; // ___error comes from the second load
    c
}

fn dylib(binds: bool) -> [u8; size] {
    let mut bytes = [0; size];
    let b = &mut bytes;
    let (ncmds, commands, fixes, trie, imports) = if binds {
        (10, 824, 144, 32, 1)
    } else {
        (9, 760, 72, 88, 0)
    };
    fields(
        b,
        0,
        &[
            mh_magic_64,
            cpu_type_x86_64,
            3,
            mh_dylib,
            ncmds,
            commands,
            0x100085,
        ],
    );
    segment_header(b, 32, b"__TEXT", 0, 0, 4096, 5);
    fields(b, 36, &[312]);
    fields(b, 96, &[3]);
    section(
        b,
        104,
        b"__text",
        1024,
        128,
        if binds { 0 } else { 4 },
        0x8000_0400,
    );
    segment_header(b, 344, b"__DATA_CONST", 4096, 4096, 4096, 3);
    fields(b, 348, &[152]);
    fields(b, 408, &[1, 16]);
    segment_header(b, 496, b"__LINKEDIT", 8192, 8192, 512, 1);
    fields(
        b,
        568,
        &[
            lc_dyld_chained_fixups,
            16,
            8192,
            fixes,
            lc_dyld_exports_trie,
            16,
            8192 + fixes,
            trie,
        ],
    );
    let symbols = 8192 + fixes + trie;
    let indirect = symbols + 16 * (5 + imports);
    let strings = indirect + 8 * imports;
    fields(
        b,
        600,
        &[
            lc_symtab,
            24,
            symbols,
            5 + imports,
            strings,
            size as u32 - strings,
            lc_dysymtab,
            80,
            0,
            3,
            3,
            2,
            5,
            imports,
        ],
    );
    fields(
        b,
        8192,
        &[
            0,
            32,
            72,
            72 + 4 * imports,
            imports,
            1,
            0,
            0,
            3,
            0,
            16,
            0,
            24,
            0x21000,
            4096,
            0,
            0,
            1,
        ],
    );
    if binds {
        section(b, 184, b"__stubs", 1152, 6, 2, 0x8000_0408);
        fields(b, 252, &[1, 6]);
        section(b, 264, b"__init_offsets", 1160, 4, 2, 0x16);
        section(b, 416, b"__got", 4096, 8, 3, 6);
        fields(b, 680, &[indirect, 2]);
        fields(b, 704, &[lc_id_dylib, 64, 24]);
        string(b, 728, install_name);
        build_version(b, 768);
        fields(b, 800, &[lc_load_dylib, 56, 24]);
        string(b, 824, reply_id);
        fields(b, 1160, &[1120]);
        word(b, 4096, 1 << 63);
        fields(b, 8264, &[1]);
        string(b, 8268, ny);
        string(
            b,
            8336,
            b"\0\x01_\0\x05\0\x02write\0\x15_exit\0\x1a\x03\0\x80\x08\0\x03\0\xa0\x08\0",
        );
    } else {
        section(b, 184, b"__init_offsets", 1152, 4, 2, 0x16);
        section(b, 264, b"__const", 1168, 8, 3, 0);
        section(b, 416, b"__const", 4096, 8, 3, 0);
        string(b, 432, b"__DATA_CONST");
        fields(b, 704, &[lc_id_dylib, 56, 24]);
        string(b, 728, reply_id);
        build_version(b, 760);
        fields(b, 1152, &[1136]);
        word(b, 4096, 1168);
        string(b, 8264, b"\0\x01_\0\x05\0\x02");
        string(b, 8271, &ny[1..]);
        string(
            b,
            8331,
            b"\x4d__error\0\x52\x03\0\x90\x08\0\x03\0\xb0\x08\0",
        );
    }
    bytes
}

fn plan(c: &[u8], b: &[u8], r: &[u8]) -> result<graph::startup_plan> {
    graph::resolve(c, [(b, base), (r, reply_base)])
}

#[test]
fn ordinals_follow_load_commands_and_initializers_follow_dependencies() {
    let (mut c, b, r) = (executable(), dylib(true), dylib(false));
    let expected = plan(&c, &b, &r).unwrap();
    assert_eq!(expected.entry, client_base + 1024);
    assert_eq!(expected.initializers, [reply_base + 1136, base + 1120]);
    assert_eq!(
        expected.client.map(|v| v.target),
        [base + 1056, reply_base + 1072, base + 1024]
    );
    assert_eq!(expected.bindings[0].target, reply_base + 1040);
    assert_eq!(expected.reply[0].target, reply_base + 1168);
    assert_eq!(
        graph::resolve(&c, [(&r, reply_base), (&b, base)]),
        Ok(expected)
    );
    c[864..984].rotate_left(64);
    assert_eq!(plan(&c, &b, &r), Err(link_error::import));
    for at in [8272, 8276, 8280] {
        c[at] = 3 - c[at];
    }
    assert_eq!(plan(&c, &b, &r), Ok(expected));
    c.swap(4096, 4104);
    assert_eq!(
        plan(&c, &b, &r).unwrap().client[0].target,
        reply_base + 1072
    );
}

#[test]
fn both_placements_must_fit_two_disjoint_pages() {
    let (c, b, r) = (executable(), dylib(true), dylib(false));
    for bad in [
        0,
        got_base,
        base - 1,
        base,
        base - 4096,
        base + 4096,
        user_limit - 4096,
        u64::MAX,
    ] {
        assert_eq!(
            graph::resolve(&c, [(&b, base), (&r, bad)]),
            Err(link_error::placement)
        );
    }
    let high = user_limit - 2 * page_bytes;
    let low = got_base + page_bytes;
    let resolved = graph::resolve(&c, [(&b, high), (&r, low)]).unwrap();
    assert_eq!(resolved.bindings[0].slot, high + page_bytes);
    assert_eq!(resolved.reply[0].target, low + 1168);
    assert!(plan(&c, &b, &b).is_err());
    assert!(plan(&c, &r, &r).is_err());
    assert!(resolve(&c, &library(), base).is_err());
    assert!(plan(&client(), &b, &r).is_err());
}

#[test]
fn reject_damaged_chains_names_and_initializers() {
    let (c, mut b, mut r) = (executable(), dylib(true), dylib(false));
    for at in (4096..4104).chain(8192..8336) {
        for bit in 0..8 {
            b[at] ^= 1 << bit;
            assert!(plan(&c, &b, &r).is_err(), "binding byte {at}, bit {bit}");
            b[at] ^= 1 << bit;
        }
    }
    for at in (4096..4104).chain(8192..8264) {
        for bit in 0..8 {
            r[at] ^= 1 << bit;
            assert!(plan(&c, &b, &r).is_err(), "reply byte {at}, bit {bit}");
            r[at] ^= 1 << bit;
        }
    }
    for at in [
        184, 252, 264, 304, 328, 356, 408, 432, 480, 728, 800, 824, 8343,
    ] {
        b[at] ^= 1;
        assert!(plan(&c, &b, &r).is_err(), "bindings byte {at}");
        b[at] ^= 1;
    }
    for at in [184, 224, 248, 264, 296, 304, 416, 432, 456, 480, 728, 8300] {
        r[at] ^= 1;
        assert!(plan(&c, &b, &r).is_err(), "reply byte {at}");
        r[at] ^= 1;
    }
    for pc in [0, 1023, 1024, 1152, 4096, u32::MAX] {
        fields(&mut b, 1160, &[pc]);
        assert_eq!(plan(&c, &b, &r), Err(link_error::entry));
    }
    fields(&mut b, 1160, &[1096]);
    assert_eq!(plan(&c, &b, &r).unwrap().initializers[1], base + 1096);
    fields(&mut r, 1152, &[1168]);
    assert_eq!(plan(&c, &b, &r), Err(link_error::entry));
}

#[test]
fn every_startup_truncation_is_refused() {
    let (c, b, r) = (executable(), dylib(true), dylib(false));
    for len in 0..c.len() {
        assert!(plan(&c[..len], &b, &r).is_err());
    }
    for len in 0..size {
        assert!(plan(&c, &b[..len], &r).is_err());
        assert!(plan(&c, &b, &r[..len]).is_err());
    }
}

#[cfg(feature = "darwin_discovery")]
mod discovery_cases;
