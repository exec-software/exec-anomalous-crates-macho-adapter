//! Independent, data-only images with different entry and export offsets
//! from the guest pair. No host libraries, compiler or binary input needed.
use super::*;
use crate::*;

const base: u64 = 0x1_0001_0000;
const client_size: usize = 0x2140;
const library_size: usize = 0x1100;

fn word(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn fields(bytes: &mut [u8], at: usize, values: &[u32]) {
    for (i, value) in values.iter().enumerate() {
        bytes[at + 4 * i..at + 4 * i + 4].copy_from_slice(&value.to_le_bytes());
    }
}

fn string(bytes: &mut [u8], at: usize, name: &[u8]) {
    bytes[at..at + name.len()].copy_from_slice(name);
}

fn segment_header(
    bytes: &mut [u8],
    at: usize,
    name: &[u8],
    address: u64,
    file: u64,
    size: u64,
    protection: u32,
) {
    fields(bytes, at, &[lc_segment_64, 72]);
    string(bytes, at + 8, name);
    word(bytes, at + 24, address);
    word(bytes, at + 32, size);
    word(bytes, at + 40, file);
    word(bytes, at + 48, size);
    fields(bytes, at + 56, &[protection, protection]);
}

fn section(
    bytes: &mut [u8],
    at: usize,
    name: &[u8],
    address: u64,
    size: u64,
    align: u32,
    flags: u32,
) {
    string(bytes, at, name);
    string(
        bytes,
        at + 16,
        if name == b"__got" {
            b"__DATA_CONST"
        } else {
            b"__TEXT"
        },
    );
    word(bytes, at + 32, address);
    word(bytes, at + 40, size);
    fields(bytes, at + 48, &[address as u32, align, 0, 0, flags]);
}

fn build_version(bytes: &mut [u8], at: usize) {
    fields(
        bytes,
        at,
        &[lc_build_version, 32, 1, 12 << 16, 12 << 16, 1, 4, 0],
    );
}

fn client() -> [u8; client_size] {
    let mut bytes = [0; client_size];
    let b = &mut bytes;
    fields(
        b,
        0,
        &[
            mh_magic_64,
            cpu_type_x86_64,
            0x8000_0003,
            mh_execute,
            12,
            896,
            0x200085,
        ],
    );
    segment_header(b, 32, b"__PAGEZERO", 0, 0, 0, 0);
    word(b, 64, client_base);
    segment_header(b, 104, b"__TEXT", client_base, 0, 4096, 5);
    fields(b, 108, &[312]);
    fields(b, 168, &[3]);
    section(b, 176, b"__text", client_base + 1024, 64, 0, 0x8000_0400);
    section(b, 256, b"__stubs", client_base + 1088, 18, 2, 0x8000_0408);
    fields(b, 324, &[3, 6]);
    section(b, 336, b"__const", client_base + 1106, 11, 0, 0);
    segment_header(b, 416, b"__DATA_CONST", got_base, 4096, 4096, 3);
    fields(b, 420, &[152]);
    fields(b, 480, &[1, 16]);
    section(b, 488, b"__got", got_base, 24, 3, 6);
    segment_header(b, 568, b"__LINKEDIT", client_base + 8192, 8192, 320, 1);
    fields(
        b,
        640,
        &[
            lc_dyld_chained_fixups,
            16,
            8192,
            120,
            lc_dyld_exports_trie,
            16,
            0,
            0,
        ],
    );
    fields(
        b,
        672,
        &[
            lc_symtab,
            24,
            8312,
            7,
            8448,
            64,
            lc_dysymtab,
            80,
            0,
            4,
            4,
            0,
            4,
            3,
        ],
    );
    fields(b, 752, &[8424, 6]);
    fields(b, 776, &[lc_load_dylinker, 32, 12]);
    string(b, 788, b"/usr/lib/dyld");
    build_version(b, 808);
    fields(b, 840, &[lc_main, 24, 1024, 0, 0, 0, lc_load_dylib, 64, 24]);
    string(b, 888, install_name);
    word(b, 4096, 0x8010_0000_0000_0000);
    word(b, 4104, 0x8010_0000_0000_0001);
    word(b, 4112, 0x8000_0000_0000_0002);
    fields(
        b,
        8192,
        &[
            0, 32, 80, 92, 3, 1, 0, 0, 4, 0, 0, 24, 0, 0, 24, 0x21000, 4096, 0, 0, 1, 1, 0xe01,
            0x2001,
        ],
    );
    string(b, 8284, b"__exit\0___error\0_write\0");
    bytes
}

fn library() -> [u8; library_size] {
    let mut bytes = [0; library_size];
    let b = &mut bytes;
    fields(
        b,
        0,
        &[mh_magic_64, cpu_type_x86_64, 3, mh_dylib, 8, 456, 0x100085],
    );
    segment_header(b, 32, b"__TEXT", 0, 0, 4096, 5);
    fields(b, 36, &[152]);
    fields(b, 96, &[1]);
    section(b, 104, b"__text", 512, 256, 4, 0x8000_0400);
    segment_header(b, 184, b"__LINKEDIT", 4096, 4096, 256, 1);
    fields(
        b,
        256,
        &[
            lc_dyld_chained_fixups,
            16,
            4096,
            48,
            lc_dyld_exports_trie,
            16,
            4144,
            48,
        ],
    );
    fields(
        b,
        288,
        &[
            lc_symtab,
            24,
            4192,
            6,
            4288,
            64,
            lc_dysymtab,
            80,
            0,
            3,
            3,
            3,
            6,
            0,
        ],
    );
    fields(b, 392, &[lc_id_dylib, 64, 24]);
    string(b, 416, install_name);
    build_version(b, 456);
    fields(b, 4096, &[0, 32, 48, 48, 0, 1, 0, 0, 2, 0, 0, 0]);
    // "_" branches to "write" and "_", then to "exit" and "_error".
    string(b,4144,b"\0\x01_\0\x05\0\x02write\0\x11_\0\x16\x03\0\x80\x04\0\0\x02exit\0\x26_error\0\x2b\x03\0\xa0\x04\0\x03\0\xc0\x04\0");
    bytes
}

#[test]
fn bindings_follow_pointer_ordinals_import_names_and_export_values() {
    let mut c = client();
    let mut d = library();
    let plan = resolve(&c, &d, base).unwrap();
    assert_eq!(plan.entry, client_base + 1024);
    assert_eq!(
        plan.bindings.map(|v| v.slot),
        [got_base, got_base + 8, got_base + 16]
    );
    assert_eq!(
        plan.bindings.map(|v| v.symbol),
        [symbol::exit, symbol::error, symbol::write]
    );
    assert_eq!(
        plan.bindings.map(|v| v.target),
        [base + 544, base + 576, base + 512]
    );
    c.swap(4096, 4112);
    assert_eq!(
        resolve(&c, &d, base).unwrap().bindings.map(|v| v.target),
        [base + 512, base + 576, base + 544]
    );
    c[8272..8284].rotate_left(4);
    d[4144 + 19] = 0x90;
    assert_eq!(
        resolve(&c, &d, base).unwrap().bindings.map(|v| v.target),
        [base + 544, base + 528, base + 576]
    );
}

#[test]
fn library_placement_respects_the_client_pages_and_canonical_half() {
    let (c, d) = (client(), library());
    for page in [got_base + page_bytes, user_limit - page_bytes] {
        assert_eq!(
            resolve(&c, &d, page).unwrap().bindings[2].target,
            page + 512
        );
    }
    for page in [0, client_base, got_base, base - 1, user_limit, u64::MAX] {
        assert_eq!(resolve(&c, &d, page), Err(link_error::placement));
    }
}

#[test]
fn every_truncation_and_trailing_data_are_refused() {
    let (c, d) = (client(), library());
    for len in 0..c.len() {
        assert!(resolve(&c[..len], &d, base).is_err());
    }
    for len in 0..d.len() {
        assert!(resolve(&c, &d[..len], base).is_err());
    }
    let mut extra = [0; client_size + 1];
    extra[..client_size].copy_from_slice(&c);
    assert!(resolve(&extra, &d, base).is_err());
}

#[test]
fn reject_inconsistent_claims_before_exposing_a_plan() {
    let (mut c, mut d) = (client(), library());
    for at in [
        4, 8, 12, 16, 20, 24, 28, 32, 64, 104, 136, 160, 164, 168, 176, 208, 224, 256, 296, 324,
        328, 336, 416, 440, 456, 472, 476, 480, 484, 488, 528, 552, 568, 600, 640, 648, 652, 656,
        664, 680, 688, 724, 752, 760, 776, 784, 788, 816, 840, 848, 856, 864, 872, 880, 888, 926,
    ] {
        c[at] ^= 1;
        assert!(resolve(&c, &d, base).is_err(), "client byte {at}");
        c[at] ^= 1;
    }
    for at in [
        4, 8, 12, 16, 20, 24, 28, 32, 36, 72, 88, 92, 96, 104, 136, 152, 168, 184, 208, 256, 264,
        268, 272, 280, 284, 288, 304, 332, 344, 368, 392, 400, 416, 456, 464,
    ] {
        d[at] ^= 1;
        assert!(resolve(&c, &d, base).is_err(), "library byte {at}");
        d[at] ^= 1;
    }
    c[888] = b'!';
    d[416] = b'!';
    assert_eq!(resolve(&c, &d, base), Err(link_error::identity));
}

#[test]
fn every_single_bit_change_to_a_chain_or_import_is_rejected() {
    let (mut c, mut d) = (client(), library());
    for at in (4096..4120).chain(8192..8312) {
        for bit in 0..8 {
            c[at] ^= 1 << bit;
            assert!(
                resolve(&c, &d, base).is_err(),
                "client byte {at}, bit {bit}"
            );
            c[at] ^= 1 << bit;
        }
    }
    for at in 4096..4144 {
        d[at] ^= 1;
        assert!(resolve(&c, &d, base).is_err(), "library byte {at}");
        d[at] ^= 1;
    }
}

#[test]
fn trie_rejects_cycles_aliases_unsupported_flags_and_noncanonical_ulebs() {
    let (c, mut d) = (client(), library());
    for (at, value) in [
        (1, 4),
        (4, 0),
        (4, 4),
        (4, 6),
        (4, 255),
        (6, 3),
        (7, b'_'),
        (13, 22),
        (16, 17),
        (17, 2),
        (18, 4),
        (18, 8),
        (18, 16),
        (19, 0),
        (20, 0),
        (20, 3),
        (20, 6),
        (20, 0x80),
        (21, 1),
        (24, b'X'),
        (40, 0x80),
        (47, 1),
    ] {
        let original = d[4144 + at];
        d[4144 + at] = value;
        assert_eq!(
            resolve(&c, &d, base),
            Err(link_error::export),
            "trie byte {at}, value {value}"
        );
        d[4144 + at] = original;
    }
}

#[cfg(feature = "darwin_startup")]
mod startup_cases;
