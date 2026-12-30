//! An executable with two imports and just one direct library. Neither the
//! executable entry nor the reported symbol counts are pinned to LLD output.
use super::*;
use crate::darwin_discovery::{resolve as discover, span};

fn indirect() -> [u8; client_size] {
    let mut c = client();
    word(&mut c, 296, 12);
    fields(&mut c, 324, &[2]);
    word(&mut c, 528, 16);
    fields(&mut c, 652, &[104]);
    // Five local symbols, no exports, two undefined symbols.
    fields(&mut c, 680, &[8296, 7, 8424, 88]);
    fields(&mut c, 708, &[5, 5, 0, 5, 2]);
    fields(&mut c, 752, &[8408, 4]);
    word(&mut c, 848, 1040);
    word(&mut c, 4104, (1 << 63) | 1);
    word(&mut c, 4112, 0);
    fields(&mut c, 8204, &[88, 2]);
    c[8272..].fill(0);
    fields(&mut c, 8272, &[1, 0xe01]);
    string(&mut c, 8280, b"__exit\0_write\0");
    c
}

#[test]
fn transitive_dependency_moves_independently_of_the_client_and_other_library() {
    let (c, b, r) = (indirect(), dylib(true), dylib(false));
    for seed in [0, 1, 96, 320, u64::MAX] {
        let out = discover(&c, [&r, &b], seed).unwrap();
        let [client, bindings, reply] = out.images;
        assert_eq!(out.library_indices, [1, 0]);
        assert_eq!(out.direct_count, 1);
        assert_eq!(out.entry, client.base + 1040);
        assert_eq!(
            client.code,
            span {
                start: client.base + 1024,
                end: client.base + 1088
            }
        );
        assert_eq!(
            client.stubs,
            Some(span {
                start: client.base + 1088,
                end: client.base + 1100
            })
        );
        assert_eq!(
            client.constant,
            Some(span {
                start: client.base + 1106,
                end: client.base + 1117
            })
        );
        assert_eq!(bindings.constant, None);
        assert_eq!(
            bindings.stubs,
            Some(span {
                start: bindings.base + 1152,
                end: bindings.base + 1158
            })
        );
        assert_eq!(reply.stubs, None);
        assert_eq!(
            reply.constant,
            Some(span {
                start: reply.base + 1168,
                end: reply.base + 1176
            })
        );
        assert_eq!(
            out.client(),
            &[
                binding {
                    slot: client.base + 4096,
                    symbol: symbol::exit,
                    target: bindings.base + 1056
                },
                binding {
                    slot: client.base + 4104,
                    symbol: symbol::write,
                    target: bindings.base + 1024
                },
            ]
        );
        assert_eq!(out.ny.slot, bindings.base + 4096);
        assert_eq!(out.ny.target, reply.base + 1040);
        assert_eq!(out.rebase.slot, reply.base + 4096);
        assert_eq!(out.rebase.target, reply.base + 1168);
        assert_eq!(out.initializers, [reply.base + 1136, bindings.base + 1120]);
    }
    assert!(plan(&c, &b, &r).is_err());
}

#[test]
fn discovery_accepts_byte_and_sixteen_byte_aligned_client_text_only() {
    let (b, r) = (dylib(true), dylib(false));
    for mut c in [indirect(), executable()] {
        let expected = discover(&c, [&b, &r], 96).unwrap();
        for exponent in [0, 4] {
            fields(&mut c, 228, &[exponent]);
            assert_eq!(discover(&c, [&b, &r], 96), Ok(expected));
        }
        for exponent in [1, 2, 3, 5, 64, u32::MAX] {
            fields(&mut c, 228, &[exponent]);
            assert_eq!(discover(&c, [&b, &r], 96), Err(link_error::section));
        }
        // Move code eight bytes earlier, keeping the entry, stubs and
        // absolute address consistent. Only byte alignment is now valid.
        word(&mut c, 208, client_base + 1016);
        fields(&mut c, 224, &[1016, 0]);
        assert!(discover(&c, [&b, &r], 96).is_ok());
        fields(&mut c, 228, &[4]);
        assert_eq!(discover(&c, [&b, &r], 96), Err(link_error::section));
    }
}

#[test]
fn the_original_pair_and_startup_still_require_byte_alignment() {
    let mut pair = client();
    fields(&mut pair, 228, &[4]);
    assert_eq!(resolve(&pair, &library(), base), Err(link_error::section));
    let mut c = executable();
    fields(&mut c, 228, &[4]);
    assert_eq!(
        plan(&c, &dylib(true), &dylib(false)),
        Err(link_error::section)
    );
}

#[test]
fn catalog_keys_are_matched_across_images_and_never_interpreted_as_paths() {
    let (mut c, mut b, mut r) = (executable(), dylib(true), dylib(false));
    let expected = discover(&c, [&b, &r], 96).unwrap();
    let calls = b"@rpath/otherbindings123456.dylib";
    let reply = b"@rpath/newreply1234567890.dylib";
    string(&mut c, 888, calls);
    string(&mut c, 952, reply);
    string(&mut b, 728, calls);
    string(&mut r, 728, reply);
    assert_eq!(discover(&c, [&b, &r], 96), Err(link_error::identity));
    string(&mut b, 824, reply);
    assert_eq!(discover(&c, [&b, &r], 96), Ok(expected));
    assert!(plan(&c, &b, &r).is_err());
    for index in [0, 7, 12, 30] {
        let initial = c[888 + index];
        c[888 + index] = b'/';
        b[728 + index] = b'/';
        assert_eq!(discover(&c, [&b, &r], 96), Err(link_error::identity));
        c[888 + index] = initial;
        b[728 + index] = initial;
    }
    c[864..984].rotate_left(64);
    assert_eq!(discover(&c, [&b, &r], 96), Err(link_error::import));
    for at in [8272, 8276, 8280] {
        c[at] = 3 - c[at];
    }
    assert_eq!(discover(&c, [&b, &r], 96), Ok(expected));
}

#[test]
fn missing_duplicate_cyclic_and_unreachable_catalog_entries_are_refused() {
    let (c, b, r) = (indirect(), dylib(true), dylib(false));
    assert_eq!(discover(&c, [&b, &b], 0), Err(link_error::identity));
    assert_eq!(discover(&c, [&r, &r], 0), Err(link_error::identity));
    let mut missing = b;
    missing[835] ^= 1;
    assert_eq!(discover(&c, [&missing, &r], 0), Err(link_error::identity));
    let mut only_reply = c;
    fields(&mut only_reply, 20, &[888]);
    fields(&mut only_reply, 868, &[56]);
    only_reply[888..928].fill(0);
    string(&mut only_reply, 888, reply_id);
    assert_eq!(
        discover(&only_reply, [&b, &r], 0),
        Err(link_error::identity)
    );
    let mut second = b;
    // Make a second bindings image whose install name is the first
    // library's load and whose own load points back to the first ID.
    second[704..864].fill(0);
    fields(&mut second, 704, &[lc_id_dylib, 56, 24]);
    string(&mut second, 728, reply_id);
    build_version(&mut second, 760);
    fields(&mut second, 792, &[lc_load_dylib, 64, 24]);
    string(&mut second, 816, install_name);
    assert_eq!(discover(&c, [&b, &second], 0), Err(link_error::identity));
}

#[test]
fn reject_indirect_ordinals_and_inconsistent_counts_before_placement() {
    let (mut c, b, r) = (indirect(), dylib(true), dylib(false));
    for at in [
        296, 324, 528, 652, 684, 688, 708, 712, 720, 724, 752, 756, 888, 4096, 4104, 8204, 8208,
        8272, 8276,
    ] {
        c[at] ^= 1;
        assert!(discover(&c, [&b, &r], 0).is_err(), "client byte {at}");
        c[at] ^= 1;
    }
    fields(&mut c, 708, &[u32::MAX]);
    assert_eq!(discover(&c, [&b, &r], 0), Err(link_error::linkedit));
    let mut c = indirect();
    for pc in [0, 1023, 1088, 1106, 4096, u64::MAX] {
        word(&mut c, 848, pc);
        assert_eq!(discover(&c, [&b, &r], 0), Err(link_error::entry));
    }
    let mut c = indirect();
    string(&mut c, 8287, b"___error\0");
    for ordinal in [0, 1, 2, 255] {
        c[8276] = ordinal;
        assert_eq!(discover(&c, [&b, &r], 0), Err(link_error::import));
    }
}

#[test]
fn placements_keep_link_edits_and_all_six_pages_in_the_reserved_window() {
    let (c, b, r) = (indirect(), dylib(true), dylib(false));
    for seed in (0..512).chain([u64::MAX]) {
        let out = discover(&c, [&b, &r], seed).unwrap();
        let [c, d, r] = out.images.map(|x| x.base);
        assert!(c > client_base && c + 3 * page_bytes <= d && d + 3 * page_bytes <= r);
        assert!(r + 3 * page_bytes <= client_base + 512 * page_bytes);
        assert!(
            [c, d, r]
                .iter()
                .all(|address| address.is_multiple_of(page_bytes))
        );
    }
}

#[test]
fn only_discovery_allows_a_sixteen_byte_aligned_client_constant() {
    let (b, r) = (dylib(true), dylib(false));
    for mut c in [indirect(), executable()] {
        // Offset 1106 is valid only for the old byte-aligned declaration.
        fields(&mut c, 388, &[4]);
        assert_eq!(discover(&c, [&b, &r], 96), Err(link_error::section));
        word(&mut c, 368, client_base + 1120);
        fields(&mut c, 384, &[1120]);
        for exponent in [0, 4] {
            fields(&mut c, 388, &[exponent]);
            let plan = discover(&c, [&b, &r], 96).unwrap();
            let image = plan.images[0];
            assert_eq!(image.constant.unwrap().start, image.base + 1120);
        }
        for exponent in [1, 2, 3, 5, 64, u32::MAX] {
            fields(&mut c, 388, &[exponent]);
            assert_eq!(discover(&c, [&b, &r], 96), Err(link_error::section));
        }
    }
    let mut c = executable();
    word(&mut c, 368, client_base + 1120);
    fields(&mut c, 384, &[1120, 4]);
    assert_eq!(plan(&c, &b, &r), Err(link_error::section));
    let mut pair = client();
    word(&mut pair, 368, client_base + 1120);
    fields(&mut pair, 384, &[1120, 4]);
    assert_eq!(resolve(&pair, &library(), base), Err(link_error::section));
}

// Independent entry at 1024, with one byte of C code and an exit stub
// after it. The linked C sample has different offsets and a longer body.
fn returning() -> [u8; client_size] {
    let mut c = indirect();
    word(&mut c, 848, 1024);
    string(
        &mut c,
        1024,
        &[
            0x48, 0x83, 0xec, 0x20, 0xc7, 0x44, 0x24, 0x14, 0xdf, 0x9b, 0x57, 0x13, 0x48, 0x83,
            0x7c, 0x24, 0x18, 0x00, 0x75, 0x29, 0x41, 0xff, 0xd4, 0x41, 0xff, 0xd5, 0x48, 0xb8,
            0x02, 0x00, 0x00, 0x64, 0x6e, 0x75, 0x6f, 0x62, 0x48, 0x39, 0x44, 0x24, 0x18, 0x75,
            0x12, 0x45, 0x31, 0xe4, 0x45, 0x31, 0xed, 0xe8, 9, 0, 0, 0, 0x89, 0xc7, 0xe8, 3, 0, 0,
            0, 0x0f, 0x0b, 0xc3, 0xff, 0x25,
        ],
    );
    fields(&mut c, 1090, &[4096 - 1094]);
    c
}

#[test]
fn main_return_binds_every_shim_instruction_and_the_exit_stub_to_the_slid_plan() {
    let (mut c, b, r) = (returning(), dylib(true), dylib(false));
    for seed in [0, 96, 320, u64::MAX] {
        let plan = discover(&c, [&b, &r], seed).unwrap();
        assert_eq!(plan.main_return(&c), Some(plan.images[0].base + 1085));
        for at in (1024..1087).chain(1088..1094) {
            c[at] ^= 1;
            assert_eq!(plan.main_return(&c), None, "client byte {at}");
            c[at] ^= 1;
        }
        for end in 0..c.len() {
            assert_eq!(plan.main_return(&c[..end]), None);
        }
    }
}

#[test]
fn main_return_follows_the_import_instead_of_assuming_the_first_stub() {
    let (mut c, b, r) = (returning(), dylib(true), dylib(false));
    let plan = discover(&c, [&b, &r], 0).unwrap();
    // Point the call at the second stub, and the stub at the write slot.
    fields(&mut c, 1081, &[1094 - 1085]);
    string(&mut c, 1094, &[0xff, 0x25]);
    fields(&mut c, 1096, &[4104 - 1100]);
    assert_eq!(plan.main_return(&c), None);
    fields(&mut c, 1096, &[4096 - 1100]);
    assert_eq!(plan.main_return(&c), Some(plan.entry + 61));
    for value in [0, 8, 10, i32::MAX as u32, i32::MIN as u32, u32::MAX] {
        fields(&mut c, 1074, &[value]);
        assert_eq!(plan.main_return(&c), None);
    }
}
