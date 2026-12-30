//! Resolve one Darwin startup graph. The input files remain immutable.
//! Each library has one initializer and one pointer in __DATA_CONST.
//! The caller authenticates the files, installs the complete plan, seals
//! the pointer pages and passes both initializer PCs to the entry shim.

use super::*;
use crate::{lc_id_dylib, lc_load_dylib, vm_prot_execute, vm_prot_read, vm_prot_write};

#[cfg(feature = "darwin_discovery")]
pub mod discovery;

const reply_name: &[u8] = b"@rpath/libanomalous_reply.dylib";
const write_result: &[u8] = b"_anomalous_darwin_system__exec_anomalous_darwin_write_result";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct fixup {
    /// Absolute address of an eight-byte pointer.
    pub slot: u64,
    /// Absolute address to store there.
    pub target: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct startup_plan {
    pub entry: u64,
    /// Absolute PCs in dependency order, each called once.
    pub initializers: [u64; 2],
    /// The executable's GOT, in increasing slot order.
    pub client: [binding; slots],
    /// The bindings library's import from the reply library.
    pub bindings: [fixup; 1],
    /// The reply library's local constant pointer after sliding.
    pub reply: [fixup; 1],
}

enum pointer<'a> {
    bind(&'a [u8]),
    rebase(u64),
}

struct library<'a> {
    id: &'a [u8],
    pointer: pointer<'a>,
    init: u64,
    exports: [u64; 2],
    slot: u64,
    #[cfg(feature = "darwin_discovery")]
    code: Range<u64>,
    #[cfg(feature = "darwin_discovery")]
    secondary: Range<u64>,
}

/// Resolve the fixed three-image profile, matching libraries by install
/// name. Each (file, base) pair reserves two adjacent, aligned user pages.
/// The client stays at 0x100000000. The caller checks other reservations.
pub fn resolve(client: &[u8], libraries: [(&[u8], u64); 2]) -> result<startup_plan> {
    let [(a, a_base), (b, b_base)] = libraries;
    if [a_base, b_base].iter().any(|base| {
        !(got_base + page_bytes..=user_limit - 2 * page_bytes).contains(base)
            || !base.is_multiple_of(page_bytes)
    }) || a_base.abs_diff(b_base) < 2 * page_bytes
    {
        return Err(link_error::placement);
    }
    let (executable, mut list) = layout::prefix(client, true)?;
    let loads = [
        layout::dependency(&mut list, lc_load_dylib)?,
        layout::dependency(&mut list, lc_load_dylib)?,
    ];
    layout::finish(list)?;
    let catalog = [
        read_library(a, a_base, Some(3))?,
        read_library(b, b_base, Some(3))?,
    ];
    let ([d, r], target) = dependency_order(&catalog)?;
    let (bindings, reply) = (&catalog[d], &catalog[r]);
    if bindings.id != install_name || reply.id != reply_name {
        return Err(link_error::identity);
    }
    let ordinal = |id: &[u8]| {
        loads
            .iter()
            .position(|&load| load == id)
            .map(|index| index as u32 + 1)
            .ok_or(link_error::identity)
    };
    let (r, d) = (ordinal(reply.id)?, ordinal(bindings.id)?);
    let [error, ny] = reply.exports;
    let [exit, write] = bindings.exports;
    let plan = bind_client(client, executable, [error, exit, write], [r, d, d])?;
    Ok(startup_plan {
        entry: plan.entry,
        initializers: [reply.init, bindings.init],
        client: plan.bindings,
        bindings: [fixup {
            slot: bindings.slot,
            target: ny,
        }],
        reply: [fixup {
            slot: reply.slot,
            target,
        }],
    })
}

// Resolve the one library-to-library edge. The result identifies the
// dependent, its dependency and the target of the latter's rebase.
// Both libraries must have distinct IDs. A self-edge, a cycle or a
// missing leaf cannot produce a complete initialization order.
fn dependency_order([a, b]: &[library<'_>; 2]) -> result<([usize; 2], u64)> {
    if a.id == b.id {
        return Err(link_error::identity);
    }
    match (&a.pointer, &b.pointer) {
        (pointer::bind(id), pointer::rebase(target)) if *id == b.id => Ok(([0, 1], *target)),
        (pointer::rebase(target), pointer::bind(id)) if *id == a.id => Ok(([1, 0], *target)),
        _ => Err(link_error::identity),
    }
}

fn read_library(bytes: &[u8], base: u64, locals: Option<u32>) -> result<library<'_>> {
    let mut list = layout::header(bytes, false, 2)?;
    let text = layout::region(
        &mut list,
        b"__TEXT",
        (0, page_bytes),
        (0, page_bytes),
        vm_prot_read | vm_prot_execute,
        3,
    )?;
    let data = layout::region(
        &mut list,
        b"__DATA_CONST",
        (page_bytes, page_bytes),
        (page_bytes, page_bytes),
        vm_prot_read | vm_prot_write,
        1,
    )?;
    // The bindings image has a stub and an import. The leaf has a local
    // constant instead. Match the full section layout and the ID below.
    let binds = text[80..96].starts_with(b"__stubs");
    let code = layout::section(
        &text[..80],
        b"__TEXT",
        b"__text",
        0,
        0x8000_0400,
        if binds { 0 } else { 4 },
        (0, 0),
    )?;
    if code.start < list.end as u64 {
        return Err(link_error::section);
    }
    let init_record = if binds { &text[160..] } else { &text[80..160] };
    let init = layout::section(
        init_record,
        b"__TEXT",
        b"__init_offsets",
        0,
        0x16,
        2,
        (0, 0),
    )?;
    if init.start < code.end || init.end - init.start != 4 {
        return Err(link_error::section);
    }
    let pc = u32_at(bytes, init.start as usize)? as u64;
    if !code.contains(&pc) {
        return Err(link_error::entry);
    }
    let (name, flags): (&[u8], _) = if binds {
        (b"__got", 6)
    } else {
        (b"__const", 0)
    };
    let ptr = layout::section(data, b"__DATA_CONST", name, 0, flags, 3, (0, 0))?;
    if ptr != (page_bytes..page_bytes + 8) {
        return Err(link_error::section);
    }
    let word = u64_at(bytes, ptr.start as usize)?;
    let imports = u32::from(binds);
    let metadata = layout::linkedit(
        &mut list,
        0,
        2 * page_bytes,
        code.clone(),
        (locals, 2, imports),
    )?;
    let id = layout::dependency(&mut list, lc_id_dylib)?;
    layout::build_version(&mut list)?;
    check_fixups(metadata.fixups, 3, imports)?;
    let (pointer, names, _secondary) = if binds {
        let stubs = layout::section(
            &text[80..160],
            b"__TEXT",
            b"__stubs",
            0,
            0x8000_0408,
            2,
            (1, 6),
        )?;
        if stubs.start < code.end || stubs.end > init.start || stubs.end - stubs.start != 6 {
            return Err(link_error::section);
        }
        let load = layout::dependency(&mut list, lc_load_dylib)?;
        if import_records::<1>(metadata.fixups)? != [(write_result, 1)] {
            return Err(link_error::import);
        }
        // A single terminating DYLD_CHAINED_PTR_64 bind to import zero.
        if word != 1 << 63 {
            return Err(link_error::chain);
        }
        (
            pointer::bind(load),
            [client_names[1], client_names[2]],
            stubs,
        )
    } else {
        let constant = layout::section(&text[160..], b"__TEXT", b"__const", 0, 0, 3, (0, 0))?;
        if constant.start < init.end || constant.end - constant.start != 8 {
            return Err(link_error::section);
        }
        // Preferred base zero. The 36-bit unslid address must name this
        // exact constant. High bits, reserved bits, next and bind are zero.
        if word != constant.start {
            return Err(link_error::chain);
        }
        (
            pointer::rebase(base + word),
            [client_names[0], write_result],
            constant,
        )
    };
    layout::finish(list)?;
    let targets = exports(metadata.trie, metadata.code, names)?;
    if targets.contains(&pc) {
        return Err(link_error::entry);
    }
    Ok(library {
        id,
        pointer,
        init: base + pc,
        exports: targets.map(|address| base + address),
        slot: base + ptr.start,
        #[cfg(feature = "darwin_discovery")]
        code,
        #[cfg(feature = "darwin_discovery")]
        secondary: _secondary,
    })
}
