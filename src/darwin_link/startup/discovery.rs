//! Find the two Darwin runtime providers in an unordered, closed catalog.
//! All addresses are for the caller's requested layout. This module never
//! opens a path, grants memory, patches an input file or calls an initializer.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct span {
    /// Inclusive absolute user address.
    pub start: u64,
    /// Exclusive absolute user address.
    pub end: u64,
}

impl span {
    fn at(base: u64, offsets: Range<u64>) -> Self {
        // Validated __TEXT sections fit in the first page of a reserved lane.
        Self {
            start: base + offsets.start,
            end: base + offsets.end,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct placement {
    pub base: u64,
    /// The image's __text section.
    pub code: span,
    pub stubs: Option<span>,
    /// The __TEXT,__const section. It is never a return interval.
    pub constant: Option<span>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum client_bindings {
    pair([binding; 2]),
    triple([binding; 3]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct discovery_plan {
    /// In ascending address order: executable, bindings, reply.
    pub images: [placement; 3],
    /// Zero-based catalog indices for bindings and reply, respectively.
    pub library_indices: [usize; 2],
    /// Slid LC_MAIN entry.
    pub entry: u64,
    /// Absolute initializer PCs in dependency order (reply, bindings).
    pub initializers: [u64; 2],
    /// Bind the write wrapper to the Ny result function.
    pub ny: fixup,
    /// Rebase the pointer to the reply initializer's constant.
    pub rebase: fixup,
    /// Number of LC_LOAD_DYLIB commands in the executable.
    pub direct_count: usize,
    imports: client_bindings,
    client_len: usize,
}

impl discovery_plan {
    /// Recognize the returning C startup shim and report the PC immediately
    /// after its call to the __exit stub. Pass the same immutable bytes used
    /// for resolve(). The owner still checks identity and the live call site.
    pub fn main_return(&self, client: &[u8]) -> Option<u64> {
        // Reserve the guard and errno, require a blank then initialized
        // marker around calls through R12/R13, and clear both registers.
        const prefix: [u8; 50] = [
            0x48, 0x83, 0xec, 0x20, 0xc7, 0x44, 0x24, 0x14, 0xdf, 0x9b, 0x57, 0x13, 0x48, 0x83,
            0x7c, 0x24, 0x18, 0x00, 0x75, 0x29, 0x41, 0xff, 0xd4, 0x41, 0xff, 0xd5, 0x48, 0xb8,
            0x02, 0x00, 0x00, 0x64, 0x6e, 0x75, 0x6f, 0x62, 0x48, 0x39, 0x44, 0x24, 0x18, 0x75,
            0x12, 0x45, 0x31, 0xe4, 0x45, 0x31, 0xed, 0xe8,
        ];
        let image = self.images[0];
        let offset = |pc: u64| usize::try_from(pc.checked_sub(image.base)?).ok();
        let target = |pc: u64, rel: &[u8]| {
            pc.checked_add_signed(i32::from_le_bytes(rel.try_into().ok()?) as i64)
        };
        let exit_pc = self.entry.checked_add(61)?;
        let end = exit_pc.checked_add(2)?;
        if client.len() != self.client_len || self.entry < image.code.start || end >= image.code.end
        {
            return None;
        }
        let shim = client.get(offset(self.entry)?..offset(end)?)?;
        // Forward the signed C result in EDI, call __exit, then trap
        // if it ever returns. Only the two call displacements can vary.
        if !shim.starts_with(&prefix)
            || shim[54..57] != [0x89, 0xc7, 0xe8]
            || shim[61..] != [0x0f, 0x0b]
        {
            return None;
        }
        let main = target(self.entry + 54, &shim[50..54])?;
        let stub = target(exit_pc, &shim[57..61])?;
        let stubs = image.stubs?;
        let next = stub.checked_add(6)?;
        if !(end..image.code.end).contains(&main)
            || stub < stubs.start
            || next > stubs.end
            || !(stub - stubs.start).is_multiple_of(6)
        {
            return None;
        }
        let jump = client.get(offset(stub)?..offset(next)?)?;
        let slot = target(next, jump.strip_prefix(&[0xff, 0x25])?)?;
        self.client()
            .iter()
            .any(|b| b.symbol == symbol::exit && b.slot == slot)
            .then_some(exit_pc)
    }

    /// The complete set of client bindings in ascending slot order.
    pub fn client(&self) -> &[binding] {
        match &self.imports {
            client_bindings::pair(words) => words,
            client_bindings::triple(words) => words,
        }
    }
}

// Within one 512-page window, each image needs two pages and an
// unmapped link-edit page. Use different periods so library distances
// vary, too. Reduce before multiplying, even for the largest seed.
fn bases(seed: u64) -> [u64; 3] {
    [
        1 + seed % 167,
        171 + (seed % 163) * 3 % 163,
        341 + (seed % 157) * 5 % 157,
    ]
    .map(|page| client_base + page * page_bytes)
}

fn valid_id(name: &[u8]) -> bool {
    let Some(stem) = name
        .strip_prefix(b"@rpath/")
        .and_then(|s| s.strip_suffix(b".dylib"))
    else {
        return false;
    };
    stem.first().is_some_and(u8::is_ascii_alphanumeric)
        && stem
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Plan one x86-64 PIE against two supplied Mach-O libraries. The client's
/// direct loads must name the bindings provider and optionally its reply
/// dependency. Both input orders are permitted. A two-import client must
/// reach reply through the bindings library alone.
///
/// The seed selects a deterministic test placement within the 2 MiB window
/// above __PAGEZERO. The owner authenticates inputs and checks that this
/// window is available before mapping the two pages of each image.
pub fn resolve(client: &[u8], catalog: [&[u8]; 2], seed: u64) -> result<discovery_plan> {
    let [c, d, r] = bases(seed);
    let mut list = layout::header(client, true, 2)?;
    let profile = layout::text_profile::discovery;
    let (code, text) = layout::text(&mut list, profile)?;
    // reserved1 of __stubs follows one indirect entry per GOT slot.
    // Validate the same count in both section sizes, the indirect table,
    // the chain header and the entire walk before returning a plan.
    let count = u32_at(text, 80 + 68)?;
    if !matches!(count, 2 | 3) {
        return Err(link_error::section);
    }
    let (stubs, constant) = layout::client_sections(&mut list, text, code.end, count, profile)?;
    let metadata = layout::linkedit(
        &mut list,
        client_base,
        2 * page_bytes,
        code,
        (None, 0, count),
    )?;
    let entry = layout::entry(&mut list)?;
    if !metadata.code.contains(&entry) {
        return Err(link_error::entry);
    }
    let direct_count = list.remaining as usize;
    if !(1..=2).contains(&direct_count) || count as usize != direct_count + 1 {
        return Err(link_error::command);
    }
    let first = layout::dependency(&mut list, lc_load_dylib)?;
    let second = if direct_count == 2 {
        Some(layout::dependency(&mut list, lc_load_dylib)?)
    } else {
        None
    };
    layout::finish(list)?;

    // Keep all offsets relative until both roles are known.
    let libraries = [
        read_library(catalog[0], 0, None)?,
        read_library(catalog[1], 0, None)?,
    ];
    if !libraries.iter().all(|item| valid_id(item.id)) {
        return Err(link_error::identity);
    }
    let (library_indices, target) = dependency_order(&libraries)?;
    let [bindings, reply] = library_indices.map(|i| &libraries[i]);
    // Zero means unreachable as a direct import. bind_slots always refuses
    // ordinal zero, so a transitive provider cannot satisfy a direct bind.
    let (calls, errno) = match (first, second) {
        (id, None) if id == bindings.id => (1, 0),
        (x, Some(y)) if x == bindings.id && y == reply.id => (1, 2),
        (x, Some(y)) if x == reply.id && y == bindings.id => (2, 1),
        _ => return Err(link_error::identity),
    };
    let [exit, write] = bindings.exports;
    let [error, ny] = reply.exports;
    let targets = [r + error, d + exit, d + write];
    let ordinals = [errno, calls, calls];
    let got = c + page_bytes;
    let imports = if second.is_some() {
        client_bindings::triple(bind_slots(client, metadata.fixups, targets, ordinals, got)?)
    } else {
        client_bindings::pair(bind_slots(client, metadata.fixups, targets, ordinals, got)?)
    };
    Ok(discovery_plan {
        images: [
            placement {
                base: c,
                code: span::at(c, metadata.code),
                stubs: Some(span::at(c, stubs)),
                constant: Some(span::at(c, constant)),
            },
            placement {
                base: d,
                code: span::at(d, bindings.code.clone()),
                stubs: Some(span::at(d, bindings.secondary.clone())),
                constant: None,
            },
            placement {
                base: r,
                code: span::at(r, reply.code.clone()),
                stubs: None,
                constant: Some(span::at(r, reply.secondary.clone())),
            },
        ],
        library_indices,
        entry: c + entry,
        initializers: [r + reply.init, d + bindings.init],
        ny: fixup {
            slot: d + bindings.slot,
            target: r + ny,
        },
        rebase: fixup {
            slot: r + reply.slot,
            target: r + target,
        },
        direct_count,
        imports,
        client_len: client.len(),
    })
}
