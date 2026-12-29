//! Resolve one x86-64 PIE at zero slide against one Anomalous dylib.
//!
//! This profile accepts three eager non-lazy pointers and ordinary exports.
//! It reads both files, follows no paths and writes no pointers. The caller
//! owns source authentication, placement, final protections and execution.
//! Only the two text pages and the client's sealed GOT are runtime data.
//! Both link-edit segments are file metadata.

use crate::{page_bytes, u32_at, u64_at};
use core::ops::Range;

mod layout;
#[cfg(feature = "darwin_startup")]
pub mod startup;
#[cfg(test)]
mod tests;

const client_base: u64 = 0x1_0000_0000;
const got_base: u64 = client_base + page_bytes;
const user_limit: u64 = 0x8000_0000_0000;
const install_name: &[u8] = b"@rpath/libanomalous_darwin.dylib";
const slots: usize = 3;
const client_names: [&[u8]; slots] = [b"___error", b"__exit", b"_write"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum symbol {
    error,
    exit,
    write,
}

impl symbol {
    fn parse(name: &[u8]) -> Option<Self> {
        match name {
            b"___error" => Some(Self::error),
            b"__exit" => Some(Self::exit),
            b"_write" => Some(Self::write),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct binding {
    /// Absolute address of the eight-byte GOT word in the client.
    pub slot: u64,
    /// Absolute address of the resolved function inside the dylib's __text.
    pub target: u64,
    pub symbol: symbol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct link_plan {
    pub entry: u64,
    /// Increasing slot order. The import and export orders may differ.
    pub bindings: [binding; slots],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum link_error {
    image(crate::error),
    placement,
    header,
    command,
    segment,
    section,
    identity,
    entry,
    linkedit,
    fixups,
    import,
    chain,
    export,
}

impl From<crate::error> for link_error {
    fn from(value: crate::error) -> Self {
        Self::image(value)
    }
}

type result<T> = Result<T, link_error>;

/// Produce a complete binding plan or a refusal without partial writes.
/// The library needs one aligned lower-half page above the client and GOT.
/// The owner additionally checks its reservations, stack and other mappings.
pub fn resolve(client: &[u8], library: &[u8], library_base: u64) -> result<link_plan> {
    if !(got_base + page_bytes..=user_limit - page_bytes).contains(&library_base)
        || !library_base.is_multiple_of(page_bytes)
    {
        return Err(link_error::placement);
    }
    let executable = layout::read(client, true)?;
    let dylib = layout::read(library, false)?;
    check_fixups(dylib.fixups, 2, 0)?;
    let targets = exports(dylib.trie, dylib.code, client_names)?;
    bind_client(
        client,
        executable,
        targets.map(|t| library_base + t),
        [1; slots],
    )
}

fn bind_client(
    client: &[u8],
    executable: layout::metadata<'_>,
    targets: [u64; slots],
    ordinals: [u32; slots],
) -> result<link_plan> {
    Ok(link_plan {
        entry: client_base + executable.code.start,
        bindings: bind_slots(client, executable.fixups, targets, ordinals, got_base)?,
    })
}

fn bind_slots<const N: usize>(
    client: &[u8],
    fixups: &[u8],
    targets: [u64; slots],
    ordinals: [u32; slots],
    got: u64,
) -> result<[binding; N]> {
    check_fixups(fixups, 4, N as u32)?;
    let mut imports = [symbol::error; N];
    for (out, (name, ordinal)) in imports.iter_mut().zip(import_records::<N>(fixups)?) {
        *out = symbol::parse(name).ok_or(link_error::import)?;
        if ordinal == 0 || ordinal != ordinals[*out as usize] {
            return Err(link_error::import);
        }
    }
    let mut bindings = [binding {
        slot: 0,
        target: 0,
        symbol: symbol::error,
    }; N];
    for (i, out) in bindings.iter_mut().enumerate() {
        let offset = i * 8;
        let word = u64_at(client, page_bytes as usize + offset)?;
        // DYLD_CHAINED_PTR_64 bind. The next field counts four-byte strides.
        // A single chain must cover the entire GOT exactly once. Require
        // zero addend and reserved bits, and a terminating last word.
        let next = if i + 1 == N { 0 } else { 2 };
        let index = (word & 0xff_ffff) as usize;
        if word != (1 << 63 | next << 51 | index as u64) || index >= N {
            return Err(link_error::chain);
        }
        let name = imports[index];
        *out = binding {
            slot: got + offset as u64,
            target: targets[name as usize],
            symbol: name,
        };
    }
    if !distinct(bindings.map(|b| b.symbol)) {
        return Err(link_error::chain);
    }
    Ok(bindings)
}

fn distinct<T: Eq, const N: usize>(values: [T; N]) -> bool {
    values
        .iter()
        .enumerate()
        .all(|(i, value)| !values[..i].contains(value))
}

// LLD aligns the starts table to eight bytes. Any chain is confined to a
// single __DATA_CONST page, always the segment before __LINKEDIT.
fn check_fixups(bytes: &[u8], segments: u32, count: u32) -> result<()> {
    let imports = match segments {
        2 => 48, // the original library has no pointers
        3 => 72, // startup dylib
        4 => 80, // executable
        _ => return Err(link_error::fixups),
    };
    if u32_at(bytes, 0)? != 0
        || u32_at(bytes, 4)? != 32
        || u32_at(bytes, 8)? != imports
        || u32_at(bytes, 12)? != imports + count * 4
        || u32_at(bytes, 16)? != count
        || u32_at(bytes, 20)? != 1 // DYLD_CHAINED_IMPORT
        || u64_at(bytes, 24)? != 0 // uncompressed symbol strings and padding
        || u32_at(bytes, 32)? != segments
        || u32_at(bytes, 36)? != 0
        || (count == 0 && bytes.len() != imports as usize)
    {
        return Err(link_error::fixups);
    }
    if segments == 2 {
        return if u64_at(bytes, 40)? == 0 {
            Ok(())
        } else {
            Err(link_error::fixups)
        };
    }
    let start = imports as usize - 24;
    let index = 36 + (segments as usize - 2) * 4;
    if (segments == 4 && u32_at(bytes, 40)? != 0)
        || u32_at(bytes, index)? as usize != start - 32
        || bytes
            .get(index + 4..start)
            .is_none_or(|pad| pad.iter().any(|&b| b != 0))
        || u32_at(bytes, start)? != 24
        || u32_at(bytes, start + 4)? != (2 << 16 | page_bytes as u32)
        || u64_at(bytes, start + 8)? != page_bytes
        || u32_at(bytes, start + 16)? != 0
        || u32_at(bytes, start + 20)? != 1
    {
        return Err(link_error::fixups);
    }
    Ok(())
}

fn import_records<const N: usize>(bytes: &[u8]) -> result<[(&[u8], u32); N]> {
    let records = u32_at(bytes, 8)? as usize;
    let names = bytes
        .get(u32_at(bytes, 12)? as usize..)
        .ok_or(link_error::import)?;
    let mut imports = [(&[][..], 0); N];
    let mut used = 0;
    let mut last = 0;
    for (i, name) in imports.iter_mut().enumerate() {
        let item = u32_at(bytes, records + i * 4)?;
        // Keep the two-level library ordinal. Callers check it against
        // the actual load command for the provider of this symbol.
        let offset = (item >> 9) as usize;
        if item & 0x100 != 0 || (offset != 0 && names.get(offset - 1) != Some(&0)) {
            return Err(link_error::import);
        }
        let tail = names.get(offset..).ok_or(link_error::import)?;
        let end = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(link_error::import)?;
        *name = (&tail[..end], item & 0xff);
        used += end + 1;
        last = last.max(offset + end + 1);
    }
    if !distinct(imports.map(|(name, _)| name))
        || last != used
        || !names
            .get(used..)
            .is_some_and(|pad| pad.len() < 8 && pad.iter().all(|&b| b == 0))
    {
        return Err(link_error::import);
    }
    Ok(imports)
}

// Every admitted trie offset, terminal length and code address is below
// one page. Two bytes suffice and redundant ULEB encodings are rejected.
fn uleb(bytes: &[u8], pos: &mut usize) -> result<usize> {
    let first = *bytes.get(*pos).ok_or(link_error::export)?;
    *pos += 1;
    if first < 128 {
        return Ok(first as usize);
    }
    let high = *bytes.get(*pos).ok_or(link_error::export)?;
    *pos += 1;
    if !(1..32).contains(&high) {
        return Err(link_error::export);
    }
    Ok(((high as usize) << 7) | (first as usize & 127))
}

#[derive(Clone, Copy, Default)]
struct node<'a> {
    offset: usize,
    name: &'a [u8],
}

// Walk the compact, preorder trie emitted by LLD. Each child must begin
// exactly where its predecessor ended. Refuse cycles, sharing, gaps and
// overlapping records without recursion or a file-sized visited bitmap.
fn exports<const N: usize>(bytes: &[u8], code: Range<u64>, names: [&[u8]; N]) -> result<[u64; N]> {
    let mut pending = [node::default(); N];
    let mut count = 1;
    let mut pos = 0;
    let mut targets = [0; N];
    while count > 0 {
        count -= 1;
        let current = pending[count];
        if current.offset != pos {
            return Err(link_error::export);
        }
        let length = uleb(bytes, &mut pos)?;
        if length != 0 {
            let end = pos + length;
            let name = names
                .iter()
                .position(|&v| v == current.name)
                .ok_or(link_error::export)?;
            if uleb(bytes, &mut pos)? != 0 {
                // ordinary, strong export
                return Err(link_error::export);
            }
            let address = uleb(bytes, &mut pos)? as u64;
            if pos != end || !code.contains(&address) || targets[name] != 0 {
                return Err(link_error::export);
            }
            targets[name] = address;
        }
        let children = *bytes.get(pos).ok_or(link_error::export)? as usize;
        pos += 1;
        if (length == 0) != (children > 0) || count + children > N {
            return Err(link_error::export);
        }
        let mut initials = [0; N];
        for (index, child) in pending[count..count + children]
            .iter_mut()
            .rev()
            .enumerate()
        {
            let tail = bytes.get(pos..).ok_or(link_error::export)?;
            let len = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or(link_error::export)?;
            if len == 0 || initials[..index].contains(&tail[0]) {
                return Err(link_error::export);
            }
            initials[index] = tail[0];
            // Retain a checked prefix of a requested name. This bounds the
            // walk even for long Ny exports without copying names or allocating.
            child.name = names
                .iter()
                .find_map(|candidate| {
                    let rest = candidate.strip_prefix(current.name)?;
                    rest.starts_with(&tail[..len])
                        .then(|| &candidate[..current.name.len() + len])
                })
                .ok_or(link_error::export)?;
            pos += len + 1;
            child.offset = uleb(bytes, &mut pos)?;
        }
        count += children;
    }
    if targets.contains(&0)
        || !distinct(targets)
        || bytes.len() != pos.next_multiple_of(8)
        || bytes[pos..].iter().any(|&b| b != 0)
    {
        return Err(link_error::export);
    }
    Ok(targets)
}
