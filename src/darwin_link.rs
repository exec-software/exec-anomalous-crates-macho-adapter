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
#[cfg(test)]
mod tests;

const client_base: u64 = 0x1_0000_0000;
const got_base: u64 = client_base + page_bytes;
const user_limit: u64 = 0x8000_0000_0000;
const install_name: &[u8] = b"@rpath/libanomalous_darwin.dylib";
const slots: usize = 3;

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
    let imports = imports(executable.fixups)?;
    check_fixups(dylib.fixups, false)?;
    let targets = exports(dylib.trie, dylib.code)?;
    let mut bindings = [binding {
        slot: 0,
        target: 0,
        symbol: symbol::error,
    }; slots];
    for (i, out) in bindings.iter_mut().enumerate() {
        let offset = i * 8;
        let word = u64_at(client, page_bytes as usize + offset)?;
        // DYLD_CHAINED_PTR_64 bind. The next field counts four-byte strides.
        // A single chain must cover the entire GOT exactly once. Require
        // zero addend and reserved bits, and a terminating last word.
        let next = if i + 1 == slots { 0 } else { 2 };
        let index = (word & 0xff_ffff) as usize;
        if word != (1 << 63 | next << 51 | index as u64) || index >= slots {
            return Err(link_error::chain);
        }
        let name = imports[index];
        *out = binding {
            slot: got_base + offset as u64,
            target: library_base + targets[name as usize],
            symbol: name,
        };
    }
    if !distinct(bindings.map(|b| b.symbol)) {
        return Err(link_error::chain);
    }
    Ok(link_plan {
        entry: client_base + executable.code.start,
        bindings,
    })
}

fn distinct<T: Eq>([a, b, c]: [T; slots]) -> bool {
    a != b && b != c && a != c
}

// LLD aligns the starts table to eight bytes. Only a single complete page
// of chained binds is supported. The library must have no fixups at all.
fn check_fixups(bytes: &[u8], client: bool) -> result<()> {
    let (segments, count, imports) = if client { (4, 3, 80) } else { (2, 0, 48) };
    if u32_at(bytes, 0)? != 0
        || u32_at(bytes, 4)? != 32
        || u32_at(bytes, 8)? != imports
        || u32_at(bytes, 12)? != imports + count * 4
        || u32_at(bytes, 16)? != count
        || u32_at(bytes, 20)? != 1 // DYLD_CHAINED_IMPORT
        || u64_at(bytes, 24)? != 0 // uncompressed symbol strings and padding
        || u32_at(bytes, 32)? != segments
        || u64_at(bytes, 36)? != 0
    {
        return Err(link_error::fixups);
    }
    if !client {
        return if bytes.len() == 48 && u32_at(bytes, 44)? == 0 {
            Ok(())
        } else {
            Err(link_error::fixups)
        };
    }
    // Only __DATA_CONST (segment index 2) has a starts record. Its single
    // chain starts at the first byte of the page, at the start of __got.
    if u32_at(bytes, 44)? != 24
        || u64_at(bytes, 48)? != 0
        || u32_at(bytes, 56)? != 24
        || u32_at(bytes, 60)? != (2 << 16 | page_bytes as u32)
        || u64_at(bytes, 64)? != page_bytes
        || u32_at(bytes, 72)? != 0
        || u32_at(bytes, 76)? != 1
    {
        return Err(link_error::fixups);
    }
    Ok(())
}

fn imports(bytes: &[u8]) -> result<[symbol; slots]> {
    check_fixups(bytes, true)?;
    let records = u32_at(bytes, 8)? as usize;
    let names = bytes
        .get(u32_at(bytes, 12)? as usize..)
        .ok_or(link_error::import)?;
    let mut imports = [symbol::error; slots];
    let mut used = 0;
    let mut last = 0;
    for (i, name) in imports.iter_mut().enumerate() {
        let item = u32_at(bytes, records + i * 4)?;
        // Ordinal one names our only dependency. Weak imports are excluded.
        let offset = (item >> 9) as usize;
        if item & 0x1ff != 1 || (offset != 0 && names.get(offset - 1) != Some(&0)) {
            return Err(link_error::import);
        }
        let tail = names.get(offset..).ok_or(link_error::import)?;
        let end = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(link_error::import)?;
        *name = symbol::parse(&tail[..end]).ok_or(link_error::import)?;
        used += end + 1;
        last = last.max(offset + end + 1);
    }
    if !distinct(imports)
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
struct node {
    offset: usize,
    name: [u8; 8],
    len: usize,
}

// Walk the compact, preorder trie emitted by LLD. Each child must begin
// exactly where its predecessor ended. Refuse cycles, sharing, gaps and
// overlapping records without recursion or a file-sized visited bitmap.
fn exports(bytes: &[u8], code: Range<u64>) -> result<[u64; slots]> {
    let mut pending = [node::default(); slots];
    let mut count = 1;
    let mut pos = 0;
    let mut targets = [0; slots];
    while count > 0 {
        count -= 1;
        let current = pending[count];
        if current.offset != pos {
            return Err(link_error::export);
        }
        let length = uleb(bytes, &mut pos)?;
        if length != 0 {
            let end = pos + length;
            let name = symbol::parse(&current.name[..current.len]).ok_or(link_error::export)?;
            if uleb(bytes, &mut pos)? != 0 {
                // ordinary, strong export
                return Err(link_error::export);
            }
            let address = uleb(bytes, &mut pos)? as u64;
            if pos != end || !code.contains(&address) || targets[name as usize] != 0 {
                return Err(link_error::export);
            }
            targets[name as usize] = address;
        }
        let children = *bytes.get(pos).ok_or(link_error::export)? as usize;
        pos += 1;
        if (length == 0) != (children > 0) || count + children > slots {
            return Err(link_error::export);
        }
        let mut initials = [0; slots];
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
            if len == 0
                || current.len + len > current.name.len()
                || initials[..index].contains(&tail[0])
            {
                return Err(link_error::export);
            }
            initials[index] = tail[0];
            *child = current;
            child.len += len;
            child.name[current.len..child.len].copy_from_slice(&tail[..len]);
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
