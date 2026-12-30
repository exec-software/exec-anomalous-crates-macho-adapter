//! LLD's executable and dylib command profiles. Reuse the thin reader's
//! envelope and segment checks, then require the exact section roles used
//! for eager binding. Link-edit byte ranges stay in the original files.

use super::{client_base, install_name, link_error, result};
use crate::*;
use core::ops::Range;

pub(super) struct metadata<'a> {
    pub code: Range<u64>,
    pub fixups: &'a [u8],
    pub trie: &'a [u8],
}

fn take<'a>(list: &mut commands<'a>, kind: u32, size: usize) -> result<command<'a>> {
    let record = list.next().ok_or(link_error::command)??;
    if record.kind != kind || record.bytes.len() != size {
        return Err(link_error::command);
    }
    Ok(record)
}

fn padded(bytes: &[u8], name: &[u8]) -> bool {
    bytes.starts_with(name) && bytes[name.len()..].iter().all(|&b| b == 0)
}

pub(super) fn region<'a>(
    list: &mut commands<'a>,
    name: &[u8],
    vm: (u64, u64),
    file: (u64, u64),
    permissions: u32,
    sections: usize,
) -> result<&'a [u8]> {
    let record = take(list, lc_segment_64, segment_command_bytes + sections * 80)?;
    let s = read_segment(&record, list.bytes.len())?;
    let flags = if name == b"__DATA_CONST" { 0x10 } else { 0 }; // SG_READ_ONLY
    if !padded(&s.name.bytes, name)
        || (s.vm_address, s.vm_size) != vm
        || (s.file_offset, s.file_size) != file
        || s.initial_protection != permissions
        || s.max_protection != permissions
        || s.section_count as usize != sections
        || s.flags != flags
    {
        return Err(link_error::segment);
    }
    Ok(&record.bytes[segment_command_bytes..])
}

// Section addresses must match the file bytes that the owner will map.
// The caller takes each complete 80-byte record from a checked region.
pub(super) fn section(
    record: &[u8],
    segment: &[u8],
    name: &[u8],
    base: u64,
    flags: u32,
    align: u32,
    reserved: (u32, u32),
) -> result<Range<u64>> {
    let file = u32_at(record, 48)? as u64;
    let size = u64_at(record, 40)?;
    let end = file.checked_add(size).ok_or(link_error::section)?;
    if !padded(&record[..16], name)
        || !padded(&record[16..32], segment)
        || u64_at(record, 32)? != base + file
        || size == 0
        || end > if segment == b"__DATA_CONST" { 2 * page_bytes } else { page_bytes }
        || !file.is_multiple_of(1 << align)
        || u32_at(record, 52)? != align
        || u64_at(record, 56)? != 0 // no relocations
        || u32_at(record, 64)? != flags
        || (u32_at(record, 68)?, u32_at(record, 72)?) != reserved
        || u32_at(record, 76)? != 0
    {
        return Err(link_error::section);
    }
    Ok(file..end)
}

#[derive(Clone, Copy)]
pub(super) enum text_profile {
    library,
    client,
    #[cfg(feature = "darwin_discovery")]
    discovery,
}

impl text_profile {
    // Clang uses byte or 16-byte alignment depending on the function
    // optimization and the size of a static array. Bound the exponent
    // before section() uses it as a shift count.
    fn alignment(self, _record: &[u8]) -> result<u32> {
        match self {
            Self::library => Ok(4),
            Self::client => Ok(0),
            #[cfg(feature = "darwin_discovery")]
            Self::discovery => match u32_at(_record, 52)? {
                value @ (0 | 4) => Ok(value),
                _ => Err(link_error::section),
            },
        }
    }
}

pub(super) fn text<'a>(
    list: &mut commands<'a>,
    profile: text_profile,
) -> result<(Range<u64>, &'a [u8])> {
    let client = !matches!(profile, text_profile::library);
    let base = if client { client_base } else { 0 };
    if client {
        region(
            list,
            b"__PAGEZERO",
            (0, client_base),
            (0, 0),
            vm_prot_none,
            0,
        )?;
    }
    let text = region(
        list,
        b"__TEXT",
        (base, page_bytes),
        (0, page_bytes),
        vm_prot_read | vm_prot_execute,
        if client { 3 } else { 1 },
    )?;
    let align = profile.alignment(text)?;
    let code = section(
        &text[..80],
        b"__TEXT",
        b"__text",
        base,
        0x8000_0400,
        align,
        (0, 0),
    )?;
    if code.start < list.end as u64 {
        return Err(link_error::section);
    }
    Ok((code, text))
}

pub(super) fn client_sections(
    list: &mut commands<'_>,
    text: &[u8],
    end_of_code: u64,
    imports: u32,
    profile: text_profile,
) -> result<(Range<u64>, Range<u64>)> {
    let base = client_base;
    let stubs = section(
        &text[80..160],
        b"__TEXT",
        b"__stubs",
        base,
        0x8000_0408,
        2,
        (imports, 6),
    )?;
    let record = &text[160..];
    let data = section(
        record,
        b"__TEXT",
        b"__const",
        base,
        0,
        profile.alignment(record)?,
        (0, 0),
    )?;
    let got = region(
        list,
        b"__DATA_CONST",
        (base + page_bytes, page_bytes),
        (page_bytes, page_bytes),
        vm_prot_read | vm_prot_write,
        1,
    )?;
    let pointers = section(got, b"__DATA_CONST", b"__got", base, 6, 3, (0, 0))?;
    if stubs.start < end_of_code
        || stubs.end - stubs.start != 6 * u64::from(imports)
        || data.start < stubs.end
        || pointers != (page_bytes..page_bytes + 8 * u64::from(imports))
    {
        return Err(link_error::section);
    }
    Ok((stubs, data))
}

// The two blobs used by the linker must precede the symbol tables and
// occupy disjoint ranges wholly inside __LINKEDIT.
fn blob<'a>(list: &mut commands<'a>, kind: u32, cursor: &mut usize) -> result<&'a [u8]> {
    let cmd = take(list, kind, 16)?.bytes;
    let offset = u32_at(cmd, 8)? as usize;
    let size = u32_at(cmd, 12)? as usize;
    if offset == 0 && size == 0 {
        return Ok(&[]);
    }
    if offset != *cursor || !size.is_multiple_of(8) || size == 0 {
        return Err(link_error::linkedit);
    }
    *cursor = offset.checked_add(size).ok_or(link_error::linkedit)?;
    list.bytes.get(offset..*cursor).ok_or(link_error::linkedit)
}

// The symbol and indirect tables are diagnostic only. Check their extents
// and reject relocation tables. Binding uses the chain and trie exclusively.
fn tables(
    list: &mut commands<'_>,
    cursor: usize,
    (expected_locals, exports, imports): (Option<u32>, u32, u32),
) -> result<()> {
    let sym = take(list, lc_symtab, 24)?.bytes;
    let dynamic = take(list, lc_dysymtab, 80)?.bytes;
    let locals = u32_at(dynamic, 12)?;
    // Local symbol counts vary across compilation units. A single
    // link-edit page bounds every diagnostic table and all arithmetic.
    if expected_locals.is_some_and(|n| n != locals) || u64::from(locals) > page_bytes / 16 {
        return Err(link_error::linkedit);
    }
    let symbols = locals + exports + imports;
    let indirect = cursor as u32 + 16 * symbols;
    let strings = indirect + 8 * imports;
    if u32_at(sym, 8)? != cursor as u32
        || u32_at(sym, 12)? != symbols
        || u32_at(sym, 16)? != strings
        || u32_at(sym, 20)? as u64 + strings as u64 != list.bytes.len() as u64
        || u32_at(dynamic, 8)? != 0
        || u32_at(dynamic, 16)? != locals
        || u32_at(dynamic, 20)? != exports
        || u32_at(dynamic, 24)? != locals + exports
        || u32_at(dynamic, 28)? != imports
        || dynamic[32..56].iter().any(|&b| b != 0)
        || u32_at(dynamic, 56)? != if imports != 0 { indirect } else { 0 }
        || u32_at(dynamic, 60)? != 2 * imports
        || dynamic[64..].iter().any(|&b| b != 0)
    {
        return Err(link_error::linkedit);
    }
    Ok(())
}

pub(super) fn dependency<'a>(list: &mut commands<'a>, kind: u32) -> result<&'a [u8]> {
    let record = list.next().ok_or(link_error::command)??;
    if record.kind != kind || record.bytes.len() < 24 {
        return Err(link_error::command);
    }
    let name = record.string(8).map_err(|_| link_error::identity)?;
    if u32_at(record.bytes, 8)? != 24
        || record.bytes[12..24].iter().any(|&b| b != 0)
        || record.bytes.len() != (24 + name.len() + 1).next_multiple_of(8)
        || !padded(&record.bytes[24..], name)
    {
        return Err(link_error::identity);
    }
    Ok(name)
}

pub(super) fn header(bytes: &[u8], client: bool, pages: u64) -> result<commands<'_>> {
    let (kind, subtype, flags) = if client {
        (mh_execute, 0x8000_0003, mh_pie)
    } else {
        (mh_dylib, 3, 0x0010_0000) // MH_NO_REEXPORTED_DYLIBS
    };
    let offset = pages * page_bytes;
    if !(offset + 1..=offset + page_bytes).contains(&(bytes.len() as u64)) {
        return Err(link_error::header);
    }
    let image = image::parse(bytes)?;
    if image.cpu_type() != cpu_type_x86_64
        || image.cpu_subtype() != subtype
        || image.file_type() != kind
        || image.flags() != mh_noundefs | mh_dyldlink | mh_twolevel | flags
        || u32_at(bytes, 28)? != 0
    {
        return Err(link_error::header);
    }
    Ok(image.commands())
}

pub(super) fn linkedit<'a>(
    list: &mut commands<'a>,
    base: u64,
    offset: u64,
    code: Range<u64>,
    counts: (Option<u32>, u32, u32),
) -> result<metadata<'a>> {
    let bytes = list.bytes;
    let bytes_left = bytes.len() as u64 - offset;
    region(
        list,
        b"__LINKEDIT",
        (base + offset, bytes_left),
        (offset, bytes_left),
        vm_prot_read,
        0,
    )?;
    let mut cursor = offset as usize;
    let fixups = blob(list, lc_dyld_chained_fixups, &mut cursor)?;
    let trie = blob(list, lc_dyld_exports_trie, &mut cursor)?;
    if fixups.is_empty() || trie.is_empty() != (counts.1 == 0) {
        return Err(link_error::linkedit);
    }
    tables(list, cursor, counts)?;
    Ok(metadata { code, fixups, trie })
}

pub(super) fn build_version(list: &mut commands<'_>) -> result<()> {
    let build = take(list, lc_build_version, 32)?.bytes;
    if u32_at(build, 8)? != identity::platform_macos
        || u32_at(build, 12)? != 12 << 16
        || u32_at(build, 16)? != 12 << 16
        || u32_at(build, 20)? != 1
        || u32_at(build, 24)? != 4
    {
        return Err(link_error::identity);
    }
    Ok(())
}

pub(super) fn finish(list: commands<'_>) -> result<()> {
    if list.remaining != 0 || list.offset != list.end {
        return Err(link_error::command);
    }
    Ok(())
}

pub(super) fn entry(list: &mut commands<'_>) -> result<u64> {
    let loader = take(list, lc_load_dylinker, 32)?;
    if u32_at(loader.bytes, 8)? != 12 || !padded(&loader.bytes[12..], b"/usr/lib/dyld") {
        return Err(link_error::identity);
    }
    build_version(list)?;
    let main = take(list, lc_main, 24)?.bytes;
    if u64_at(main, 16)? != 0 {
        return Err(link_error::entry);
    }
    Ok(u64_at(main, 8)?)
}

// Leave the dependency list to the calling profile.
pub(super) fn prefix(bytes: &[u8], client: bool) -> result<(metadata<'_>, commands<'_>)> {
    let (profile, base, pages, counts) = if client {
        (text_profile::client, client_base, 2, (Some(4), 0, 3))
    } else {
        (text_profile::library, 0, 1, (Some(3), 3, 0))
    };
    let mut list = header(bytes, client, pages)?;
    let (code, text) = text(&mut list, profile)?;
    if client {
        client_sections(&mut list, text, code.end, 3, profile)?;
    }
    let metadata = linkedit(&mut list, base, pages * page_bytes, code, counts)?;
    if client {
        if entry(&mut list)? != metadata.code.start {
            return Err(link_error::entry);
        }
    } else {
        if dependency(&mut list, lc_id_dylib)? != install_name {
            return Err(link_error::identity);
        }
        build_version(&mut list)?;
    }
    Ok((metadata, list))
}

pub(super) fn read(bytes: &[u8], client: bool) -> result<metadata<'_>> {
    let (metadata, mut list) = prefix(bytes, client)?;
    if client && dependency(&mut list, lc_load_dylib)? != install_name {
        return Err(link_error::identity);
    }
    finish(list)?;
    Ok(metadata)
}
