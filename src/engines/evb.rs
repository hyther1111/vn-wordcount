//! Pure-Rust streaming Enigma Virtual Box (`EVB\0`) virtual filesystem reader + aPLib decompressor.
//!
//! Many visual novel localization patches pack overridden script files (`.mes`, `.mjo`, `.txt`,
//! `.pack`, compiled BGI scripts, etc.) inside standard Enigma Virtual Box executables (`*_cn.exe`,
//! `*_chs.exe`) or external packages (`*.dat`). This module reads `EVB\0` trees strictly read-only
//! via `File::seek` without executing any binary.

use crate::is_ignored_dir_name;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const EVB_MAGIC_HDR: &[u8; 8] = b"EVB\x00\x40\x00\x00\x00";
const MAX_EVB_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EVB_TREE_BYTES: usize = 32 * 1024 * 1024;
const MAX_EVB_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct EvbEntry {
    /// Virtual path inside the EVB tree (forward-slash separated, e.g. `Advdata/MES/ep01.mes`).
    pub path: String,
    pub orig_size: u64,
    pub stored_size: u64,
    pub data_offset: u64,
}

impl EvbEntry {
    pub fn file_name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

/// Find Enigma Virtual Box (`EVB\0`) `.dat` packages and packed `.exe` loaders up to `max_depth`.
pub fn find_evb_containers(game_dir: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(max_depth)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "dat" | "exe") {
            continue;
        }
        let Ok(meta) = std::fs::metadata(p) else {
            continue;
        };
        if meta.len() < 128 {
            continue;
        }
        if let Ok(mut f) = File::open(p) {
            if locate_evb_header(&mut f, meta.len()).is_some() {
                out.push(p.to_path_buf());
            }
        }
    }
    out.sort();
    out
}

/// Locate the `EVB\0\x40\x00\x00\x00` header offset in a `.dat` package or PE `.exe`.
pub fn locate_evb_header<R: Read + Seek>(reader: &mut R, file_len: u64) -> Option<u64> {
    if file_len < 128 {
        return None;
    }
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut head = [0u8; 8];
    reader.read_exact(&mut head).ok()?;
    if &head == EVB_MAGIC_HDR {
        return Some(0);
    }
    // Only scan PE executables (`MZ`) for an embedded EVB virtual filesystem
    if &head[0..2] != b"MZ" {
        return None;
    }

    let scan_limit = file_len.min(MAX_EVB_SCAN_BYTES);
    let chunk_size: usize = 512 * 1024;
    let overlap: usize = 8;
    let mut buf = vec![0u8; chunk_size];
    let mut pos: u64 = 0;

    while pos < scan_limit {
        let to_read = ((scan_limit - pos) as usize).min(chunk_size);
        if to_read < 8 {
            break;
        }
        reader.seek(SeekFrom::Start(pos)).ok()?;
        reader.read_exact(&mut buf[..to_read]).ok()?;
        if let Some(rel) = find_bytes(&buf[..to_read], EVB_MAGIC_HDR) {
            return Some(pos + rel as u64);
        }
        if pos + (to_read as u64) >= scan_limit {
            break;
        }
        pos += (to_read - overlap) as u64;
    }

    None
}

/// Parse all virtual file entries from an Enigma Virtual Box (`EVB\0`) container.
pub fn read_evb_entries<R: Read + Seek>(reader: &mut R) -> Option<Vec<EvbEntry>> {
    let file_len = reader.seek(SeekFrom::End(0)).ok()?;
    let evb_off = locate_evb_header(reader, file_len)?;

    reader.seek(SeekFrom::Start(evb_off + 0x40)).ok()?;
    let mut ts_bytes = [0u8; 4];
    reader.read_exact(&mut ts_bytes).ok()?;
    let tree_size = u32::from_le_bytes(ts_bytes) as usize;
    if tree_size < 32 || tree_size > MAX_EVB_TREE_BYTES {
        return None;
    }
    let tree_total = tree_size.checked_add(4)?;
    if evb_off.checked_add(0x40)?.checked_add(tree_total as u64)? > file_len {
        return None;
    }

    reader.seek(SeekFrom::Start(evb_off + 0x40)).ok()?;
    let mut tree = vec![0u8; tree_total];
    reader.read_exact(&mut tree).ok()?;

    let root_count = u32::from_le_bytes(tree.get(12..16)?.try_into().ok()?) as usize;
    if root_count == 0 || root_count > 10_000 {
        return None;
    }

    let data_base = evb_off.checked_add(0x40)?.checked_add(tree_total as u64)?;
    let mut pos = 19usize;
    let mut out = Vec::new();

    for _ in 0..root_count {
        walk_evb_node(&tree, &mut pos, "", data_base, file_len, &mut out, 0)?;
    }

    Some(out)
}

fn walk_evb_node(
    tree: &[u8],
    pos: &mut usize,
    prefix: &str,
    data_base: u64,
    file_len: u64,
    out: &mut Vec<EvbEntry>,
    depth: usize,
) -> Option<()> {
    if depth > 64 || *pos + 12 > tree.len() {
        return None;
    }
    let child_cnt = u32::from_le_bytes(tree[*pos + 8..*pos + 12].try_into().ok()?) as usize;
    *pos += 12;

    let name = read_utf16le_z(tree, pos)?;
    let node_type = *tree.get(*pos)?;
    *pos += 1;

    // Strip the `%DEFAULT FOLDER%` root placeholder so paths look like `Advdata/MES/foo.mes`
    let cur_path = if prefix.is_empty() && name.starts_with('%') && name.ends_with('%') {
        String::new()
    } else if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    };

    match node_type {
        3 => {
            // Directory node: 29 bytes metadata after node_type
            if *pos + 29 > tree.len() || child_cnt > 100_000 {
                return None;
            }
            *pos += 29;
            for _ in 0..child_cnt {
                walk_evb_node(tree, pos, &cur_path, data_base, file_len, out, depth + 1)?;
            }
            Some(())
        }
        2 => {
            // File node: 57 bytes metadata after node_type
            if *pos + 57 > tree.len() {
                return None;
            }
            let meta = &tree[*pos..*pos + 57];
            *pos += 57;
            let orig_size = u64::from_le_bytes(meta[2..10].try_into().ok()?);
            let rel_off = u64::from_le_bytes(meta[41..49].try_into().ok()?);
            let stored_size = u64::from_le_bytes(meta[49..57].try_into().ok()?);
            let abs_off = data_base.checked_add(rel_off)?;
            if abs_off.checked_add(stored_size)? <= file_len {
                out.push(EvbEntry {
                    path: cur_path,
                    orig_size,
                    stored_size,
                    data_offset: abs_off,
                });
            }
            Some(())
        }
        _ => None,
    }
}

/// Read only the first `max_bytes` of an EVB virtual file entry (decompressing at most the first
/// 64 KiB chunk when compressed). Ideal for fast magic-byte sniffing before full extraction.
pub fn read_evb_entry_prefix<R: Read + Seek>(
    reader: &mut R,
    entry: &EvbEntry,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    if max_bytes == 0 || entry.orig_size == 0 || entry.stored_size == 0 {
        return Some(Vec::new());
    }
    if entry.orig_size == entry.stored_size {
        let n = (entry.stored_size as usize).min(max_bytes);
        reader.seek(SeekFrom::Start(entry.data_offset)).ok()?;
        let mut buf = vec![0u8; n];
        reader.read_exact(&mut buf).ok()?;
        return Some(buf);
    }
    // Compressed: read chunk header (first 12 bytes) to locate chunk 0 only
    if entry.stored_size < 12 {
        return None;
    }
    reader.seek(SeekFrom::Start(entry.data_offset)).ok()?;
    let mut head = [0u8; 12];
    reader.read_exact(&mut head).ok()?;
    let hdr_sz = u32::from_le_bytes(head[0..4].try_into().ok()?) as u64;
    let comp_size = u32::from_le_bytes(head[8..12].try_into().ok()?) as usize;
    if hdr_sz < 12 || hdr_sz + (comp_size as u64) > entry.stored_size || comp_size > 128 * 1024 {
        return None;
    }
    reader
        .seek(SeekFrom::Start(entry.data_offset.checked_add(hdr_sz)?))
        .ok()?;
    let mut chunk = vec![0u8; comp_size];
    reader.read_exact(&mut chunk).ok()?;
    let first_chunk_orig = (entry.orig_size as usize).min(65_536);
    let mut dec = if comp_size == first_chunk_orig {
        chunk
    } else {
        decompress_aplib(&chunk, first_chunk_orig)?
    };
    dec.truncate(max_bytes);
    Some(dec)
}

/// Read (and aPLib-decompress if compressed) a single virtual file entry from an EVB container.
pub fn read_evb_entry_bytes<R: Read + Seek>(reader: &mut R, entry: &EvbEntry) -> Option<Vec<u8>> {
    if entry.orig_size > MAX_EVB_ENTRY_BYTES || entry.stored_size > MAX_EVB_ENTRY_BYTES {
        return None;
    }
    reader.seek(SeekFrom::Start(entry.data_offset)).ok()?;
    let mut raw = vec![0u8; entry.stored_size as usize];
    reader.read_exact(&mut raw).ok()?;

    if entry.orig_size == entry.stored_size {
        return Some(raw);
    }

    // Compressed EVB file: u32 chunk_table_size (>= 12), followed by chunk descriptors:
    // each non-final chunk has 12 bytes `(u32 flags, u32 comp_size, u32 next_offset)` and
    // the final chunk has 8 bytes `(u32 flags, u32 comp_size)`.
    if raw.len() < 12 {
        return None;
    }
    let hdr_sz = u32::from_le_bytes(raw[0..4].try_into().ok()?) as usize;
    if hdr_sz < 12 || hdr_sz > raw.len() {
        return None;
    }

    let orig = entry.orig_size as usize;
    let mut out = Vec::with_capacity(orig);
    let mut cur = hdr_sz;
    let mut p = 4usize;

    while p + 8 <= hdr_sz && out.len() < orig {
        let comp_size = u32::from_le_bytes(raw[p + 4..p + 8].try_into().ok()?) as usize;
        let next_off = if p + 12 <= hdr_sz {
            u32::from_le_bytes(raw[p + 8..p + 12].try_into().ok()?) as usize
        } else {
            cur.saturating_add(comp_size)
        };
        p += 12;

        let end = cur.checked_add(comp_size)?;
        if end > raw.len() {
            return None;
        }
        let chunk = &raw[cur..end];
        let remaining = orig - out.len();
        let expected_chunk = remaining.min(65_536);
        if comp_size == expected_chunk {
            out.extend_from_slice(chunk);
        } else {
            let dec = decompress_aplib(chunk, expected_chunk)?;
            out.extend_from_slice(&dec);
        }
        cur = next_off;
    }

    if out.len() > orig {
        out.truncate(orig);
    }
    Some(out)
}

/// Pure-Rust aPLib decompressor (used by compressed Enigma Virtual Box chunks).
pub fn decompress_aplib(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if src.is_empty() {
        return Some(Vec::new());
    }
    struct BitReader<'a> {
        src: &'a [u8],
        si: usize,
        tag: u8,
        bit_count: u8,
    }
    impl<'a> BitReader<'a> {
        fn read_byte(&mut self) -> Option<u8> {
            let b = *self.src.get(self.si)?;
            self.si += 1;
            Some(b)
        }
        fn get_bit(&mut self) -> Option<u32> {
            if self.bit_count == 0 {
                self.tag = self.read_byte()?;
                self.bit_count = 8;
            }
            self.bit_count -= 1;
            Some(((self.tag >> self.bit_count) & 1) as u32)
        }
        fn get_gamma(&mut self) -> Option<usize> {
            let mut res = 1usize;
            loop {
                res = res.checked_shl(1)?.checked_add(self.get_bit()? as usize)?;
                if self.get_bit()? == 0 {
                    break;
                }
            }
            Some(res)
        }
    }

    let mut br = BitReader {
        src,
        si: 0,
        tag: 0,
        bit_count: 0,
    };
    let mut out = Vec::with_capacity(max_out.min(65_536));
    out.push(br.read_byte()?);
    let mut lwm = false;
    let mut r0 = 0usize;

    while br.si < src.len() && out.len() <= max_out {
        if br.get_bit()? == 1 {
            if br.get_bit()? == 1 {
                if br.get_bit()? == 1 {
                    let mut offs = 0usize;
                    for _ in 0..4 {
                        offs = (offs << 1) | (br.get_bit()? as usize);
                    }
                    if offs == 0 {
                        out.push(0);
                    } else {
                        let b = *out.get(out.len().checked_sub(offs)?)?;
                        out.push(b);
                    }
                    lwm = false;
                } else {
                    let b = br.read_byte()?;
                    let len = 2usize + ((b & 1) as usize);
                    let offs = (b >> 1) as usize;
                    if offs == 0 {
                        break;
                    }
                    copy_back(&mut out, offs, len, max_out)?;
                    r0 = offs;
                    lwm = true;
                }
            } else {
                let offs_gamma = br.get_gamma()?;
                if !lwm && offs_gamma == 2 {
                    let len = br.get_gamma()?;
                    copy_back(&mut out, r0, len, max_out)?;
                } else {
                    let hi = offs_gamma.checked_sub(if lwm { 2 } else { 3 })?;
                    let lo = br.read_byte()? as usize;
                    let offs = hi.checked_shl(8)?.checked_add(lo)?;
                    let mut len = br.get_gamma()?;
                    if offs >= 32_000 {
                        len += 1;
                    }
                    if offs >= 1_280 {
                        len += 1;
                    }
                    if offs < 128 {
                        len += 2;
                    }
                    copy_back(&mut out, offs, len, max_out)?;
                    r0 = offs;
                }
                lwm = true;
            }
        } else {
            out.push(br.read_byte()?);
            lwm = false;
        }
    }

    Some(out)
}

fn copy_back(out: &mut Vec<u8>, offs: usize, len: usize, max_out: usize) -> Option<()> {
    if offs == 0 || offs > out.len() || out.len().saturating_add(len) > max_out.saturating_add(64) {
        return None;
    }
    for _ in 0..len {
        let b = out[out.len() - offs];
        out.push(b);
    }
    Some(())
}

fn read_utf16le_z(buf: &[u8], pos: &mut usize) -> Option<String> {
    let start = *pos;
    let mut end = start;
    while end + 1 < buf.len() {
        if buf[end] == 0 && buf[end + 1] == 0 {
            let units: Vec<u16> = buf[start..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            *pos = end + 2;
            return Some(String::from_utf16_lossy(&units));
        }
        end += 2;
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut pos = 0usize;
    while let Some(rel) = memchr::memchr(first, &haystack[pos..]) {
        let idx = pos + rel;
        if idx + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}
