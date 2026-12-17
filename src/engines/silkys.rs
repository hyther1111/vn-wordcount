//! Pure-Rust Silky's Plus (`.arc` + `.mes` bytecode) scanner.
//!
//! Parses Silky's Plus `.arc` archives (length-shifted filename decoding + pure-Rust LZSS
//! decompression in memory), strictly disambiguated from CIRCUS `.mes` games during `detect()`,
//! overlays `*_cn.arc` / patch script archives over base `Script.arc` without double-counting,
//! and walks Silky's Plus `.mes` bytecode (`0x0A`/`0x0B` dialogue text, skipping `0x33` speaker
//! names and asset paths).

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct SilkysScanner;

const MAX_INDEX_BYTES: usize = 32 * 1024 * 1024;
const MAX_MES_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SilkysEntry {
    pub name: String,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub offset: u64,
}

impl EngineScanner for SilkysScanner {
    fn id(&self) -> &'static str {
        "silkysplus"
    }

    fn display_name(&self) -> &'static str {
        "Silky's Plus"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        // Strict disambiguation from CIRCUS: require Silky's Plus `.arc` archive(s) passing exact
        // length-shifted index validation (never match CIRCUS loose `AdvData/MES/*.mes` or `.pck`/`.tcd`).
        let mut has_silkys_arc = false;
        let mut has_mes_arc = false;

        for arc_path in find_arc_files(game_dir) {
            let Ok(mut f) = File::open(&arc_path) else {
                continue;
            };
            let Ok(entries) = read_silkys_arc_index(&mut f) else {
                continue;
            };
            if entries.is_empty() {
                continue;
            }
            has_silkys_arc = true;
            if entries
                .iter()
                .any(|e| e.name.to_ascii_lowercase().ends_with(".mes"))
            {
                has_mes_arc = true;
                break;
            }
        }

        if has_mes_arc {
            Some(EngineConfidence::Exact)
        } else if has_silkys_arc || has_silkysplus_dir(game_dir) {
            Some(EngineConfidence::High)
        } else {
            None
        }
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();

        // Collect all valid Silky's Plus `.arc` files containing `.mes` scripts.
        // Order so base archives (`Script.arc`) come first and translation/patch overlays
        // (`Script_cn.arc`, `*patch*.arc`, `*chs*.arc`, `*cht*.arc`) override identical `.MES` names.
        let mut script_arcs: Vec<(u8, PathBuf, Vec<SilkysEntry>)> = Vec::new();
        for arc_path in find_arc_files(game_dir) {
            let Ok(mut f) = File::open(&arc_path) else {
                continue;
            };
            let Ok(entries) = read_silkys_arc_index(&mut f) else {
                continue;
            };
            let mes_entries: Vec<SilkysEntry> = entries
                .into_iter()
                .filter(|e| e.name.to_ascii_lowercase().ends_with(".mes"))
                .collect();
            if mes_entries.is_empty() {
                continue;
            }
            let priority = arc_overlay_priority(&arc_path);
            script_arcs.push((priority, arc_path, mes_entries));
        }

        script_arcs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut winning_mes: BTreeMap<String, (PathBuf, SilkysEntry)> = BTreeMap::new();
        for (_prio, arc_path, entries) in &script_arcs {
            let rel = arc_path
                .strip_prefix(game_dir)
                .unwrap_or(arc_path)
                .to_string_lossy()
                .into_owned();
            notes.push(format!("{rel}: {} .mes entries", entries.len()));
            for e in entries {
                let key = e.name.to_ascii_uppercase();
                winning_mes.insert(key, (arc_path.clone(), e.clone()));
            }
        }

        let mut files_scanned = 0usize;
        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut per_file_blocks: Vec<Vec<Vec<Vec<u8>>>> = Vec::new();
        let mut sample_slices: Vec<Vec<u8>> = Vec::new();

        for (_key, (arc_path, entry)) in &winning_mes {
            if !is_story_mes_name(&entry.name) {
                continue;
            }
            if !open_files.contains_key(arc_path) {
                let Ok(f) = File::open(arc_path) else {
                    continue;
                };
                open_files.insert(arc_path.clone(), f);
            }
            let Some(f) = open_files.get_mut(arc_path) else {
                continue;
            };
            let Ok(mes_bytes) = read_silkys_entry_bytes(f, entry) else {
                continue;
            };
            let blocks = extract_silkys_mes_messages(&mes_bytes);
            if !blocks.is_empty() {
                for msg in &blocks {
                    for seg in msg {
                        if sample_slices.len() < 512 && !seg.is_empty() {
                            sample_slices.push(seg.clone());
                        }
                    }
                }
                per_file_blocks.push(blocks);
                files_scanned += 1;
            }
        }

        if !per_file_blocks.is_empty() {
            let uses_hiragana_comp = corpus_uses_silkys_hiragana_compression(&sample_slices);
            if uses_hiragana_comp {
                notes.push(format!(
                    "Scanned {files_scanned} Silky's Plus .mes scripts (Shift-JIS + Hiragana compression)"
                ));
            } else {
                let refs: Vec<&[u8]> = sample_slices.iter().map(|v| v.as_slice()).collect();
                let enc = detect_legacy_encoding_for_corpus(&refs);
                notes.push(format!(
                    "Scanned {files_scanned} Silky's Plus .mes scripts ({})",
                    enc.name()
                ));
            }

            let legacy_enc = if uses_hiragana_comp {
                encoding_rs::SHIFT_JIS
            } else {
                let refs: Vec<&[u8]> = sample_slices.iter().map(|v| v.as_slice()).collect();
                detect_legacy_encoding_for_corpus(&refs)
            };

            for file_blocks in per_file_blocks {
                for msg_segs in file_blocks {
                    let mut combined = String::new();
                    for seg in msg_segs {
                        let decoded = if uses_hiragana_comp {
                            decode_silkys_jp_text(&seg)
                        } else {
                            legacy_enc.decode(&seg).0.into_owned()
                        };
                        let cleaned = clean_dialogue_line(&decoded);
                        if !cleaned.is_empty() {
                            combined.push_str(&cleaned);
                        }
                    }
                    let final_line = clean_dialogue_line(&combined);
                    if !final_line.is_empty() {
                        counter.push_line(&final_line);
                    }
                }
            }
        }

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else {
            ScanStatus::EncryptedUnsupported
        };

        Ok(ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            status,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_arc_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("arc"))
        {
            out.push(entry.into_path());
        }
    }
    out.sort();
    out
}

fn has_silkysplus_dir(game_dir: &Path) -> bool {
    WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
        .any(|e| {
            e.file_type().is_dir()
                && e.path()
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("silkysplus"))
        })
}

fn arc_overlay_priority(path: &Path) -> u8 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.contains("_cn")
        || name.contains("chs")
        || name.contains("cht")
        || name.contains("patch")
        || name.contains("update")
    {
        2
    } else if name.contains("2.") {
        1
    } else {
        0
    }
}

/// Parse a Silky's Plus `.arc` archive index in memory.
///
/// Format:
/// - `u32_le index_size`
/// - `index_size` bytes of sequential entries:
///   - `u8 name_len` (`1..=128`)
///   - `name_len` bytes decoded as `byte.wrapping_add((name_len - i) as u8)`
///   - `u32_be compressed_size`, `u32_be uncompressed_size`, `u32_be offset`
pub fn read_silkys_arc_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<Vec<SilkysEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 20 {
        return Err(ScanError::Parse("Silky's Plus .arc too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr)?;
    let index_size = u32::from_le_bytes(hdr) as usize;
    if index_size < 14
        || index_size > MAX_INDEX_BYTES
        || 4u64.saturating_add(index_size as u64) > file_len
    {
        return Err(ScanError::Parse("invalid Silky's Plus index size".into()));
    }

    let mut idx = vec![0u8; index_size];
    reader.read_exact(&mut idx)?;

    let data_min = 4u64 + (index_size as u64);
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos < idx.len() {
        let name_len = idx[pos] as usize;
        pos += 1;
        if name_len == 0 || name_len > 128 || pos + name_len + 12 > idx.len() {
            return Err(ScanError::Parse("invalid Silky's Plus index entry".into()));
        }

        let mut decoded_name = Vec::with_capacity(name_len);
        for k in 0..name_len {
            let b = idx[pos + k].wrapping_add((name_len - k) as u8);
            if b < 0x20 {
                return Err(ScanError::Parse("control byte in Silky's Plus filename".into()));
            }
            decoded_name.push(b);
        }
        pos += name_len;

        let compressed_size = u32::from_be_bytes(idx[pos..pos + 4].try_into().unwrap());
        let uncompressed_size = u32::from_be_bytes(idx[pos + 4..pos + 8].try_into().unwrap());
        let offset = u32::from_be_bytes(idx[pos + 8..pos + 12].try_into().unwrap()) as u64;
        pos += 12;

        if offset < data_min || offset.saturating_add(compressed_size as u64) > file_len {
            return Err(ScanError::Parse("Silky's Plus entry offset out of bounds".into()));
        }

        let name = encoding_rs::SHIFT_JIS
            .decode(&decoded_name)
            .0
            .into_owned();
        if !name.contains('.') {
            return Err(ScanError::Parse("Silky's Plus filename missing extension".into()));
        }

        entries.push(SilkysEntry {
            name,
            compressed_size,
            uncompressed_size,
            offset,
        });
    }

    if entries.is_empty() {
        return Err(ScanError::Parse("empty Silky's Plus index".into()));
    }

    Ok(entries)
}

/// Read and LZSS-decompress a Silky's Plus `.arc` entry strictly in RAM.
pub fn read_silkys_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &SilkysEntry,
) -> Result<Vec<u8>, ScanError> {
    if (entry.compressed_size as usize) > MAX_MES_BYTES
        || (entry.uncompressed_size as usize) > MAX_MES_BYTES
    {
        return Err(ScanError::Parse("Silky's Plus entry exceeds size cap".into()));
    }
    reader.seek(SeekFrom::Start(entry.offset))?;
    let mut comp = vec![0u8; entry.compressed_size as usize];
    reader.read_exact(&mut comp)?;

    if entry.compressed_size == entry.uncompressed_size {
        return Ok(comp);
    }
    Ok(silkys_lzss_decompress(&comp, entry.uncompressed_size as usize))
}

/// Pure-Rust Silky's Plus LZSS decompression (4096-byte ring buffer, zero-init, cursor `0xFEE`).
pub fn silkys_lzss_decompress(src: &[u8], uncomp_size: usize) -> Vec<u8> {
    let mut ring = [0u8; 4096];
    let mut r: usize = 0xFEE;
    let mut dst = Vec::with_capacity(uncomp_size);
    let mut si = 0usize;
    let mut flags: u32 = 0;

    while dst.len() < uncomp_size && si < src.len() {
        flags >>= 1;
        if (flags & 0x100) == 0 {
            flags = (src[si] as u32) | 0xFF00;
            si += 1;
        }
        if (flags & 1) != 0 {
            if si >= src.len() {
                break;
            }
            let b = src[si];
            si += 1;
            dst.push(b);
            ring[r] = b;
            r = (r + 1) & 0xFFF;
        } else {
            if si + 1 >= src.len() {
                break;
            }
            let b1 = src[si] as usize;
            let b2 = src[si + 1] as usize;
            si += 2;
            let off = b1 | ((b2 & 0xF0) << 4);
            let len = (b2 & 0x0F) + 3;
            for k in 0..len {
                if dst.len() >= uncomp_size {
                    break;
                }
                let b = ring[(off + k) & 0xFFF];
                dst.push(b);
                ring[r] = b;
                r = (r + 1) & 0xFFF;
            }
        }
    }

    dst
}

/// Walk Silky's Plus `.mes` bytecode blocks using the header message-offset table, extracting
/// dialogue text segments (`0x0A` / `0x0B`) per message while skipping `0x33` speaker names and
/// engine resource strings.
pub fn extract_silkys_mes_messages(mes: &[u8]) -> Vec<Vec<Vec<u8>>> {
    if mes.len() < 12 {
        return Vec::new();
    }
    let msg_count = u32::from_le_bytes(mes[0..4].try_into().unwrap()) as usize;
    if msg_count == 0 || msg_count > 100_000 {
        return Vec::new();
    }
    let Some(code_start) = 8usize.checked_add(msg_count.saturating_mul(4)) else {
        return Vec::new();
    };
    if code_start >= mes.len() {
        return Vec::new();
    }

    let mut offsets = Vec::with_capacity(msg_count);
    for i in 0..msg_count {
        let rel = u32::from_le_bytes(mes[8 + i * 4..12 + i * 4].try_into().unwrap()) as usize;
        let abs = code_start.saturating_add(rel);
        if abs > mes.len() {
            return Vec::new();
        }
        offsets.push(abs);
    }

    let mut messages = Vec::new();

    for idx in 0..offsets.len() {
        let start = offsets[idx];
        let end = if idx + 1 < offsets.len() && offsets[idx + 1] > start {
            offsets[idx + 1]
        } else {
            mes.len()
        };
        if start >= end {
            continue;
        }

        let mut segs: Vec<Vec<u8>> = Vec::new();
        let mut p = start;
        while p < end {
            let op = mes[p];
            p += 1;
            match op {
                // `0x0A` / `0x0B`: Dialogue text string (NUL-terminated)
                0x0A | 0x0B => {
                    let s_start = p;
                    while p < end && mes[p] != 0 {
                        p += 1;
                    }
                    if p > s_start {
                        segs.push(mes[s_start..p].to_vec());
                    }
                    if p < end {
                        p += 1; // skip NUL
                    }
                }
                // `0x33`: Push string literal (speaker names, asset filenames, config paths) — skip!
                0x33 => {
                    while p < end && mes[p] != 0 {
                        p += 1;
                    }
                    if p < end {
                        p += 1;
                    }
                }
                // 4-byte immediate operand opcodes (`0x14`, `0x15`, `0x16`, `0x19`, `0x32`)
                0x14 | 0x15 | 0x16 | 0x19 | 0x32 => {
                    p = (p + 4).min(end);
                }
                // 1-byte immediate operand opcodes (`0x1C` line break)
                0x1C => {
                    p = (p + 1).min(end);
                }
                _ => {}
            }
        }

        if !segs.is_empty() {
            messages.push(segs);
        }
    }

    messages
}

fn corpus_uses_silkys_hiragana_compression(samples: &[Vec<u8>]) -> bool {
    let mut ctrl_hiragana_hits = 0usize;
    let mut checked = 0usize;
    for s in samples {
        checked += 1;
        // Walk bytes respecting 2-byte CJK pairs (>= 0x81); standalone bytes in 0x01..=0x1F are
        // Silky's Plus single-byte Hiragana (`ぁ..そ`) and never occur in plain GBK/Shift-JIS.
        let mut i = 0usize;
        while i < s.len() {
            let b = s[i];
            if b >= 0x81 {
                i += 2;
            } else {
                if (0x01..=0x1F).contains(&b) && b != b'\t' && b != b'\r' && b != b'\n' {
                    ctrl_hiragana_hits += 1;
                }
                i += 1;
            }
        }
        if checked >= 64 {
            break;
        }
    }
    ctrl_hiragana_hits >= 5
}

/// Decode Silky's Plus JP `.mes` `0x0A` text where single bytes `0x01..=0x53` expand to
/// Shift-JIS Hiragana `0x82, 0x9E + b` (`ぁ`..`ん`), and bytes `>= 0x81` are 2-byte Shift-JIS.
pub fn decode_silkys_jp_text(raw: &[u8]) -> String {
    let mut sjis_buf = Vec::with_capacity(raw.len() * 2);
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if (0x01..=0x53).contains(&b) {
            sjis_buf.push(0x82);
            sjis_buf.push(0x9E + b);
            i += 1;
        } else if b >= 0x81 && i + 1 < raw.len() {
            sjis_buf.push(b);
            sjis_buf.push(raw[i + 1]);
            i += 2;
        } else {
            sjis_buf.push(b);
            i += 1;
        }
    }
    encoding_rs::SHIFT_JIS.decode(&sjis_buf).0.into_owned()
}

fn is_story_mes_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".mes") {
        return false;
    }
    let stem = lower.trim_end_matches(".mes");
    if matches!(
        stem,
        "start" | "init" | "sys" | "system" | "title" | "config" | "menu" | "macro" | "debug"
    ) || stem.starts_with("sys_")
        || stem.starts_with("debug_")
    {
        return false;
    }
    true
}
