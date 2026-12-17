//! Pure-Rust WillPlus / AdvHD (`.arc` v1/v2 + `.ws2` scripts) scanner.
//!
//! Parses unencrypted AdvHD `.arc` archives in memory, decodes `.ws2` bytecode via
//! `byte.rotate_right(2)`, extracts dialogue text (skipping `0x15` speaker name opcodes),
//! strips AdvHD inline formatting (`%LF`, `%LC`, `%K`, `%P`, ruby tags), and supports
//! optional Universal Injector Framework (`uif_config.json`) character substitution maps.

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct AdvhdScanner;

const MAX_INDEX_BYTES: usize = 32 * 1024 * 1024;
const MAX_WS2_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AdvhdEntry {
    pub name: String,
    pub offset: u64,
    pub size: u32,
}

impl EngineScanner for AdvhdScanner {
    fn id(&self) -> &'static str {
        "advhd"
    }

    fn display_name(&self) -> &'static str {
        "WillPlus / AdvHD"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let mut has_advhd_arc = false;
        let mut has_ws2_arc = false;

        for arc_path in find_arc_files(game_dir) {
            let Ok(mut f) = File::open(&arc_path) else {
                continue;
            };
            let Ok(entries) = read_advhd_arc_index(&mut f) else {
                continue;
            };
            if entries.is_empty() {
                continue;
            }
            if entries
                .iter()
                .any(|e| e.name.to_ascii_lowercase().ends_with(".ws2"))
            {
                has_ws2_arc = true;
                break;
            }
            let fname = arc_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if fname.starts_with("rio") || fname.starts_with("chip") {
                has_advhd_arc = true;
            }
        }

        if has_ws2_arc {
            Some(EngineConfidence::Exact)
        } else if has_advhd_arc {
            Some(EngineConfidence::High)
        } else {
            None
        }
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;

        // Group `.arc` files by their parent directory so multi-episode bundles (e.g. 4 mini-afters)
        // each apply their own local `uif_config.json` substitution map and encoding detection.
        let mut by_dir: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
        for arc_path in find_arc_files(game_dir) {
            let parent = arc_path
                .parent()
                .unwrap_or(game_dir)
                .to_path_buf();
            by_dir.entry(parent).or_default().push(arc_path);
        }

        let mut archives_used = 0usize;

        for (dir, arcs) in by_dir {
            let uif_map = load_uif_char_map(&dir);
            let mut raw_lines_by_script: Vec<Vec<Vec<u8>>> = Vec::new();
            let mut sample_slices: Vec<Vec<u8>> = Vec::new();
            let mut dir_ws2_count = 0usize;

            for arc_path in arcs {
                let Ok(mut f) = File::open(&arc_path) else {
                    continue;
                };
                let Ok(entries) = read_advhd_arc_index(&mut f) else {
                    continue;
                };
                let ws2_entries: Vec<AdvhdEntry> = entries
                    .into_iter()
                    .filter(|e| is_story_ws2_name(&e.name))
                    .collect();
                if ws2_entries.is_empty() {
                    continue;
                }
                archives_used += 1;

                for entry in ws2_entries {
                    if (entry.size as usize) > MAX_WS2_BYTES || entry.size == 0 {
                        continue;
                    }
                    if f.seek(SeekFrom::Start(entry.offset)).is_err() {
                        continue;
                    }
                    let mut raw = vec![0u8; entry.size as usize];
                    if f.read_exact(&mut raw).is_err() {
                        continue;
                    }
                    let decoded = decode_ws2_bytes(&raw);
                    let extracted = extract_ws2_dialogue_bytes(&decoded);
                    if !extracted.is_empty() {
                        for s in &extracted {
                            if sample_slices.len() < 512 && s.iter().any(|&b| b >= 0x80) {
                                sample_slices.push(s.clone());
                            }
                        }
                        raw_lines_by_script.push(extracted);
                    }
                    dir_ws2_count += 1;
                    files_scanned += 1;
                }
            }

            if dir_ws2_count == 0 {
                continue;
            }

            let enc = if uif_map.is_some() {
                // UIF character substitution patches encode text in Shift-JIS and remap glyphs at render time
                encoding_rs::SHIFT_JIS
            } else {
                let refs: Vec<&[u8]> = sample_slices.iter().map(|v| v.as_slice()).collect();
                detect_legacy_encoding_for_corpus(&refs)
            };

            let rel_dir = dir
                .strip_prefix(game_dir)
                .unwrap_or(&dir)
                .to_string_lossy()
                .into_owned();
            if uif_map.is_some() {
                notes.push(format!(
                    "{}: {dir_ws2_count} .ws2 scripts (Shift-JIS + uif_config.json char map)",
                    if rel_dir.is_empty() { "." } else { &rel_dir }
                ));
            } else {
                notes.push(format!(
                    "{}: {dir_ws2_count} .ws2 scripts ({})",
                    if rel_dir.is_empty() { "." } else { &rel_dir },
                    enc.name()
                ));
            }

            for script_lines in raw_lines_by_script {
                for raw_line in script_lines {
                    let mut decoded = enc.decode(&raw_line).0.into_owned();
                    if let Some(ref map) = uif_map {
                        decoded = apply_char_map(&decoded, map);
                    }
                    let cleaned = clean_ws2_dialogue(&decoded);
                    if !cleaned.is_empty() {
                        counter.push_line(&cleaned);
                    }
                }
            }
        }

        if archives_used > 0 {
            notes.push(format!(
                "Scanned {files_scanned} .ws2 scripts across {archives_used} AdvHD .arc archive(s) in memory"
            ));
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
        .max_depth(3)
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

/// Parse an AdvHD `.arc` archive index (supporting both AdvHD v2 UTF-16LE and v1 grouped ASCII).
pub fn read_advhd_arc_index<R: Read + Seek>(reader: &mut R) -> Result<Vec<AdvhdEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 16 {
        return Err(ScanError::Parse("AdvHD .arc too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 16];
    reader.read_exact(&mut hdr)?;

    // Reject known non-AdvHD `.arc` signatures immediately
    if hdr.starts_with(b"MajiroArcV") || hdr.starts_with(b"PACK") || hdr.starts_with(b"ARC") {
        return Err(ScanError::Parse("not an AdvHD archive".into()));
    }

    // Try AdvHD v2 first: u32 count, u32 index_size, then `count` records of (u32 size, u32 offset, UTF-16LE NUL name)
    if let Ok(entries) = try_read_advhd_v2(reader, file_len, &hdr) {
        return Ok(entries);
    }

    // Fallback to AdvHD v1: u32 ext_count, then `ext_count` groups of (4-byte ASCII ext, u32 count, u32 table_offset)
    try_read_advhd_v1(reader, file_len, &hdr)
}

fn try_read_advhd_v2<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    hdr: &[u8; 16],
) -> Result<Vec<AdvhdEntry>, ScanError> {
    let count = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let index_size = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if count == 0
        || count > 100_000
        || index_size < 12
        || index_size > MAX_INDEX_BYTES
        || 8u64 + (index_size as u64) > file_len
    {
        return Err(ScanError::Parse("invalid AdvHD v2 header".into()));
    }

    // Quick sanity check on entry 0's first UTF-16LE code unit at offset 16 (avoid reading huge wrong indices)
    let first_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
    let first_off = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as u64;
    let data_base = 8u64 + (index_size as u64);
    if data_base.saturating_add(first_off).saturating_add(first_size) > file_len {
        return Err(ScanError::Parse("AdvHD v2 entry 0 out of bounds".into()));
    }

    reader.seek(SeekFrom::Start(8))?;
    let mut idx = vec![0u8; index_size];
    reader.read_exact(&mut idx)?;

    let mut entries = Vec::with_capacity(count);
    let mut pos = 0usize;
    for _ in 0..count {
        if pos + 10 > idx.len() {
            return Err(ScanError::Parse("truncated AdvHD v2 entry".into()));
        }
        let size = u32::from_le_bytes(idx[pos..pos + 4].try_into().unwrap());
        let rel_off = u32::from_le_bytes(idx[pos + 4..pos + 8].try_into().unwrap()) as u64;
        pos += 8;

        let mut u16s = Vec::new();
        let mut found_nul = false;
        while pos + 2 <= idx.len() {
            let ch = u16::from_le_bytes([idx[pos], idx[pos + 1]]);
            pos += 2;
            if ch == 0 {
                found_nul = true;
                break;
            }
            if u16s.len() > 260 {
                return Err(ScanError::Parse("AdvHD v2 filename too long".into()));
            }
            u16s.push(ch);
        }
        if !found_nul || u16s.is_empty() {
            return Err(ScanError::Parse("invalid AdvHD v2 UTF-16 filename".into()));
        }
        let name = String::from_utf16(&u16s)
            .map_err(|_| ScanError::Parse("non-UTF16 AdvHD v2 filename".into()))?;
        if name.chars().any(|c| c.is_control()) {
            return Err(ScanError::Parse("control char in AdvHD v2 filename".into()));
        }
        let abs_off = data_base.saturating_add(rel_off);
        if abs_off.saturating_add(size as u64) > file_len {
            return Err(ScanError::Parse("AdvHD v2 data out of bounds".into()));
        }
        entries.push(AdvhdEntry {
            name,
            offset: abs_off,
            size,
        });
    }

    if pos != idx.len() {
        return Err(ScanError::Parse("AdvHD v2 index length mismatch".into()));
    }

    Ok(entries)
}

fn try_read_advhd_v1<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    hdr: &[u8; 16],
) -> Result<Vec<AdvhdEntry>, ScanError> {
    let ext_count = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    if ext_count == 0 || ext_count > 32 {
        return Err(ScanError::Parse("invalid AdvHD v1 ext count".into()));
    }
    let dir_bytes = ext_count * 12;
    if 4u64 + (dir_bytes as u64) > file_len {
        return Err(ScanError::Parse("AdvHD v1 header out of bounds".into()));
    }

    reader.seek(SeekFrom::Start(4))?;
    let mut dir_buf = vec![0u8; dir_bytes];
    reader.read_exact(&mut dir_buf)?;

    let mut groups = Vec::with_capacity(ext_count);
    for i in 0..ext_count {
        let base = i * 12;
        let ext_raw = &dir_buf[base..base + 4];
        let ext_end = ext_raw.iter().position(|&b| b == 0).unwrap_or(4);
        if ext_end == 0 || !ext_raw[..ext_end].iter().all(|b| b.is_ascii_alphanumeric()) {
            return Err(ScanError::Parse("invalid AdvHD v1 extension tag".into()));
        }
        let ext = String::from_utf8_lossy(&ext_raw[..ext_end]).into_owned();
        let count = u32::from_le_bytes(dir_buf[base + 4..base + 8].try_into().unwrap()) as usize;
        let table_off = u32::from_le_bytes(dir_buf[base + 8..base + 12].try_into().unwrap()) as u64;
        if count == 0 || count > 50_000 || table_off >= file_len {
            return Err(ScanError::Parse("invalid AdvHD v1 group metadata".into()));
        }
        groups.push((ext, count, table_off));
    }

    // Try standard 17-byte entry (9-byte name + u32 size + u32 offset), else 21-byte (13-byte name + u32 size + u32 offset)
    for name_len in [9usize, 13usize] {
        let rec_len = name_len + 8;
        let mut entries = Vec::new();
        let mut ok = true;

        for (ext, count, table_off) in &groups {
            let need = (*count as u64) * (rec_len as u64);
            if table_off.saturating_add(need) > file_len {
                ok = false;
                break;
            }
            if reader.seek(SeekFrom::Start(*table_off)).is_err() {
                ok = false;
                break;
            }
            let mut buf = vec![0u8; need as usize];
            if reader.read_exact(&mut buf).is_err() {
                ok = false;
                break;
            }
            for k in 0..*count {
                let rec = &buf[k * rec_len..(k + 1) * rec_len];
                let nend = rec[..name_len].iter().position(|&b| b == 0).unwrap_or(name_len);
                if nend == 0 || rec[..nend].iter().any(|&b| b < 0x20) {
                    ok = false;
                    break;
                }
                let stem = encoding_rs::SHIFT_JIS.decode(&rec[..nend]).0;
                let size = u32::from_le_bytes(rec[name_len..name_len + 4].try_into().unwrap());
                let offset =
                    u32::from_le_bytes(rec[name_len + 4..name_len + 8].try_into().unwrap()) as u64;
                if offset.saturating_add(size as u64) > file_len {
                    ok = false;
                    break;
                }
                entries.push(AdvhdEntry {
                    name: format!("{stem}.{ext}"),
                    offset,
                    size,
                });
            }
            if !ok {
                break;
            }
        }

        if ok && !entries.is_empty() {
            return Ok(entries);
        }
    }

    Err(ScanError::Parse("AdvHD v1 entry validation failed".into()))
}

/// Decode obfuscated `.ws2` bytes strictly in RAM (`byte.rotate_right(2)`).
#[inline]
pub fn decode_ws2_bytes(raw: &[u8]) -> Vec<u8> {
    raw.iter().map(|&b| b.rotate_right(2)).collect()
}

/// Extract dialogue text byte slices from a decoded `.ws2` script.
///
/// Handles AdvHD `.ws2` text display opcode `0x14 <u32 text_id> <tag_str\0> <dialogue\0>`
/// (excluding `0x15` speaker-name opcodes and engine asset strings) plus choice labels (`0x0F`).
pub fn extract_ws2_dialogue_bytes(ws2: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < ws2.len() {
        // Primary AdvHD dialogue opcode: `0x14 <u32 id> <ascii_tag\0> <dialogue_text\0>`
        if ws2[i] == 0x14 && i + 8 < ws2.len() {
            let text_id = u32::from_le_bytes([ws2[i + 1], ws2[i + 2], ws2[i + 3], ws2[i + 4]]);
            if text_id < 1_000_000 {
                // Parse short ASCII tag string (typically `"char"` or `""`)
                let tag_start = i + 5;
                let mut tag_end = tag_start;
                while tag_end < ws2.len() && tag_end - tag_start <= 16 && ws2[tag_end] != 0 {
                    tag_end += 1;
                }
                let valid_tag = tag_end < ws2.len()
                    && ws2[tag_end] == 0
                    && ws2[tag_start..tag_end]
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');

                if valid_tag {
                    let tag = &ws2[tag_start..tag_end];
                    let text_start = tag_end + 1;
                    let mut text_end = text_start;
                    while text_end < ws2.len() && text_end - text_start <= 4096 && ws2[text_end] != 0 {
                        text_end += 1;
                    }
                    if text_end < ws2.len()
                        && ws2[text_end] == 0
                        && text_end > text_start
                        && looks_like_ws2_dialogue_payload(&ws2[text_start..text_end], tag)
                    {
                        out.push(ws2[text_start..text_end].to_vec());
                        i = text_end + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    out
}

fn looks_like_ws2_dialogue_payload(payload: &[u8], tag: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    // Reject embedded binary control characters (allow \t, \r, \n)
    if payload
        .iter()
        .any(|&b| b < 0x20 && b != b'\t' && b != b'\r' && b != b'\n')
    {
        return false;
    }
    let has_ws2_marker = payload.windows(2).any(|w| {
        w == b"%K" || w == b"%P" || w == b"%L" || w == b"%N"
    });
    let has_non_ascii = payload.iter().any(|&b| b >= 0x80);

    // If tag is `"char"` (standard AdvHD dialogue opcode) or payload has `%K`/`%P`, accept CJK or multi-word text
    if tag.eq_ignore_ascii_case(b"char") || has_ws2_marker {
        return has_non_ascii || payload.contains(&b' ');
    }
    // For empty/other tag, require `%K`/`%P` marker AND non-ASCII bytes to avoid false positives in bytecode
    has_ws2_marker && has_non_ascii
}

/// Strip AdvHD inline control sequences (`%LF`, `%LC`, `%K`, `%P`, `%N`, `%R`, ruby tags)
/// and normalize whitespace.
pub fn clean_ws2_dialogue(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        // Strip literal `\n` / `\r` line-break escapes embedded in AdvHD `.ws2` patches
        if chars[i] == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], 'n' | 'r') {
            i += 2;
            continue;
        }
        if chars[i] == '%' && i + 1 < chars.len() {
            let next = chars[i + 1].to_ascii_uppercase();
            if i + 2 < chars.len() {
                let next2 = chars[i + 2].to_ascii_uppercase();
                if (next == 'L' && matches!(next2, 'F' | 'C' | 'R'))
                    || (next == 'K' && next2 == 'P')
                {
                    i += 3;
                    continue;
                }
            }
            if matches!(next, 'K' | 'P' | 'N' | 'R' | 'D' | 'E' | 'O' | 'S' | 'F' | 'C') {
                i += 2;
                continue;
            }
        }
        // Ruby syntax `[base/ruby]` or `<base/ruby>` -> keep base text only
        if chars[i] == '[' || chars[i] == '<' {
            let close = if chars[i] == '[' { ']' } else { '>' };
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == close) {
                let inner = &chars[i + 1..i + 1 + rel_end];
                if let Some(slash) = inner.iter().position(|&c| c == '/' || c == '|') {
                    let base: String = inner[..slash].iter().collect();
                    if base.chars().any(is_cjk) {
                        s.push_str(&base);
                        i += rel_end + 2;
                        continue;
                    }
                }
            }
        }
        s.push(chars[i]);
        i += 1;
    }

    clean_dialogue_line(&s)
}

fn is_story_ws2_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".ws2") {
        return false;
    }
    let stem = lower.trim_end_matches(".ws2");
    if stem.contains("_anime_")
        || stem.ends_with("_erase")
        || stem.starts_with("cg_page")
        || stem == "evret"
        || stem == "start"
        || stem == "init"
        || stem == "title"
        || stem == "config"
        || stem == "menu"
        || stem == "dummy"
        || stem.starts_with("sys_")
        || stem.starts_with("system")
    {
        return false;
    }
    true
}

fn load_uif_char_map(dir: &Path) -> Option<HashMap<char, char>> {
    let cfg_path = dir.join("uif_config.json");
    let text = std::fs::read_to_string(cfg_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    let sub = val.get("character_substitution")?;
    if !sub.get("enable").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    let src = sub.get("source_characters").and_then(|v| v.as_str())?;
    let dst = sub.get("target_characters").and_then(|v| v.as_str())?;
    let mut map = HashMap::new();
    for (a, b) in src.chars().zip(dst.chars()) {
        map.insert(a, b);
    }
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

fn apply_char_map(s: &str, map: &HashMap<char, char>) -> String {
    s.chars().map(|c| *map.get(&c).unwrap_or(&c)).collect()
}
