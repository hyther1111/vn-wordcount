//! Pure-Rust CIRCUS (`.mes` v1/v2/v3 + `.pck` / `.tcd`) scanner.
//!
//! Verified against real CIRCUS game layouts (`CLAND1`, `ARPG`, `Eternal Fantasy`,
//! `Dal Segno`, `D.C.4 Plus Harmony`, `DC4PHDL`, `DCPKDVD`).

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, is_likely_dialogue, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct CircusScanner;

impl EngineScanner for CircusScanner {
    fn id(&self) -> &'static str {
        "circus"
    }

    fn display_name(&self) -> &'static str {
        "CIRCUS"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if find_primary_mes_dir(game_dir).is_some() {
            return Some(EngineConfidence::Exact);
        }
        // Check for CIRCUS TCD2/TCD3 archives (e.g., DCPKDVD)
        if has_circus_tcd(game_dir) {
            return Some(EngineConfidence::High);
        }
        // Check for AdvData/*.pck
        if has_circus_pck(game_dir) {
            return Some(EngineConfidence::Medium);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut mes_files: Vec<PathBuf> = Vec::new();

        if let Some(mes_dir) = find_primary_mes_dir(game_dir) {
            let rel = mes_dir
                .strip_prefix(game_dir)
                .unwrap_or(&mes_dir)
                .to_string_lossy()
                .into_owned();
            notes.push(format!("Scanning CIRCUS MES directory: {rel}"));
            if let Ok(rd) = std::fs::read_dir(&mes_dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_file()
                        && p.extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|s| s.eq_ignore_ascii_case("mes"))
                    {
                        mes_files.push(p);
                    }
                }
            }
            mes_files.sort();
        }

        // Also check any `.pck` archive that contains `.mes` files if no loose `.mes` dir existed
        let mut pck_mes_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        if mes_files.is_empty() {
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
                        .is_some_and(|s| s.eq_ignore_ascii_case("pck"))
                {
                    if let Ok(extracted) = extract_mes_from_pck(entry.path()) {
                        pck_mes_blobs.extend(extracted);
                    }
                }
            }
        }

        // Also check any `.tcd` (TCD2/TCD3) archive if no loose `.mes` dir or `.pck` scripts existed
        let mut tcd_mes_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        let mut tcd_tct_lines: Vec<Vec<u8>> = Vec::new();
        let mut tcd_tct_files = 0usize;
        if mes_files.is_empty() && pck_mes_blobs.is_empty() {
            let mut tcd_paths: Vec<PathBuf> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(game_dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_file()
                        && p.extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|s| s.eq_ignore_ascii_case("tcd"))
                    {
                        tcd_paths.push(p);
                    }
                }
            }
            tcd_paths.sort();

            for tcd_path in &tcd_paths {
                if let Ok(entries) = extract_scripts_from_tcd(tcd_path) {
                    if !entries.is_empty() {
                        let rel = tcd_path
                            .strip_prefix(game_dir)
                            .unwrap_or(tcd_path)
                            .to_string_lossy()
                            .into_owned();
                        notes.push(format!("{rel}: {} TCD script entries", entries.len()));
                    }
                    for (name, blob) in entries {
                        if is_system_tcd_script_name(&name) {
                            continue;
                        }
                        let tct_extracted = extract_tct_raw_dialogue_bytes(&blob);
                        if !tct_extracted.is_empty() {
                            tcd_tct_lines.extend(tct_extracted);
                            tcd_tct_files += 1;
                        } else {
                            let mes_extracted = extract_mes_raw_dialogue_bytes(&blob);
                            if !mes_extracted.is_empty() {
                                tcd_mes_blobs.push((name, blob));
                            }
                        }
                    }
                }
            }
        }

        if mes_files.is_empty()
            && pck_mes_blobs.is_empty()
            && tcd_mes_blobs.is_empty()
            && tcd_tct_lines.is_empty()
        {
            if has_circus_tcd(game_dir) {
                let mut res = ScanResult::empty(
                    game_dir,
                    self.id(),
                    "CIRCUS (TCD Archive)",
                    ScanStatus::EncryptedUnsupported,
                );
                res.notes
                    .push("CIRCUS/TopCat TCD archive detected, but no readable script entries were found".into());
                return Ok(res);
            }
            return Ok(ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        }

        // Pass 1: Extract raw dialogue byte slices from all .mes / .tct scripts
        // so we can detect the game's legacy encoding (Shift-JIS vs GBK vs Big5) globally.
        // Also overlay virtual `.mes` files from Enigma Virtual Box (`EVB\0`) containers
        // (e.g. `aichs.dat` / `*_chs.exe`) cleanly by lowercase filename without double-counting.
        let mut mes_by_name: std::collections::BTreeMap<String, Vec<Vec<u8>>> =
            std::collections::BTreeMap::new();
        let mut extra_file_strings: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut extra_files_scanned = 0usize;

        for p in &mes_files {
            if is_system_mes_name(p) {
                continue;
            }
            let Ok(bytes) = std::fs::read(p) else {
                continue;
            };
            let key = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let extracted = extract_mes_raw_dialogue_bytes(&bytes);
            mes_by_name.insert(key, extracted);
        }

        // Check Enigma Virtual Box (`EVB\0`) containers for virtual `.mes` overrides
        let mut evb_mes_by_name: std::collections::BTreeMap<String, Vec<Vec<u8>>> =
            std::collections::BTreeMap::new();
        for evb_path in crate::engines::evb::find_evb_containers(game_dir, 1) {
            let Ok(mut ef) = File::open(&evb_path) else {
                continue;
            };
            let Some(entries) = crate::engines::evb::read_evb_entries(&mut ef) else {
                continue;
            };
            let mut this_evb = 0usize;
            for entry in entries {
                let fname = entry.file_name().to_ascii_lowercase();
                if !fname.ends_with(".mes") || is_system_mes_name(Path::new(&fname)) {
                    continue;
                }
                let Some(blob) = crate::engines::evb::read_evb_entry_bytes(&mut ef, &entry) else {
                    continue;
                };
                let extracted = extract_mes_raw_dialogue_bytes(&blob);
                if !extracted.is_empty() {
                    evb_mes_by_name.insert(fname, extracted);
                    this_evb += 1;
                }
            }
            if this_evb > 0 {
                if let Some(name) = evb_path.file_name().and_then(|s| s.to_str()) {
                    notes.push(format!("{name} (EVB): {this_evb} virtual .mes script overrides"));
                }
            }
        }

        // Preserve base `.mes` snapshot if EVB overrides them so we can report original JP counts alongside CN
        let base_mes_snapshot = if !evb_mes_by_name.is_empty() && !mes_by_name.is_empty() {
            Some(mes_by_name.clone())
        } else {
            None
        };
        let mut evb_superseded = 0usize;
        for (fname, extracted) in evb_mes_by_name {
            if mes_by_name.insert(fname, extracted).is_some() {
                evb_superseded += 1;
            }
        }
        if evb_superseded > 0 {
            notes.push(format!(
                "EVB overlay deduplicated {evb_superseded} superseded .mes scripts"
            ));
        }

        for (_name, blob) in pck_mes_blobs.iter().chain(tcd_mes_blobs.iter()) {
            let extracted = extract_mes_raw_dialogue_bytes(blob);
            extra_file_strings.push(extracted);
            extra_files_scanned += 1;
        }

        if !tcd_tct_lines.is_empty() {
            extra_file_strings.push(tcd_tct_lines);
            extra_files_scanned += tcd_tct_files;
        }

        let files_scanned = mes_by_name.len() + extra_files_scanned;
        let mut sample_slices: Vec<Vec<u8>> = Vec::new();
        for extracted in mes_by_name.values().chain(extra_file_strings.iter()) {
            for s in extracted.iter().take(8) {
                if sample_slices.len() < 400 {
                    sample_slices.push(s.clone());
                }
            }
            if sample_slices.len() >= 400 {
                break;
            }
        }

        let refs: Vec<&[u8]> = sample_slices.iter().map(|v| v.as_slice()).collect();
        let enc = detect_legacy_encoding_for_corpus(&refs);
        let engine_label = if tcd_tct_files > 0 {
            "CIRCUS / TopCat (TCD)"
        } else {
            self.display_name()
        };
        notes.push(format!("Detected CIRCUS script encoding: {}", enc.name()));

        let mut counter = TextCounter::new();
        for file_strs in mes_by_name.values().chain(extra_file_strings.iter()) {
            for raw in file_strs {
                let (decoded, _, _) = enc.decode(raw);
                let cleaned = clean_circus_text(&decoded);
                if !cleaned.is_empty() && is_likely_dialogue(&cleaned) {
                    counter.push_line(&cleaned);
                }
            }
        }

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else {
            ScanStatus::EncryptedUnsupported
        };

        let mut res = ScanResult::from_counter(
            game_dir,
            self.id(),
            engine_label,
            status,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        );

        if let Some(base_mes) = base_mes_snapshot {
            let mut base_samples: Vec<&[u8]> = Vec::new();
            for extracted in base_mes.values() {
                for s in extracted.iter().take(8) {
                    if base_samples.len() < 400 {
                        base_samples.push(s.as_slice());
                    }
                }
                if base_samples.len() >= 400 {
                    break;
                }
            }
            let base_enc = detect_legacy_encoding_for_corpus(&base_samples);
            let mut base_counter = TextCounter::new();
            for file_strs in base_mes.values() {
                for raw in file_strs {
                    let (decoded, _, _) = base_enc.decode(raw);
                    let cleaned = clean_circus_text(&decoded);
                    if !cleaned.is_empty() && is_likely_dialogue(&cleaned) {
                        base_counter.push_line(&cleaned);
                    }
                }
            }
            crate::apply_base_jp_companion(&mut res, &base_counter, "Advdata/MES");
        }

        Ok(res)
    }
}

/// Find the canonical `AdvData/MES` (case-insensitive) directory inside `game_dir`,
/// avoiding backup/patch duplicates.
fn find_primary_mes_dir(game_dir: &Path) -> Option<PathBuf> {
    // Direct `AdvData/MES` (case-insensitive)
    if let Ok(rd) = std::fs::read_dir(game_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("advdata"))
            {
                if let Ok(rd2) = std::fs::read_dir(&p) {
                    for e2 in rd2.flatten() {
                        let p2 = e2.path();
                        if p2.is_dir()
                            && p2
                                .file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|s| s.eq_ignore_ascii_case("mes"))
                            && dir_contains_mes(&p2)
                        {
                            return Some(p2);
                        }
                    }
                }
            }
        }
    }

    // Fallback: direct `MES/` directory
    if let Ok(rd) = std::fs::read_dir(game_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("mes"))
                && dir_contains_mes(&p)
            {
                return Some(p);
            }
        }
    }

    None
}

fn dir_contains_mes(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        e.path().is_file()
            && e.path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("mes"))
    })
}

fn is_system_mes_name(path: &Path) -> bool {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    stem.starts_with("cg_mode")
        || stem.starts_with("bgm_mode")
        || stem.starts_with("music_mode")
        || stem.starts_with("sys_")
        || stem == "config"
        || stem == "title"
        || stem == "status"
        || stem == "init"
        || stem == "start"
}

fn has_circus_tcd(game_dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return false;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("tcd"))
        {
            if let Ok(mut f) = File::open(&p) {
                let mut m = [0u8; 4];
                if f.read_exact(&mut m).is_ok() && (&m == b"TCD2" || &m == b"TCD3") {
                    return true;
                }
            }
        }
    }
    false
}

fn has_circus_pck(game_dir: &Path) -> bool {
    // Only match CIRCUS `.pck` when an `AdvData` folder exists (avoids colliding with SiglusEngine `.pck` files)
    let has_advdata = std::fs::read_dir(game_dir).ok().is_some_and(|rd| {
        rd.flatten().any(|e| {
            e.path().is_dir()
                && e.path()
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("advdata"))
        })
    });
    if !has_advdata {
        return false;
    }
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
                .is_some_and(|s| s.eq_ignore_ascii_case("pck"))
        {
            return true;
        }
    }
    false
}

/// Extract `.mes` files packed inside a CIRCUS `.pck` archive (in memory).
pub fn extract_mes_from_pck(path: &Path) -> Result<Vec<(String, Vec<u8>)>, ScanError> {
    let mut f = File::open(path)?;
    extract_mes_from_pck_reader(&mut f)
}

pub fn extract_mes_from_pck_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<Vec<(String, Vec<u8>)>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 16 {
        return Ok(Vec::new());
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr)?;
    let count = u32::from_le_bytes(hdr) as usize;
    if count == 0 || count > 100_000 {
        return Ok(Vec::new());
    }
    // CIRCUS PCK layout:
    // u32 count
    // count * (u32 offset, u32 size)
    // count * (char name[56], u32 offset, u32 size)
    let table_end = 4usize
        .saturating_add(count.saturating_mul(8))
        .saturating_add(count.saturating_mul(64));
    if table_end as u64 > file_len {
        return Ok(Vec::new());
    }

    reader.seek(SeekFrom::Start((4 + count * 8) as u64))?;
    let mut out = Vec::new();
    let mut entry_buf = [0u8; 64];
    let mut targets = Vec::new();

    for _ in 0..count {
        reader.read_exact(&mut entry_buf)?;
        let nul = memchr::memchr(0, &entry_buf[..56]).unwrap_or(56);
        let name = String::from_utf8_lossy(&entry_buf[..nul]).into_owned();
        let off = u32::from_le_bytes(entry_buf[56..60].try_into().unwrap()) as u64;
        let sz = u32::from_le_bytes(entry_buf[60..64].try_into().unwrap()) as u64;
        if name.to_ascii_lowercase().ends_with(".mes")
            && off + sz <= file_len
            && sz > 8
            && sz < 16 * 1024 * 1024
        {
            targets.push((name, off, sz));
        }
    }

    for (name, off, sz) in targets {
        reader.seek(SeekFrom::Start(off))?;
        let mut blob = vec![0u8; sz as usize];
        if reader.read_exact(&mut blob).is_ok() {
            out.push((name, blob));
        }
    }

    Ok(out)
}

/// Extract `+0x20`-unshifted dialogue byte strings from a CIRCUS `.mes` binary script.
///
/// Handles:
/// - Classic CIRCUS `.mes` (v1/v2: `CLAND1`, `ARPG`, `Eternal Fantasy`)
/// - Modern CIRCUS `.mes` v3 (`Dal Segno`, `D.C.4 Plus Harmony`, `DC4PHDL`)
pub fn extract_mes_raw_dialogue_bytes(data: &[u8]) -> Vec<Vec<u8>> {
    if data.len() < 16 {
        return Vec::new();
    }

    let entry_count = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let table_end = 4usize.saturating_add(entry_count.saturating_mul(4));
    if table_end >= data.len() {
        return Vec::new();
    }

    // Detect v3 header: u32[1] == 3 followed by u16 offset table right after table_end
    let version_field = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let (is_v3, code_start) = if version_field == 3 && table_end + 2 < data.len() {
        let u16_cnt = u16::from_le_bytes([data[table_end], data[table_end + 1]]) as usize;
        let after_u16 = table_end + 2 + u16_cnt * 2;
        if after_u16 < data.len() {
            (true, after_u16)
        } else {
            (false, table_end)
        }
    } else {
        (false, table_end)
    };

    let code = &data[code_start..];
    let mut results = Vec::new();

    // Primary high-precision scan:
    // In CIRCUS MES bytecode, every dialogue line ends with:
    //   <text_op> <shifted_bytes...> 0x00 <wait_op> 0x00 0x00
    // where:
    //   v1/v2: text_op in {0x4B..=0x4E, 0x50, 0x51}, wait_op == 0x07 (or 0x06)
    //   v3 (Dal Segno, D.C.4): text_op in {0x61, 0x6B, 0x62, 0x6C}, wait_op == 0x06 (or 0x07)
    // Scan for `<op>` followed by shifted CJK bytes terminated by `0x00`, followed by `(0x06|0x07) 0x00 0x00`
    // (or `0x06 0x01 0x00` in D.C.4 auto-continue lines!).
    let mut i = 0usize;
    while i + 5 < code.len() {
        let op = code[i];
        let is_text_op = if is_v3 {
            matches!(op, 0x61 | 0x6B | 0x62 | 0x6C)
        } else {
            // Some versions store a 0x4B speaker followed by 0x4C dialogue.
            // Only the dialogue has a wait trailer. Match at the start of the
            // record so a shifted trail byte cannot be taken for this opcode.
            matches!(op, 0x4B | 0x4D | 0x4E | 0x50 | 0x51)
                || (op == 0x4C
                    && (i == 0 || code[i - 1] == 0 || (i >= 3 && code[i - 3] == 0x03)))
        };

        if is_text_op {
            if let Some(nul_rel) = memchr::memchr(0, &code[i + 1..]) {
                let s_end = i + 1 + nul_rel;
                let after = s_end + 1;
                let has_wait_trailer = after + 2 < code.len()
                    && (code[after] == 0x06 || code[after] == 0x07)
                    && code[after + 2] == 0x00
                    && code[after + 1] <= 0x04;

                // Eternal Fantasy also uses `0x4E <shifted_str>\0` followed directly by next opcode (e.g. `0x61` / `0x0D`)
                // Require at least 6 bytes or a known dialogue/control opcode immediately after NUL to avoid false binary matches
                let is_ef_text = !is_v3
                    && op == 0x4E
                    && (nul_rel >= 6
                        || (nul_rel >= 4
                            && after < code.len()
                            && matches!(code[after], 0x06 | 0x07 | 0x0D | 0x4E | 0x61)));

                if (has_wait_trailer || is_ef_text) && nul_rel >= 2 && nul_rel <= 2048 {
                    let raw = &code[i + 1..s_end];
                    if let Some(unshifted) = try_unshift_circus_cjk(raw) {
                        results.push(unshifted);
                        i = if has_wait_trailer { after + 3 } else { after };
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    results
}

/// Unshift CIRCUS `-0x20` encoded bytes (`b.wrapping_add(0x20)`) and verify the result
/// looks like valid Shift-JIS / GBK / Big5 CJK text rather than bytecode or ASCII paths.
fn try_unshift_circus_cjk(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 2 {
        return None;
    }

    let mut unshifted = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    let mut mb_chars = 0usize;
    let mut bad_bytes = 0usize;
    let mut ascii_bytes = 0usize;

    while i < raw.len() {
        let b = raw[i].wrapping_add(0x20);
        if b == b'\n' || b == b'\r' {
            unshifted.push(b);
            i += 1;
            continue;
        }
        if b >= 0x81 && b <= 0xFE {
            if i + 1 < raw.len() {
                let b2 = raw[i + 1].wrapping_add(0x20);
                if (0x40..=0xFE).contains(&b2) && b2 != 0x7F {
                    unshifted.push(b);
                    unshifted.push(b2);
                    mb_chars += 1;
                    i += 2;
                    continue;
                }
            }
            bad_bytes += 1;
            i += 1;
        } else if (0x20..=0x7E).contains(&b) {
            unshifted.push(b);
            ascii_bytes += 1;
            i += 1;
        } else {
            bad_bytes += 1;
            i += 1;
        }
    }

    if mb_chars == 0 || bad_bytes > 0 {
        return None;
    }
    // Reject accidental ASCII bytecode/symbol soup (e.g. `x"(!8#P!Z` followed by 2 high bytes)
    let ascii_punct = unshifted
        .iter()
        .filter(|&&b| b.is_ascii_punctuation() && !matches!(b, b'!' | b'?' | b'.' | b',' | b'-' | b'@' | b'$' | b' '))
        .count();
    if ascii_punct >= 3 && ascii_punct >= mb_chars {
        return None;
    }
    if ascii_bytes > mb_chars * 4 && mb_chars < 3 {
        return None;
    }

    Some(unshifted)
}

/// Strip CIRCUS inline formatting codes (`@t105`, `@d1`, `@bt1`, `@se01`, `@l`, `$n`, `$r`, etc.)
/// and clean whitespace.
pub fn clean_circus_text(decoded: &str) -> String {
    let mut out = String::with_capacity(decoded.len());
    let chars: Vec<char> = decoded.chars().collect();
    let mut i = 0usize;
    let mut prev_was_tag = false;

    while i < chars.len() {
        let c = chars[i];
        // CIRCUS inline control commands: `$n` (newline), `$f` (font/wait), etc.
        if c == '$' && i + 1 < chars.len() && chars[i + 1].is_ascii_alphabetic() {
            if chars[i + 1] == 'n' || chars[i + 1] == 'N' {
                out.push(' ');
            }
            i += 2;
            prev_was_tag = true;
            continue;
        }
        // CIRCUS MES inline tags: `@t105`, `@d1`, `@b1`, `@w1`, `@bt1`, `@by1`, `@se01`, `@muf001`,
        // `@cmd1`, `@t`, `@hy`, `@l`, `@s`, `@0`, etc. Avoid stripping email-like `foo@bar`.
        if c == '@'
            && (i == 0 || prev_was_tag || !chars[i - 1].is_ascii_alphanumeric())
            && i + 1 < chars.len()
        {
            let mut j = i + 1;
            let mut alpha_len = 0usize;
            while j < chars.len() && chars[j].is_ascii_alphabetic() && alpha_len < 4 {
                j += 1;
                alpha_len += 1;
            }
            if (1..=3).contains(&alpha_len) {
                let mut digit_len = 0usize;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                    digit_len += 1;
                }
                if digit_len >= 1 {
                    // `@<1..=3 letters><digits>` — stops before trailing words like `@d1bug` or `@w1Aqua`
                    i = j;
                    prev_was_tag = true;
                    continue;
                }
                // Bare `@<1..=2 lowercase letters>` not followed by another ASCII letter
                if alpha_len <= 2
                    && chars[i + 1..i + 1 + alpha_len]
                        .iter()
                        .all(|ch| ch.is_ascii_lowercase())
                    && (j >= chars.len() || !chars[j].is_ascii_alphabetic())
                {
                    i = j;
                    prev_was_tag = true;
                    continue;
                }
            } else if alpha_len == 0 && chars[i + 1].is_ascii_digit() {
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                i = j;
                prev_was_tag = true;
                continue;
            }
        }
        if c == '\\' && i + 1 < chars.len() && chars[i + 1] == 'n' {
            out.push(' ');
            i += 2;
            prev_was_tag = false;
            continue;
        }
        out.push(c);
        i += 1;
        prev_was_tag = false;
    }

    let cleaned = clean_dialogue_line(&out);
    if cleaned.chars().any(is_cjk) {
        cleaned
    } else {
        String::new()
    }
}

fn is_system_tcd_script_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "init" | "start" | "sys" | "system" | "config" | "title")
}

/// Extract script blobs (section 0: `.TCT` / `.MES`) from a CIRCUS / TopCat `TCD2` / `TCD3` archive in RAM.
pub fn extract_scripts_from_tcd(path: &Path) -> Result<Vec<(String, Vec<u8>)>, ScanError> {
    let mut f = File::open(path)?;
    extract_scripts_from_tcd_reader(&mut f)
}

pub fn extract_scripts_from_tcd_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<Vec<(String, Vec<u8>)>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 0xA8 {
        return Ok(Vec::new());
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 0xA8];
    reader.read_exact(&mut hdr)?;
    let sig = &hdr[0..4];
    if sig != b"TCD2" && sig != b"TCD3" {
        return Ok(Vec::new());
    }
    let is_tcd3 = sig == b"TCD3";

    // Section 0 (at offset 8..40) stores script entries (.TCT / .MES) in TCD2/TCD3 archives.
    let sec0 = &hdr[8..40];
    let index_offset = if is_tcd3 {
        u32::from_le_bytes(sec0[4..8].try_into().unwrap()) as u64
    } else {
        u32::from_le_bytes(sec0[0..4].try_into().unwrap()) as u64
    };
    let dir_count = u32::from_le_bytes(sec0[8..12].try_into().unwrap()) as usize;
    let dir_name_len = u32::from_le_bytes(sec0[12..16].try_into().unwrap()) as usize;
    let file_count = u32::from_le_bytes(sec0[16..20].try_into().unwrap()) as usize;
    let file_name_len = u32::from_le_bytes(sec0[20..24].try_into().unwrap()) as usize;

    if file_count == 0
        || file_count > 50_000
        || dir_count == 0
        || dir_name_len == 0
        || dir_name_len > 128
        || file_name_len == 0
        || file_name_len > 128
    {
        return Ok(Vec::new());
    }

    let dir_names_bytes = dir_count.checked_mul(dir_name_len).ok_or_else(|| ScanError::Parse("TCD overflow".into()))?;
    let dir_table_bytes = dir_count.checked_mul(16).ok_or_else(|| ScanError::Parse("TCD overflow".into()))?;
    let file_names_bytes = file_count.checked_mul(file_name_len).ok_or_else(|| ScanError::Parse("TCD overflow".into()))?;
    let offsets_bytes = (file_count + 1).checked_mul(4).ok_or_else(|| ScanError::Parse("TCD overflow".into()))?;
    let total_index = dir_names_bytes
        .saturating_add(dir_table_bytes)
        .saturating_add(file_names_bytes)
        .saturating_add(offsets_bytes);

    if index_offset.saturating_add(total_index as u64) > file_len || total_index > 32 * 1024 * 1024 {
        return Ok(Vec::new());
    }

    reader.seek(SeekFrom::Start(index_offset))?;
    let mut idx = vec![0u8; total_index];
    reader.read_exact(&mut idx)?;

    // TCD3 obfuscates directory and file names by adding a constant byte key (revealed by the NUL padding byte).
    let name_key = if is_tcd3 { idx[dir_name_len - 1] } else { 0u8 };

    let fn_start = dir_names_bytes + dir_table_bytes;
    let off_start = fn_start + file_names_bytes;

    let mut entries = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name_slice = &idx[fn_start + i * file_name_len..fn_start + (i + 1) * file_name_len];
        let mut decoded = Vec::with_capacity(file_name_len);
        for &b in name_slice {
            let c = b.wrapping_sub(name_key);
            if c == 0 {
                break;
            }
            decoded.push(c);
        }
        let name = String::from_utf8_lossy(&decoded).into_owned();
        let o0 = u32::from_le_bytes(idx[off_start + i * 4..off_start + i * 4 + 4].try_into().unwrap()) as u64;
        let o1 = u32::from_le_bytes(idx[off_start + (i + 1) * 4..off_start + (i + 1) * 4 + 4].try_into().unwrap()) as u64;
        if o1 > o0 && o1 <= file_len && (o1 - o0) <= 16 * 1024 * 1024 {
            entries.push((name, o0, (o1 - o0) as usize));
        }
    }

    let mut out = Vec::with_capacity(entries.len());
    for (name, off, sz) in entries {
        if sz < 8 {
            continue;
        }
        reader.seek(SeekFrom::Start(off))?;
        let mut raw = vec![0u8; sz];
        if reader.read_exact(&mut raw).is_err() {
            continue;
        }
        let usz = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
        let max_literal_sz = usz.saturating_add(usz / 8).saturating_add(16);
        let blob = if usz > 0 && usz <= 16 * 1024 * 1024 && sz <= max_literal_sz {
            tcd_lzss_decompress(&raw[4..], usz)
        } else {
            raw
        };
        out.push((name, blob));
    }

    Ok(out)
}

/// Pure-Rust TopCat / CIRCUS TCD3 LZSS decompressor.
///
/// Format: LSB-first flag byte (`1` = literal, `0` = `u16_le` backref where `len = (v & 0xF) + 3`
/// and `dist = v >> 4`, copying `len` bytes from `dst[di - dist]`).
pub fn tcd_lzss_decompress(src: &[u8], uncomp_size: usize) -> Vec<u8> {
    let mut dst = Vec::with_capacity(uncomp_size);
    let mut si = 0usize;
    let mut flags = 0u8;
    let mut bits = 0u8;

    while dst.len() < uncomp_size && si < src.len() {
        if bits == 0 {
            flags = src[si];
            si += 1;
            bits = 8;
        }
        let is_lit = (flags & 1) != 0;
        flags >>= 1;
        bits -= 1;

        if is_lit {
            if si >= src.len() {
                break;
            }
            dst.push(src[si]);
            si += 1;
        } else {
            if si + 1 >= src.len() {
                break;
            }
            let u16_val = u16::from_le_bytes([src[si], src[si + 1]]) as usize;
            si += 2;
            let len = (u16_val & 0x0F) + 3;
            let dist = u16_val >> 4;
            for _ in 0..len {
                if dst.len() >= uncomp_size {
                    break;
                }
                let b = if dist > 0 && dist <= dst.len() {
                    dst[dst.len() - dist]
                } else {
                    0
                };
                dst.push(b);
            }
        }
    }

    dst
}

/// Extract clean Shift-JIS dialogue & narration byte lines from a TopCat `.TCT` script
/// (where all bytecode & text bytes are bit-rotated left by 1, so `rotate_right(1)` restores
/// `0x66 <u16_le len> <text bytes>` records).
pub fn extract_tct_raw_dialogue_bytes(data: &[u8]) -> Vec<Vec<u8>> {
    if data.len() < 16 {
        return Vec::new();
    }
    let rot: Vec<u8> = data.iter().map(|&b| b.rotate_right(1)).collect();

    // Extract raw `0x66 <u16_le len> <bytes>` records along with their byte offsets so we can
    // skip `ＭＥＳ` narration tags, skip bare speaker tags before `「...」`, and join wrapped lines.
    let mut records: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut i = 0usize;
    while i + 4 < rot.len() {
        if rot[i] == 0x66 {
            let len = u16::from_le_bytes([rot[i + 1], rot[i + 2]]) as usize;
            if (2..=400).contains(&len) && i + 3 + len <= rot.len() {
                let slice = &rot[i + 3..i + 3 + len];
                // Verify valid Shift-JIS/CJK text without NUL or control bytes
                if !slice.contains(&0) && slice.iter().any(|&b| b >= 0x81) && is_valid_tct_text_bytes(slice) {
                    records.push((i, slice.to_vec()));
                    i += 3 + len;
                    continue;
                }
            }
        }
        i += 1;
    }

    if records.is_empty() {
        return Vec::new();
    }

    // Shift-JIS bytes for fullwidth `ＭＥＳ`: 82 6C 82 64 82 72
    const MES_MARKER: &[u8] = &[0x82, 0x6C, 0x82, 0x64, 0x82, 0x72];

    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut cur_buf: Vec<u8> = Vec::new();
    let mut r = 0usize;

    while r < records.len() {
        let (_off, ref bytes) = records[r];

        // `ＭＥＳ` starts a new narration block
        if bytes.as_slice() == MES_MARKER {
            if !cur_buf.is_empty() {
                out.push(std::mem::take(&mut cur_buf));
            }
            r += 1;
            continue;
        }

        // Speaker name record immediately preceding a spoken quote (`「` = 81 75 / `『` = 81 77 / `（` = 81 69)
        let is_short_speaker = bytes.len() <= 20
            && !starts_with_sjis_quote(bytes)
            && !has_sjis_sentence_punct(bytes)
            && r + 1 < records.len()
            && starts_with_sjis_quote(&records[r + 1].1);

        if is_short_speaker {
            if !cur_buf.is_empty() {
                out.push(std::mem::take(&mut cur_buf));
            }
            r += 1;
            continue;
        }

        // Start a fresh line if this record begins a new quote
        if starts_with_sjis_quote(bytes) && !cur_buf.is_empty() {
            out.push(std::mem::take(&mut cur_buf));
        }

        cur_buf.extend_from_slice(bytes);

        // Flush when a sentence clearly closes or the next record isn't a close continuation
        let next_gap = if r + 1 < records.len() {
            records[r + 1].0.saturating_sub(records[r].0 + 3 + bytes.len())
        } else {
            usize::MAX
        };
        if next_gap > 32 || ends_with_sjis_close_quote(bytes) {
            out.push(std::mem::take(&mut cur_buf));
        }

        r += 1;
    }

    if !cur_buf.is_empty() {
        out.push(cur_buf);
    }

    out
}

fn is_valid_tct_text_bytes(slice: &[u8]) -> bool {
    let mut i = 0usize;
    let mut mb = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if (0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b) {
            if i + 1 >= slice.len() {
                return false;
            }
            let b2 = slice[i + 1];
            if !((0x40..=0xFC).contains(&b2) && b2 != 0x7F) {
                return false;
            }
            mb += 1;
            i += 2;
        } else if (0x20..=0x7E).contains(&b) || (0xA1..=0xDF).contains(&b) {
            i += 1;
        } else {
            return false;
        }
    }
    mb > 0
}

fn starts_with_sjis_quote(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x81 && matches!(b[1], 0x75 | 0x77 | 0x69)
}

fn ends_with_sjis_close_quote(b: &[u8]) -> bool {
    b.len() >= 2 && b[b.len() - 2] == 0x81 && matches!(b[b.len() - 1], 0x76 | 0x78 | 0x6A)
}

fn has_sjis_sentence_punct(b: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == 0x81 && matches!(b[i + 1], 0x41 | 0x42 | 0x48 | 0x49 | 0x63 | 0x75 | 0x76) {
            return true;
        }
        i += if b[i] >= 0x81 { 2 } else { 1 };
    }
    false
}
