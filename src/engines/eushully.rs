//! Pure-Rust Eushully AGE (`SYS4450` / `S4IC450` / `S4AC450` / `.ALF` + `.AAI` + loose `.BIN`)
//! in-memory scanner.
//!
//! - Parses `SYS4INI.BIN` (`S4IC450 `) and `APPEND*.AAI` (`S4AC450 `) LZSS-compressed archive
//!   indices in RAM to locate `.BIN` scripts inside `DATA*.ALF` and `APPEND*.ALF`.
//! - Overlays loose `*.BIN` patch/update scripts over identically named archive entries without
//!   double-counting.
//! - Walks `SYS4450` bytecode text opcodes (`0x72` line end, `0x196` continuation, `0x6E` ruby)
//!   to reconstruct complete dialogue/narration lines from the bitwise-NOT (`!b`) string pool while
//!   dropping ruby readings, labels, battle tables, and UI metadata.

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, is_likely_dialogue, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct EushullyScanner;

const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_BIN_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AlfIndexEntry {
    pub name: String,
    pub archive_name: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
enum BinSource {
    Archive {
        alf_path: PathBuf,
        offset: u32,
        size: u32,
    },
    Loose(PathBuf),
}

impl EngineScanner for EushullyScanner {
    fn id(&self) -> &'static str {
        "eushully"
    }

    fn display_name(&self) -> &'static str {
        "Eushully (AGE)"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let sys4ini = find_file_ci(game_dir, "SYS4INI.BIN");
        if let Some(p) = sys4ini {
            if starts_with_prefix(&p, b"S4IC") {
                return Some(EngineConfidence::Exact);
            }
        }
        let Ok(rd) = std::fs::read_dir(game_dir) else {
            return None;
        };
        let mut has_alf = false;
        let mut has_sys4_bin = false;
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            match ext.as_str() {
                "aai" if starts_with_prefix(&p, b"S4AC") => return Some(EngineConfidence::Exact),
                "alf" => has_alf = true,
                "bin" if !has_sys4_bin && starts_with_prefix(&p, b"SYS4") => has_sys4_bin = true,
                _ => {}
            }
        }
        if has_sys4_bin && has_alf {
            Some(EngineConfidence::Exact)
        } else if has_sys4_bin {
            Some(EngineConfidence::High)
        } else {
            None
        }
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut bin_map: BTreeMap<String, BinSource> = BTreeMap::new();
        let mut index_count = 0usize;

        // 1. Parse master `SYS4INI.BIN` (`S4IC450 `) index if present
        if let Some(sys4ini) = find_file_ci(game_dir, "SYS4INI.BIN") {
            if let Ok(raw) = std::fs::read(&sys4ini) {
                if let Ok(entries) = parse_eushully_index(&raw) {
                    index_count += 1;
                    let mut added = 0usize;
                    for e in entries {
                        if e.name.to_ascii_uppercase().ends_with(".BIN") {
                            if let Some(alf_path) = find_file_ci(game_dir, &e.archive_name) {
                                bin_map.insert(
                                    e.name.to_ascii_uppercase(),
                                    BinSource::Archive {
                                        alf_path,
                                        offset: e.offset,
                                        size: e.size,
                                    },
                                );
                                added += 1;
                            }
                        }
                    }
                    notes.push(format!("SYS4INI.BIN: indexed {added} .BIN entries"));
                }
            }
        }

        // 2. Parse `APPEND*.AAI` (`S4AC450 `) indices in sorted order (higher append overrides lower)
        let mut aai_files = find_files_by_ext(game_dir, "aai");
        aai_files.sort();
        for aai_path in aai_files {
            let Ok(raw) = std::fs::read(&aai_path) else {
                continue;
            };
            let Ok(entries) = parse_eushully_index(&raw) else {
                continue;
            };
            index_count += 1;
            let mut added = 0usize;
            for e in entries {
                if e.name.to_ascii_uppercase().ends_with(".BIN") {
                    if let Some(alf_path) = find_file_ci(game_dir, &e.archive_name) {
                        bin_map.insert(
                            e.name.to_ascii_uppercase(),
                            BinSource::Archive {
                                alf_path,
                                offset: e.offset,
                                size: e.size,
                            },
                        );
                        added += 1;
                    }
                }
            }
            if added > 0 {
                let nm = aai_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("APPEND.AAI");
                notes.push(format!("{nm}: indexed {added} .BIN entries"));
            }
        }

        // 3. Overlay loose `*.BIN` files from `game_dir` (patch/update overrides archive copies)
        let mut loose_count = 0usize;
        for bin_path in find_files_by_ext(game_dir, "bin") {
            let Some(fname) = bin_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let upper = fname.to_ascii_uppercase();
            if upper == "SYS4INI.BIN" || upper == "SYSTEM4.BIN" {
                continue;
            }
            if starts_with_prefix(&bin_path, b"SYS4") {
                bin_map.insert(upper, BinSource::Loose(bin_path));
                loose_count += 1;
            }
        }
        if loose_count > 0 {
            notes.push(format!("Overlaid {loose_count} loose SYS4*.BIN scripts"));
        }

        // Prefer scenario scripts (`SC*.BIN` / `$N$SC*.BIN`, excluding `*SCINIT.BIN` / `*SCJUMP.BIN`)
        let has_sc_scripts = bin_map.keys().any(|k| is_eushully_scenario_name(k));
        let selected: Vec<(&String, &BinSource)> = bin_map
            .iter()
            .filter(|(k, _)| !has_sc_scripts || is_eushully_scenario_name(k))
            .collect();

        notes.push(format!(
            "Scanning {} scenario .BIN scripts across {index_count} archive indices",
            selected.len()
        ));

        let mut open_alfs: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut per_file_lines: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut enc_samples: Vec<Vec<u8>> = Vec::new();
        let mut files_scanned = 0usize;

        for (_name, src) in selected {
            let blob = match src {
                BinSource::Loose(p) => {
                    let Ok(b) = std::fs::read(p) else {
                        continue;
                    };
                    b
                }
                BinSource::Archive {
                    alf_path,
                    offset,
                    size,
                } => {
                    if (*size as usize) > MAX_BIN_BYTES {
                        continue;
                    }
                    if !open_alfs.contains_key(alf_path) {
                        let Ok(f) = File::open(alf_path) else {
                            continue;
                        };
                        open_alfs.insert(alf_path.clone(), f);
                    }
                    let Some(f) = open_alfs.get_mut(alf_path) else {
                        continue;
                    };
                    if f.seek(SeekFrom::Start(*offset as u64)).is_err() {
                        continue;
                    }
                    let mut buf = vec![0u8; *size as usize];
                    if f.read_exact(&mut buf).is_err() {
                        continue;
                    }
                    buf
                }
            };

            let raw_lines = extract_sys4450_raw_lines(&blob);
            if !raw_lines.is_empty() {
                for l in raw_lines.iter().take(6) {
                    if enc_samples.len() < 400 {
                        enc_samples.push(l.clone());
                    }
                }
                per_file_lines.push(raw_lines);
                files_scanned += 1;
            }
        }

        let sample_refs: Vec<&[u8]> = enc_samples.iter().map(|v| v.as_slice()).collect();
        let enc = detect_legacy_encoding_for_corpus(&sample_refs);
        notes.push(format!("Detected Eushully script encoding: {}", enc.name()));

        let mut counter = TextCounter::new();
        for file_lines in &per_file_lines {
            for raw in file_lines {
                let decoded = if let Ok(s) = std::str::from_utf8(raw) {
                    s.to_owned()
                } else {
                    enc.decode(raw).0.into_owned()
                };
                let cleaned = clean_eushully_line(&decoded);
                if !cleaned.is_empty() {
                    counter.push_line(&cleaned);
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

fn is_eushully_scenario_name(upper_name: &str) -> bool {
    if !upper_name.ends_with(".BIN") {
        return false;
    }
    let stem = upper_name.trim_end_matches(".BIN");
    if stem.ends_with("INIT")
        || stem.ends_with("INIT2")
        || stem.ends_with("JUMP")
        || stem.contains("SCOPE")
    {
        return false;
    }
    // Match `SC0000`, `$1$SC2820`, `$3$SC3340`, etc.
    if let Some(rest) = stem.strip_prefix("SC") {
        return rest.chars().next().is_some_and(|c| c.is_ascii_digit());
    }
    if let Some(pos) = stem.find("$SC") {
        let rest = &stem[pos + 3..];
        return rest.chars().next().is_some_and(|c| c.is_ascii_digit());
    }
    false
}

fn find_file_ci(dir: &Path, target: &str) -> Option<PathBuf> {
    let direct = dir.join(target);
    if direct.is_file() {
        return Some(direct);
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return None;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file()
            && p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(target))
        {
            return Some(p);
        }
    }
    None
}

fn find_files_by_ext(dir: &Path, ext_lower: &str) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case(ext_lower))
        {
            out.push(p);
        }
    }
    out.sort();
    out
}

fn starts_with_prefix(path: &Path, prefix: &[u8]) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut buf = vec![0u8; prefix.len()];
    f.read_exact(&mut buf).is_ok() && buf == prefix
}

/// Decompress standard `0xFEE` LZSS (`1` = literal, `0` = `(off, len+3)` backref, zero-filled ring).
pub fn lzss_0fee_decompress(src: &[u8], uncomp_size: usize) -> Vec<u8> {
    let mut ring = [0u8; 4096];
    let mut r = 0xFEEusize;
    let mut dst = Vec::with_capacity(uncomp_size);
    let mut si = 0usize;
    let mut flags = 0u32;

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

/// Parse an Eushully `S4IC450 ` (`SYS4INI.BIN`) or `S4AC450 ` (`APPEND*.AAI`) index in RAM.
pub fn parse_eushully_index(data: &[u8]) -> Result<Vec<AlfIndexEntry>, ScanError> {
    if data.len() < 0x120 || (!data.starts_with(b"S4IC") && !data.starts_with(b"S4AC")) {
        return Err(ScanError::Parse("not an Eushully S4IC/S4AC index".into()));
    }

    // Locate `(uncomp_size, uncomp_size_copy, comp_size)` header (`0x10C` for S4AC450, `0x12C` for S4IC450)
    let mut found_hdr = None;
    let preferred = [0x10Cusize, 0x12C];
    for &off in &preferred {
        if let Some((usz, csz)) = check_lzss_triple(data, off) {
            found_hdr = Some((off, usz, csz));
            break;
        }
    }
    if found_hdr.is_none() {
        for off in (0x100..data.len().min(0x280)).step_by(4) {
            if let Some((usz, csz)) = check_lzss_triple(data, off) {
                found_hdr = Some((off, usz, csz));
                break;
            }
        }
    }

    let (hdr_off, uncomp_size, comp_size) =
        found_hdr.ok_or_else(|| ScanError::Parse("Eushully index LZSS header not found".into()))?;
    let dec = lzss_0fee_decompress(&data[hdr_off + 12..hdr_off + 12 + comp_size], uncomp_size);
    if dec.len() < 8 {
        return Err(ScanError::Parse("decompressed Eushully index too small".into()));
    }

    let num_arcs = u32::from_le_bytes(dec[0..4].try_into().unwrap()) as usize;
    let arcs_end = 4usize.saturating_add(num_arcs.saturating_mul(256));
    if num_arcs == 0 || num_arcs > 256 || arcs_end + 4 > dec.len() {
        return Err(ScanError::Parse("invalid Eushully archive count".into()));
    }

    let mut arc_names = Vec::with_capacity(num_arcs);
    for i in 0..num_arcs {
        let s = &dec[4 + i * 256..4 + (i + 1) * 256];
        let nul = memchr::memchr(0, s).unwrap_or(256);
        arc_names.push(encoding_rs::SHIFT_JIS.decode(&s[..nul]).0.into_owned());
    }

    let num_files = u32::from_le_bytes(dec[arcs_end..arcs_end + 4].try_into().unwrap()) as usize;
    let entries_start = arcs_end + 4;
    if num_files > 500_000 || entries_start + num_files.saturating_mul(80) > dec.len() {
        return Err(ScanError::Parse("invalid Eushully file entry table".into()));
    }

    let mut entries = Vec::with_capacity(num_files);
    for i in 0..num_files {
        let chunk = &dec[entries_start + i * 80..entries_start + (i + 1) * 80];
        let nul = memchr::memchr(0, &chunk[..64]).unwrap_or(64);
        let name = encoding_rs::SHIFT_JIS.decode(&chunk[..nul]).0.into_owned();
        let arc_idx = u32::from_le_bytes(chunk[64..68].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(chunk[72..76].try_into().unwrap());
        let size = u32::from_le_bytes(chunk[76..80].try_into().unwrap());
        if let Some(archive_name) = arc_names.get(arc_idx) {
            entries.push(AlfIndexEntry {
                name,
                archive_name: archive_name.clone(),
                offset,
                size,
            });
        }
    }

    Ok(entries)
}

fn check_lzss_triple(data: &[u8], off: usize) -> Option<(usize, usize)> {
    if off + 12 > data.len() {
        return None;
    }
    let usz = u32::from_le_bytes(data[off..off + 4].try_into().ok()?) as usize;
    let usz2 = u32::from_le_bytes(data[off + 4..off + 8].try_into().ok()?) as usize;
    let csz = u32::from_le_bytes(data[off + 8..off + 12].try_into().ok()?) as usize;
    if usz == usz2 && usz >= 16 && usz <= MAX_INDEX_BYTES && off + 12 + csz == data.len() {
        Some((usz, csz))
    } else {
        None
    }
}

/// Extract reconstructed raw dialogue/narration byte lines from a `SYS4450 ` compiled `.BIN`
/// script by walking the bytecode text opcodes (`0x72` line end, `0x196` continuation, `0x6E` ruby).
pub fn extract_sys4450_raw_lines(data: &[u8]) -> Vec<Vec<u8>> {
    if data.len() < 0x44 || !data.starts_with(b"SYS4") {
        return Vec::new();
    }
    let code_and_str_dwords = u32::from_le_bytes(data[8 + 8 * 4..8 + 9 * 4].try_into().unwrap()) as usize;
    let code_and_str_end = 0x3Cusize.saturating_add(code_and_str_dwords.saturating_mul(4));
    if code_and_str_dwords == 0 || code_and_str_end > data.len() {
        return Vec::new();
    }

    let read_dw = |idx: usize| -> u32 {
        let off = 0x3C + idx * 4;
        u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
    };

    let read_inv_string = |dw_off: u32| -> Option<Vec<u8>> {
        let byte_off = 0x3Cusize.checked_add((dw_off as usize).checked_mul(4)?)?;
        if byte_off >= code_and_str_end {
            return None;
        }
        // String starts on a 4-byte boundary preceded by 0xFF (inverted 0x00) unless at start
        if byte_off > 0x3C && data[byte_off - 1] != 0xFF {
            return None;
        }
        let max_end = code_and_str_end.min(byte_off + 2048);
        let mut out = Vec::new();
        for &raw_b in &data[byte_off..max_end] {
            let b = !raw_b;
            if b == 0 {
                break;
            }
            out.push(b);
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    };

    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut i = 0usize;

    while i + 3 < code_and_str_dwords {
        if read_dw(i) == 0 && read_dw(i + 1) == 2 {
            let str_dw = read_dw(i + 2);
            let op = read_dw(i + 3);
            match op {
                0x72 => {
                    if let Some(seg) = read_inv_string(str_dw) {
                        cur.extend_from_slice(&seg);
                        lines.push(std::mem::take(&mut cur));
                        i += 4;
                        continue;
                    }
                }
                0x196 => {
                    if let Some(seg) = read_inv_string(str_dw) {
                        cur.extend_from_slice(&seg);
                        i += 4;
                        continue;
                    }
                }
                0x02 if i + 5 < code_and_str_dwords && read_dw(i + 5) == 0x6E => {
                    // Ruby pair: `[0, 2, base_dw, 2, ruby_dw, 0x6E]` -> keep base text, skip ruby
                    if let Some(seg) = read_inv_string(str_dw) {
                        cur.extend_from_slice(&seg);
                        i += 6;
                        continue;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }

    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn clean_eushully_line(raw: &str) -> String {
    // Strip Private Use Area custom glyph codes (`\u{E000}..=\u{F8FF}` from `AGE-EXTEND.TTF`)
    let no_pua: String = raw
        .chars()
        .filter(|&c| !matches!(c, '\u{E000}'..='\u{F8FF}'))
        .collect();
    let cleaned = clean_dialogue_line(&no_pua);
    if cleaned.is_empty() {
        return String::new();
    }
    if cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}
