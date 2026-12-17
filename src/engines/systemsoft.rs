//! Pure-Rust SystemSoft Alpha (`.sd` compiled scenario bytecode with companion `.sfn`/`.lbn`/`.ev`
//! index files, e.g., `Sengoku Hime 3` / `戦極姫3`) scanner.
//!
//! SystemSoft Alpha stores compiled scenario scripts in subdirectories such as `main/main.sd`,
//! `main_ap1/main.sd`, and `tutorial/tutorial.sd` alongside companion `.sfn` (source filename
//! table) and `.lbn` (label table) files. Dialogue and narration blocks are encoded by opcode
//! `0x0F`:
//!
//! ```text
//! 0x0F | file_id: u16 | line_no: u16 | msg_id1: u32 | msg_id2: u32
//!      | speaker: cstr | line_count: u8 | lines[line_count]: cstr
//! ```

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, is_likely_dialogue, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct SystemSoftScanner;

/// Maximum single `.sd` bytecode file size (64 MiB).
const MAX_SD_FILE_BYTES: u64 = 64 * 1024 * 1024;

impl EngineScanner for SystemSoftScanner {
    fn id(&self) -> &'static str {
        "systemsoft"
    }

    fn display_name(&self) -> &'static str {
        "SystemSoft Alpha"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if !find_systemsoft_sd_files(game_dir).is_empty() {
            return Some(EngineConfidence::Exact);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let sd_files = find_systemsoft_sd_files(game_dir);
        if sd_files.is_empty() {
            return Ok(ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        }

        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut notes = Vec::new();

        for sd_path in &sd_files {
            let Ok(meta) = std::fs::metadata(sd_path) else {
                continue;
            };
            if meta.len() < 32 || meta.len() > MAX_SD_FILE_BYTES {
                continue;
            }
            let Ok(raw) = std::fs::read(sd_path) else {
                continue;
            };
            let max_fid = companion_max_file_id(sd_path);
            let lines = extract_sd_dialogue_lines(&raw, max_fid);
            if !lines.is_empty() {
                let count_before = counter.line_count;
                for line in &lines {
                    counter.push_line(line);
                }
                let added = counter.line_count - count_before;
                if added > 0 {
                    files_scanned += 1;
                    let rel = sd_path
                        .strip_prefix(game_dir)
                        .unwrap_or(sd_path)
                        .to_string_lossy()
                        .into_owned();
                    notes.push(format!("{rel}: {added} dialogue blocks"));
                }
            }
        }

        if counter.total_chars_no_punct == 0 {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes.push(
                "SystemSoft Alpha .sd scripts detected, but no readable dialogue blocks were found"
                    .into(),
            );
            return Ok(res);
        }

        Ok(ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            ScanStatus::Supported,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

/// Locate primary SystemSoft Alpha `.sd` files (depth <= 2, skipping backup/patch folders,
/// requiring a companion `.sfn` or `.lbn` file alongside each `.sd` file).
fn find_systemsoft_sd_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if !p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("sd"))
        {
            continue;
        }
        let has_companion = p.with_extension("sfn").is_file() || p.with_extension("lbn").is_file();
        if has_companion {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn companion_max_file_id(sd_path: &Path) -> u16 {
    let sfn = sd_path.with_extension("sfn");
    if let Ok(meta) = std::fs::metadata(&sfn) {
        let entries = (meta.len() / 64).saturating_add(64);
        return entries.min(u16::MAX as u64) as u16;
    }
    4096
}

fn find_nul(data: &[u8], start: usize, max_len: usize) -> Option<usize> {
    let end = data.len().min(start.saturating_add(max_len));
    let slice = data.get(start..end)?;
    memchr::memchr(0, slice).map(|rel| start + rel)
}

fn is_plausible_cjk_bytes(b: &[u8]) -> bool {
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c < 0x20 {
            if !matches!(c, b'\t' | b'\n' | b'\r') {
                return false;
            }
            i += 1;
        } else if c < 0x7F {
            i += 1;
        } else if (0x81..=0xFE).contains(&c) && i + 1 < b.len() {
            let c2 = b[i + 1];
            if (0x40..=0xFE).contains(&c2) && c2 != 0x7F {
                i += 2;
            } else {
                return false;
            }
        } else if (0xA1..=0xDF).contains(&c) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Extract cleaned dialogue & narration blocks from a SystemSoft Alpha `.sd` bytecode buffer.
///
/// Multi-line message box segments within a single `0x0F` record are joined into one complete
/// dialogue line so wrapped sentences are not split mid-word.
pub fn extract_sd_dialogue_lines(data: &[u8], max_file_id: u16) -> Vec<String> {
    let n = data.len();
    let mut raw_blocks: Vec<Vec<&[u8]>> = Vec::new();
    let mut i = 0usize;

    while i + 16 < n {
        if data[i] == 0x0F {
            let fid = u16::from_le_bytes([data[i + 1], data[i + 2]]);
            let lno = u16::from_le_bytes([data[i + 3], data[i + 4]]);
            let id1 = u32::from_le_bytes(data[i + 5..i + 9].try_into().unwrap());
            let id2 = u32::from_le_bytes(data[i + 9..i + 13].try_into().unwrap());

            if fid >= 1 && fid <= max_file_id && lno >= 1 && id1 < 2_000_000 && id2 < 2_000_000 {
                let sp_start = i + 13;
                if let Some(sp_end) = find_nul(data, sp_start, 64) {
                    if sp_end + 1 < n {
                        let line_cnt = data[sp_end + 1] as usize;
                        let speaker = &data[sp_start..sp_end];
                        if (1..=10).contains(&line_cnt) && is_plausible_cjk_bytes(speaker) {
                            let mut p = sp_end + 2;
                            let mut segs: Vec<&[u8]> = Vec::with_capacity(line_cnt);
                            let mut ok = true;
                            for _ in 0..line_cnt {
                                let Some(e) = find_nul(data, p, 512) else {
                                    ok = false;
                                    break;
                                };
                                let seg = &data[p..e];
                                if !is_plausible_cjk_bytes(seg) {
                                    ok = false;
                                    break;
                                }
                                segs.push(seg);
                                p = e + 1;
                            }
                            if ok && segs.iter().any(|s| s.iter().any(|&b| b >= 0x81)) {
                                raw_blocks.push(segs);
                                i = p;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }

    if raw_blocks.is_empty() {
        return Vec::new();
    }

    // Detect legacy encoding (Shift-JIS vs GB18030 vs Big5) across all extracted blocks in this `.sd`
    let samples: Vec<&[u8]> = raw_blocks
        .iter()
        .flat_map(|b| b.iter().copied())
        .take(512)
        .collect();
    let enc = detect_legacy_encoding_for_corpus(&samples);

    let mut out = Vec::with_capacity(raw_blocks.len());
    for segs in raw_blocks {
        let mut joined = String::new();
        for seg in segs {
            let decoded = enc.decode(seg).0;
            let trimmed = decoded.trim_matches(|c| c == '\u{3000}' || c == ' ');
            if !trimmed.is_empty() {
                joined.push_str(trimmed);
            }
        }
        let cleaned = clean_dialogue_line(&joined);
        if !cleaned.is_empty() && cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
            out.push(cleaned);
        }
    }

    out
}
