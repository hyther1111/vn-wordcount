//! Streaming pure-Rust PlayStation Vita (unpacked `ux0/app/<TITLEID>`) scanner.
//!
//! Strictly read-only and in-memory (`File::seek` on multi-hundred-MB `.cpk` archives; never
//! bundles or hardcodes decryption keys).
//!
//! Supports:
//! - `sce_sys/param.sfo` (`\0PSF`) read-only title metadata parsing
//! - Streaming CRIWARE `.cpk` (`CPK ` + `@UTF` header/TOC, standard XOR obfuscation, and
//!   `CRILAYLA` decompression)
//! - Tamsoft / Compile Heart `.cat` script containers (`[台詞：speaker：text：...]` and
//!   `[選択肢ワード：text]`), with automatic detection of custom bitmap-font-remapped Shift-JIS
//!   loose overrides so original readable scripts inside `.cpk` are preferred cleanly
//! - Loose or archived plaintext `.txt`/`.csv`/`.tsv`/`.json`/`.scn`/`.ks` scripts

use crate::count::{
    clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, DetectedLanguage, EncodingHint,
    TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct PsVitaScanner;

const MAX_SCRIPT_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_UTF_TABLE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CRILAYLA_OUT_BYTES: usize = 32 * 1024 * 1024;

impl EngineScanner for PsVitaScanner {
    fn id(&self) -> &'static str {
        "psvita"
    }

    fn display_name(&self) -> &'static str {
        "PS Vita (CRIWARE CPK / Script)"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if !is_psvita_app_dir(game_dir) {
            return None;
        }
        // Let UnityScanner handle PS Vita Unity apps (`Media/Managed/UnityEngine.dll` or `archive.psarc` + `Media/`)
        if is_psvita_unity_layout(game_dir) {
            return None;
        }
        if !find_cpk_files(game_dir).is_empty() || !find_loose_script_cats(game_dir).is_empty() {
            return Some(EngineConfidence::High);
        }
        Some(EngineConfidence::Medium)
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        if !is_psvita_app_dir(game_dir) {
            return Ok(ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        }

        let sfo_path = game_dir.join("sce_sys").join("param.sfo");
        let title_id = std::fs::read(&sfo_path)
            .ok()
            .and_then(|raw| parse_param_sfo(&raw))
            .and_then(|map| map.get("TITLE_ID").cloned());

        let mut counter = TextCounter::new();
        let mut notes = Vec::new();
        let mut scanned_cat_names: HashSet<String> = HashSet::new();
        let mut loose_cat_files = 0usize;
        let mut loose_cat_scripts = 0usize;
        let mut font_remapped_loose_paths: Vec<PathBuf> = Vec::new();
        let mut cpk_cat_files = 0usize;
        let mut cpk_cat_scripts = 0usize;
        let mut cpk_plain_files = 0usize;
        let mut loose_plain_files = 0usize;
        let mut cpk_names_used: Vec<String> = Vec::new();

        // 1. Check loose `.cat` scenario containers first (Vita filesystem override precedence).
        //    If a loose `.cat` uses a custom bitmap-font-remapped Shift-JIS patch (`font0.gxt`
        //    atlas), record it for geometric glyph counting while still scanning clean original
        //    scripts from `.cpk` for readable samples and base-language counts.
        for cat_path in find_loose_script_cats(game_dir) {
            let Ok(meta) = std::fs::metadata(&cat_path) else {
                continue;
            };
            if meta.len() == 0 || meta.len() > MAX_SCRIPT_ENTRY_BYTES {
                continue;
            }
            let Ok(raw) = std::fs::read(&cat_path) else {
                continue;
            };
            let subfiles = extract_cat_subfiles(&raw);
            if subfiles.is_empty() {
                continue;
            }
            if is_font_remapped_sjis_cat(&subfiles) {
                font_remapped_loose_paths.push(cat_path);
                continue;
            }
            let mut file_scripts = 0usize;
            for sub in &subfiles {
                let lines = parse_bracket_scenario_lines(sub);
                if !lines.is_empty() {
                    for line in lines {
                        counter.push_line(&line);
                    }
                    file_scripts += 1;
                }
            }
            if file_scripts > 0 {
                loose_cat_files += 1;
                loose_cat_scripts += file_scripts;
                if let Some(name) = cat_path.file_name().and_then(|s| s.to_str()) {
                    scanned_cat_names.insert(name.to_ascii_lowercase());
                }
            }
        }

        // 2. Stream CRIWARE `.cpk` archives (`File::seek`) for `.cat` scenario containers and
        //    plaintext scripts that were not already provided by a readable loose override.
        let cpk_paths = find_cpk_files(game_dir);
        for cpk_path in &cpk_paths {
            let Ok(mut f) = File::open(cpk_path) else {
                continue;
            };
            let Ok(toc) = read_cpk_toc(&mut f) else {
                continue;
            };
            let mut cpk_hits = 0usize;
            for entry in &toc {
                if entry.file_size == 0 || entry.file_size > MAX_SCRIPT_ENTRY_BYTES {
                    continue;
                }
                let dir_lower = entry.dir_name.to_ascii_lowercase();
                let name_lower = entry.file_name.to_ascii_lowercase();

                if name_lower.ends_with(".cat") {
                    if !is_candidate_script_cat_entry(&dir_lower, &name_lower) {
                        continue;
                    }
                    if scanned_cat_names.contains(&name_lower) {
                        continue;
                    }
                    let Ok(blob) = read_cpk_entry_bytes(&mut f, entry) else {
                        continue;
                    };
                    let subfiles = extract_cat_subfiles(&blob);
                    if subfiles.is_empty() || is_font_remapped_sjis_cat(&subfiles) {
                        continue;
                    }
                    let mut file_scripts = 0usize;
                    for sub in &subfiles {
                        let lines = parse_bracket_scenario_lines(sub);
                        if !lines.is_empty() {
                            for line in lines {
                                counter.push_line(&line);
                            }
                            file_scripts += 1;
                        }
                    }
                    if file_scripts > 0 {
                        cpk_cat_files += 1;
                        cpk_cat_scripts += file_scripts;
                        cpk_hits += 1;
                        scanned_cat_names.insert(name_lower);
                    }
                } else if is_candidate_plaintext_script_entry(&dir_lower, &name_lower) {
                    let Ok(blob) = read_cpk_entry_bytes(&mut f, entry) else {
                        continue;
                    };
                    let lines = extract_vita_plaintext_lines(&blob, &name_lower);
                    if !lines.is_empty() {
                        for line in lines {
                            counter.push_line(&line);
                        }
                        cpk_plain_files += 1;
                        cpk_hits += 1;
                    }
                }
            }
            if cpk_hits > 0 {
                let cpk_name = cpk_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("archive.cpk");
                cpk_names_used.push(format!("{cpk_name} ({} TOC entries)", toc.len()));
            }
        }

        // 3. Fallback: loose plaintext scripts under `script/` / `scenario/` / `text/`
        if counter.total_chars_no_punct == 0 {
            for p in find_loose_plaintext_scripts(game_dir) {
                let Ok(meta) = std::fs::metadata(&p) else {
                    continue;
                };
                if meta.len() == 0 || meta.len() > MAX_SCRIPT_ENTRY_BYTES {
                    continue;
                }
                let Ok(raw) = std::fs::read(&p) else {
                    continue;
                };
                let name_lower = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let lines = extract_vita_plaintext_lines(&raw, &name_lower);
                if !lines.is_empty() {
                    for line in lines {
                        counter.push_line(&line);
                    }
                    loose_plain_files += 1;
                }
            }
        }

        let files_scanned = loose_cat_files + cpk_cat_files + cpk_plain_files + loose_plain_files;
        let tid_label = title_id
            .as_deref()
            .map(|id| format!(" ({id})"))
            .unwrap_or_default();

        // If font-remapped loose `.cat` patch files were found alongside a Vita GXT bitmap font
        // atlas (`font0.gxt` + `JIS_LEVEL2_filter.txt`), count the exact remapped Chinese glyphs
        // using pure geometric punctuation detection on the BC3 alpha tiles!
        let remapped_cn_counts = if !font_remapped_loose_paths.is_empty() {
            count_font_remapped_cat_patch(game_dir, &font_remapped_loose_paths)
        } else {
            None
        };

        if let Some(ref cn) = remapped_cn_counts {
            notes.push(format!(
                "Counted {} loose bitmap-font-remapped Chinese .cat overrides via font0.gxt geometry ({} punctuation/space slots filtered): {} chars ({} unique, {} lines)",
                font_remapped_loose_paths.len(),
                cn.punct_slots_detected,
                cn.total_chars_no_punct,
                cn.unique_chars_no_punct,
                cn.line_count
            ));
        } else if !font_remapped_loose_paths.is_empty() {
            notes.push(format!(
                "Skipped {} loose font-remapped Shift-JIS override .cat files (custom bitmap font atlas); scanned clean original scripts from archive",
                font_remapped_loose_paths.len()
            ));
        }

        if counter.total_chars_no_punct == 0 && remapped_cn_counts.is_none() {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes = notes;
            res.notes.push(format!(
                "PS Vita app{tid_label} detected ({} .cpk archives), but no supported readable scenario scripts were found",
                cpk_paths.len()
            ));
            return Ok(res);
        }

        if !cpk_names_used.is_empty() {
            notes.push(format!(
                "Streamed PS Vita{tid_label} CRIWARE CPK: {}",
                cpk_names_used.join(", ")
            ));
        } else if !tid_label.is_empty() {
            notes.push(format!("Scanned PS Vita app{tid_label}"));
        }
        if loose_cat_files > 0 {
            notes.push(format!(
                "Parsed {loose_cat_files} loose .cat containers ({loose_cat_scripts} scripts)"
            ));
        }
        if cpk_cat_files > 0 {
            notes.push(format!(
                "Parsed {cpk_cat_files} CPK .cat containers ({cpk_cat_scripts} scripts)"
            ));
        }
        if cpk_plain_files + loose_plain_files > 0 {
            notes.push(format!(
                "Parsed {} plaintext PS Vita script files",
                cpk_plain_files + loose_plain_files
            ));
        }

        if let Some(cn) = remapped_cn_counts {
            let jp_total = counter.total_chars_no_punct;
            let jp_unique = counter.unique_chars_no_punct;
            if jp_total > 0 {
                notes.push(format!(
                    "PS Vita original JP (CPK): {jp_total} chars, {jp_unique} unique, {} lines (samples taken from readable JP archive)",
                    counter.line_count
                ));
            }
            let mut res = ScanResult::from_counter(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Supported,
                font_remapped_loose_paths.len(),
                0,
                &counter,
                opts,
                notes,
            );
            // Primary metrics reflect the active loose Chinese bitmap-font translation patch;
            // readable dialogue samples remain from the original CPK script (no mojibake).
            res.total_chars_all = cn.total_chars_all;
            res.total_chars_no_punct = cn.total_chars_no_punct;
            res.unique_chars_no_punct = cn.unique_chars_no_punct;
            res.line_count = cn.line_count;
            res.unique_line_count = cn.unique_line_count;
            res.cn_chars_no_punct = cn.total_chars_no_punct;
            res.unique_cn_chars_no_punct = cn.unique_chars_no_punct;
            res.jp_chars_no_punct = jp_total;
            res.unique_jp_chars_no_punct = jp_unique;
            res.detected_language = if jp_total > 0 {
                DetectedLanguage::Mixed
            } else {
                DetectedLanguage::Chinese
            };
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

pub(crate) fn is_psvita_app_dir(game_dir: &Path) -> bool {
    let sce_sys = game_dir.join("sce_sys");
    sce_sys.join("param.sfo").is_file() || (sce_sys.is_dir() && game_dir.join("eboot.bin").is_file())
}

pub(crate) fn is_psvita_unity_layout(game_dir: &Path) -> bool {
    let media = game_dir.join("Media");
    if !media.is_dir() {
        return false;
    }
    media.join("Managed").join("UnityEngine.dll").is_file()
        || media.join("resources.assets").is_file()
        || media.join("mainData").is_file()
        || game_dir.join("archive.psarc").is_file()
}

fn find_cpk_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(4)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_vita_ignored_dir(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cpk"))
        {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn find_loose_script_cats(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(5)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_vita_ignored_dir(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let name_lower = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !name_lower.ends_with(".cat") {
            continue;
        }
        let rel_dir = p
            .parent()
            .and_then(|par| par.strip_prefix(game_dir).ok())
            .map(|r| r.to_string_lossy().replace('\\', "/").to_ascii_lowercase())
            .unwrap_or_default();
        if is_candidate_script_cat_entry(&rel_dir, &name_lower) {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn find_loose_plaintext_scripts(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(5)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_vita_ignored_dir(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let name_lower = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let rel_dir = p
            .parent()
            .and_then(|par| par.strip_prefix(game_dir).ok())
            .map(|r| r.to_string_lossy().replace('\\', "/").to_ascii_lowercase())
            .unwrap_or_default();
        if is_candidate_plaintext_script_entry(&rel_dir, &name_lower) {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn is_vita_ignored_dir(path: &Path) -> bool {
    if is_ignored_dir_name(path) {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "sce_sys" | "sce_module" | "mai_moe" | "savedata" | "movie" | "sound" | "font"
    )
}

fn is_candidate_script_cat_entry(dir_lower: &str, name_lower: &str) -> bool {
    if name_lower.contains("table") || name_lower.contains("csv") {
        return false;
    }
    if dir_lower.contains("table")
        || dir_lower.contains("font")
        || dir_lower.contains("movie")
        || dir_lower.contains("sound")
    {
        return false;
    }
    name_lower.contains("scenario")
        || name_lower.contains("script")
        || name_lower.contains("story")
        || dir_lower.contains("script")
        || dir_lower.contains("scenario")
        || dir_lower.contains("story")
}

fn is_candidate_plaintext_script_entry(dir_lower: &str, name_lower: &str) -> bool {
    if name_lower.contains("filter")
        || name_lower.contains("license")
        || name_lower.contains("readme")
        || name_lower.contains("credit")
        || dir_lower.contains("font")
        || dir_lower.contains("table")
    {
        return false;
    }
    let has_script_ext = name_lower.ends_with(".txt")
        || name_lower.ends_with(".csv")
        || name_lower.ends_with(".tsv")
        || name_lower.ends_with(".json")
        || name_lower.ends_with(".scn")
        || name_lower.ends_with(".ks");
    if !has_script_ext {
        return false;
    }
    dir_lower.contains("script")
        || dir_lower.contains("scenario")
        || dir_lower.contains("story")
        || dir_lower.contains("text")
        || dir_lower.contains("msg")
        || name_lower.contains("scenario")
        || name_lower.contains("script")
        || name_lower.contains("story")
}

// ---------------------------------------------------------------------------
// PlayStation `param.sfo` (`\0PSF`) read-only metadata parser
// ---------------------------------------------------------------------------

/// Parse a PlayStation `param.sfo` (`\0PSF`) table into key -> string value pairs.
pub fn parse_param_sfo(data: &[u8]) -> Option<BTreeMap<String, String>> {
    if data.len() < 20 || &data[0..4] != b"\x00PSF" {
        return None;
    }
    let key_table_off = u32::from_le_bytes(data[8..12].try_into().ok()?) as usize;
    let data_table_off = u32::from_le_bytes(data[12..16].try_into().ok()?) as usize;
    let count = u32::from_le_bytes(data[16..20].try_into().ok()?) as usize;
    if count > 512 || 20usize.checked_add(count.checked_mul(16)?)? > data.len() {
        return None;
    }

    let mut out = BTreeMap::new();
    for i in 0..count {
        let base = 20 + i * 16;
        let k_off = u16::from_le_bytes(data[base..base + 2].try_into().ok()?) as usize;
        let fmt = u16::from_le_bytes(data[base + 2..base + 4].try_into().ok()?);
        let d_len = u32::from_le_bytes(data[base + 4..base + 8].try_into().ok()?) as usize;
        let d_off = u32::from_le_bytes(data[base + 12..base + 16].try_into().ok()?) as usize;

        let k_start = key_table_off.checked_add(k_off)?;
        let k_nul = memchr::memchr(0, data.get(k_start..)?)?;
        let key = std::str::from_utf8(&data[k_start..k_start + k_nul]).ok()?;

        let v_start = data_table_off.checked_add(d_off)?;
        let v_end = v_start.checked_add(d_len)?;
        let v_slice = data.get(v_start..v_end)?;

        if fmt == 0x0204 || fmt == 0x0004 {
            let trimmed = match memchr::memchr(0, v_slice) {
                Some(n) => &v_slice[..n],
                None => v_slice,
            };
            out.insert(key.to_owned(), String::from_utf8_lossy(trimmed).into_owned());
        } else if fmt == 0x0404 && v_slice.len() >= 4 {
            let n = u32::from_le_bytes(v_slice[0..4].try_into().ok()?);
            out.insert(key.to_owned(), n.to_string());
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust Streaming CRIWARE CPK (`CPK ` + `@UTF` + `CRILAYLA`) Reader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CpkEntry {
    pub dir_name: String,
    pub file_name: String,
    pub abs_offset: u64,
    pub file_size: u64,
    pub extract_size: u64,
}

#[derive(Debug, Clone)]
enum UtfValue {
    Int(u64),
    Float,
    Str(String),
    Bytes,
    Null,
}

impl UtfValue {
    fn as_u64(&self) -> Option<u64> {
        match *self {
            UtfValue::Int(v) => Some(v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            UtfValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Read the TOC of a CRIWARE `.cpk` archive strictly via `Seek` + `Read`.
pub fn read_cpk_toc<R: Read + Seek>(reader: &mut R) -> Result<Vec<CpkEntry>, String> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("cpk seek header: {e}"))?;
    let mut hdr = [0u8; 16];
    reader
        .read_exact(&mut hdr)
        .map_err(|e| format!("cpk read header: {e}"))?;
    if &hdr[0..4] != b"CPK " {
        return Err("missing CPK magic".into());
    }
    let utf_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    if utf_len < 32 || utf_len > MAX_UTF_TABLE_BYTES {
        return Err(format!("invalid CPK header UTF table size {utf_len}"));
    }

    let mut hdr_utf = vec![0u8; utf_len as usize];
    reader
        .read_exact(&mut hdr_utf)
        .map_err(|e| format!("cpk read header utf: {e}"))?;
    decrypt_cri_utf_in_place(&mut hdr_utf);
    let hdr_rows = parse_utf_table(&hdr_utf)?;
    let info = hdr_rows.first().ok_or("empty CPK header table")?;

    let toc_off = info
        .get("TocOffset")
        .and_then(UtfValue::as_u64)
        .ok_or("missing TocOffset in CPK header")?;
    let content_off = info
        .get("ContentOffset")
        .and_then(UtfValue::as_u64)
        .unwrap_or(toc_off);
    let base_off = toc_off.min(content_off);

    reader
        .seek(SeekFrom::Start(toc_off))
        .map_err(|e| format!("cpk seek TOC: {e}"))?;
    let mut toc_hdr = [0u8; 16];
    reader
        .read_exact(&mut toc_hdr)
        .map_err(|e| format!("cpk read TOC header: {e}"))?;
    if &toc_hdr[0..4] != b"TOC " {
        return Err("missing TOC magic".into());
    }
    let toc_utf_len = u64::from_le_bytes(toc_hdr[8..16].try_into().unwrap());
    if toc_utf_len < 32 || toc_utf_len > MAX_UTF_TABLE_BYTES {
        return Err(format!("invalid CPK TOC UTF table size {toc_utf_len}"));
    }

    let mut toc_utf = vec![0u8; toc_utf_len as usize];
    reader
        .read_exact(&mut toc_utf)
        .map_err(|e| format!("cpk read TOC utf: {e}"))?;
    decrypt_cri_utf_in_place(&mut toc_utf);
    let toc_rows = parse_utf_table(&toc_utf)?;

    let mut entries = Vec::with_capacity(toc_rows.len());
    for row in toc_rows {
        let dir_name = row
            .get("DirName")
            .and_then(UtfValue::as_str)
            .unwrap_or("")
            .to_owned();
        let file_name = row
            .get("FileName")
            .and_then(UtfValue::as_str)
            .unwrap_or("")
            .to_owned();
        let rel_off = row
            .get("FileOffset")
            .and_then(UtfValue::as_u64)
            .unwrap_or(0);
        let file_size = row
            .get("FileSize")
            .and_then(UtfValue::as_u64)
            .unwrap_or(0);
        let extract_size = row
            .get("ExtractSize")
            .and_then(UtfValue::as_u64)
            .unwrap_or(file_size);
        let abs_offset = base_off.saturating_add(rel_off);
        entries.push(CpkEntry {
            dir_name,
            file_name,
            abs_offset,
            file_size,
            extract_size,
        });
    }

    Ok(entries)
}

/// Read (and CRILAYLA-decompress if needed) a single entry from a CRIWARE `.cpk` archive.
pub fn read_cpk_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &CpkEntry,
) -> Result<Vec<u8>, String> {
    if entry.file_size > MAX_SCRIPT_ENTRY_BYTES {
        return Err("CPK entry exceeds max script size".into());
    }
    reader
        .seek(SeekFrom::Start(entry.abs_offset))
        .map_err(|e| format!("cpk seek entry: {e}"))?;
    let mut raw = vec![0u8; entry.file_size as usize];
    reader
        .read_exact(&mut raw)
        .map_err(|e| format!("cpk read entry: {e}"))?;
    if raw.starts_with(b"CRILAYLA") {
        decompress_crilayla(&raw).ok_or_else(|| "CRILAYLA decompression failed".to_owned())
    } else {
        Ok(raw)
    }
}

fn decrypt_cri_utf_in_place(buf: &mut [u8]) {
    if buf.starts_with(b"@UTF") {
        return;
    }
    let mut m: u32 = 0x655f;
    for b in buf.iter_mut() {
        *b ^= (m & 0xFF) as u8;
        m = (m.wrapping_mul(0x4115)) & 0xFFFF;
    }
}

fn parse_utf_table(buf: &[u8]) -> Result<Vec<BTreeMap<String, UtfValue>>, String> {
    if buf.len() < 32 || &buf[0..4] != b"@UTF" {
        return Err("missing @UTF magic".into());
    }
    let rows_off = u32::from_be_bytes(buf[8..12].try_into().unwrap()) as usize;
    let strings_off = u32::from_be_bytes(buf[12..16].try_into().unwrap()) as usize;
    let data_off = u32::from_be_bytes(buf[16..20].try_into().unwrap()) as usize;
    let num_cols = u16::from_be_bytes(buf[24..26].try_into().unwrap()) as usize;
    let row_len = u16::from_be_bytes(buf[26..28].try_into().unwrap()) as usize;
    let num_rows = u32::from_be_bytes(buf[28..32].try_into().unwrap()) as usize;

    if num_cols > 256 || num_rows > 500_000 {
        return Err("UTF table dimensions out of bounds".into());
    }
    let str_base = 8usize.checked_add(strings_off).ok_or("utf str_base overflow")?;
    let data_base = 8usize.checked_add(data_off).ok_or("utf data_base overflow")?;
    let rows_base = 8usize.checked_add(rows_off).ok_or("utf rows_base overflow")?;
    if str_base > buf.len() || data_base > buf.len() || rows_base > buf.len() {
        return Err("UTF table offsets out of bounds".into());
    }

    let read_str = |off: usize| -> Result<String, String> {
        let start = str_base.checked_add(off).ok_or("utf str offset overflow")?;
        let slice = buf.get(start..).ok_or("utf str offset out of bounds")?;
        let nul = memchr::memchr(0, slice).ok_or("unterminated utf string")?;
        Ok(String::from_utf8_lossy(&slice[..nul]).into_owned())
    };

    let mut pos = 32usize;
    let mut cols: Vec<(String, u8, u8, UtfValue)> = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        let flags = *buf.get(pos).ok_or("truncated utf column flags")?;
        pos += 1;
        let name_off = u32::from_be_bytes(
            buf.get(pos..pos + 4)
                .ok_or("truncated utf column name offset")?
                .try_into()
                .unwrap(),
        ) as usize;
        pos += 4;
        let cname = read_str(name_off)?;
        let storage = flags & 0xF0;
        let ctype = flags & 0x0F;
        let const_val = if storage == 0x30 {
            read_utf_val(buf, &mut pos, ctype, str_base, data_base)?
        } else {
            UtfValue::Null
        };
        cols.push((cname, storage, ctype, const_val));
    }

    let mut rows = Vec::with_capacity(num_rows);
    for r in 0..num_rows {
        let mut rpos = rows_base
            .checked_add(r.checked_mul(row_len).ok_or("utf row offset overflow")?)
            .ok_or("utf row base overflow")?;
        let mut map = BTreeMap::new();
        for (cname, storage, ctype, const_val) in &cols {
            let val = match *storage {
                0x10 => UtfValue::Null,
                0x30 => const_val.clone(),
                0x50 => read_utf_val(buf, &mut rpos, *ctype, str_base, data_base)?,
                _ => UtfValue::Null,
            };
            map.insert(cname.clone(), val);
        }
        rows.push(map);
    }

    Ok(rows)
}

fn read_utf_val(
    buf: &[u8],
    pos: &mut usize,
    ctype: u8,
    str_base: usize,
    data_base: usize,
) -> Result<UtfValue, String> {
    match ctype {
        0 | 1 => {
            let v = *buf.get(*pos).ok_or("utf u8 eof")? as u64;
            *pos += 1;
            Ok(UtfValue::Int(v))
        }
        2 | 3 => {
            let b: [u8; 2] = buf
                .get(*pos..*pos + 2)
                .ok_or("utf u16 eof")?
                .try_into()
                .unwrap();
            *pos += 2;
            Ok(UtfValue::Int(u16::from_be_bytes(b) as u64))
        }
        4 | 5 => {
            let b: [u8; 4] = buf
                .get(*pos..*pos + 4)
                .ok_or("utf u32 eof")?
                .try_into()
                .unwrap();
            *pos += 4;
            Ok(UtfValue::Int(u32::from_be_bytes(b) as u64))
        }
        6 | 7 => {
            let b: [u8; 8] = buf
                .get(*pos..*pos + 8)
                .ok_or("utf u64 eof")?
                .try_into()
                .unwrap();
            *pos += 8;
            Ok(UtfValue::Int(u64::from_be_bytes(b)))
        }
        8 => {
            if buf.get(*pos..*pos + 4).is_none() {
                return Err("utf f32 eof".into());
            }
            *pos += 4;
            Ok(UtfValue::Float)
        }
        10 => {
            let b: [u8; 4] = buf
                .get(*pos..*pos + 4)
                .ok_or("utf str ptr eof")?
                .try_into()
                .unwrap();
            *pos += 4;
            let off = u32::from_be_bytes(b) as usize;
            let start = str_base.checked_add(off).ok_or("utf str val overflow")?;
            let slice = buf.get(start..).ok_or("utf str val out of bounds")?;
            let nul = memchr::memchr(0, slice).ok_or("unterminated utf str val")?;
            Ok(UtfValue::Str(
                String::from_utf8_lossy(&slice[..nul]).into_owned(),
            ))
        }
        11 => {
            let b: [u8; 8] = buf
                .get(*pos..*pos + 8)
                .ok_or("utf bytes ptr eof")?
                .try_into()
                .unwrap();
            *pos += 8;
            let off = u32::from_be_bytes(b[0..4].try_into().unwrap()) as usize;
            let sz = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
            let start = data_base.checked_add(off).ok_or("utf data val overflow")?;
            let end = start.checked_add(sz).ok_or("utf data val end overflow")?;
            if buf.get(start..end).is_none() {
                return Err("utf data val out of bounds".into());
            }
            Ok(UtfValue::Bytes)
        }
        _ => Err(format!("unsupported @UTF column type {ctype}")),
    }
}

/// Pure-Rust CRIWARE `CRILAYLA` LZSS decompressor (used by compressed `.cpk` entries).
pub fn decompress_crilayla(src: &[u8]) -> Option<Vec<u8>> {
    if src.len() < 16 + 0x100 || &src[0..8] != b"CRILAYLA" {
        return None;
    }
    let uncomp_size = u32::from_le_bytes(src[8..12].try_into().ok()?) as usize;
    let header_off = u32::from_le_bytes(src[12..16].try_into().ok()?) as usize;
    let total_out = uncomp_size.checked_add(0x100)?;
    if total_out > MAX_CRILAYLA_OUT_BYTES {
        return None;
    }
    let raw_head_start = 16usize.checked_add(header_off)?;
    let raw_head_end = raw_head_start.checked_add(0x100)?;
    if raw_head_end > src.len() {
        return None;
    }

    let mut out = vec![0u8; total_out];
    out[..0x100].copy_from_slice(&src[raw_head_start..raw_head_end]);

    // CRILAYLA bitstream is read backwards from byte `16 + header_off - 1` down to `16`.
    let mut byte_pos: isize = (raw_head_start as isize) - 1;
    let mut bit_pool: u8 = 0;
    let mut bits_left: u8 = 0;

    let mut get_bits = |mut count: usize| -> Option<usize> {
        let mut val = 0usize;
        while count > 0 {
            if bits_left == 0 {
                if byte_pos < 16 {
                    return None;
                }
                bit_pool = src[byte_pos as usize];
                byte_pos -= 1;
                bits_left = 8;
            }
            let take = count.min(bits_left as usize);
            val <<= take;
            let shift = (bits_left as usize) - take;
            val |= ((bit_pool as usize) >> shift) & ((1usize << take) - 1);
            bits_left -= take as u8;
            count -= take;
        }
        Some(val)
    };

    let mut written = 0usize;
    let vle_lens = [2usize, 3, 5, 8];
    while written < uncomp_size {
        let flag = get_bits(1)?;
        if flag == 0 {
            let b = get_bits(8)? as u8;
            out[total_out - 1 - written] = b;
            written += 1;
        } else {
            let back_off = get_bits(13)? + 3;
            let mut match_len = 3usize;
            let mut vle_idx = 0usize;
            loop {
                let bits = if vle_idx < vle_lens.len() {
                    vle_lens[vle_idx]
                } else {
                    8
                };
                let chunk = get_bits(bits)?;
                match_len += chunk;
                if chunk != (1usize << bits) - 1 {
                    break;
                }
                vle_idx += 1;
            }
            for _ in 0..match_len {
                if written >= uncomp_size {
                    break;
                }
                let dst_idx = total_out - 1 - written;
                let src_idx = dst_idx.checked_add(back_off)?;
                if src_idx >= total_out {
                    return None;
                }
                out[dst_idx] = out[src_idx];
                written += 1;
            }
        }
    }

    Some(out)
}

// ---------------------------------------------------------------------------
// Tamsoft / Compile Heart `.cat` Script Container & Bracket Scenario Parser
// ---------------------------------------------------------------------------

/// Extract sub-file byte slices from a `.cat` scenario container.
pub fn extract_cat_subfiles(data: &[u8]) -> Vec<&[u8]> {
    if data.len() < 0x30 {
        return Vec::new();
    }
    let inner_off = u32::from_le_bytes(data[0x0c..0x10].try_into().unwrap()) as usize;
    let inner_size = u32::from_le_bytes(data[0x10..0x14].try_into().unwrap()) as usize;
    if inner_off < 0x20 || inner_off >= data.len() || inner_size < 0x20 {
        return Vec::new();
    }
    let inner_end = inner_off.saturating_add(inner_size).min(data.len());
    let inner = &data[inner_off..inner_end];
    if inner.len() < 0x20 {
        return Vec::new();
    }

    let count = u32::from_le_bytes(inner[4..8].try_into().unwrap()) as usize;
    let off_tbl = u32::from_le_bytes(inner[12..16].try_into().unwrap()) as usize;
    if count == 0 || count > 20_000 || off_tbl < 16 || off_tbl >= inner.len() {
        return Vec::new();
    }

    // Offset table begins with a leading `0` slot followed by `count` entry offsets,
    // immediately followed by `count` entry byte sizes.
    let first_off = inner
        .get(off_tbl..off_tbl + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .unwrap_or(1);
    let offs_len = if first_off == 0 { count + 1 } else { count };
    let sizes_tbl = match off_tbl.checked_add(offs_len.checked_mul(4).unwrap_or(usize::MAX)) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let sizes_end = match sizes_tbl.checked_add(count.checked_mul(4).unwrap_or(usize::MAX)) {
        Some(v) if v <= inner.len() => v,
        _ => return Vec::new(),
    };
    let _ = sizes_end;

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off_idx = if first_off == 0 { i + 1 } else { i };
        let off = u32::from_le_bytes(
            inner[off_tbl + off_idx * 4..off_tbl + off_idx * 4 + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        let sz = u32::from_le_bytes(
            inner[sizes_tbl + i * 4..sizes_tbl + i * 4 + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        if sz == 0 {
            continue;
        }
        if let Some(slice) = inner.get(off..off.saturating_add(sz)) {
            out.push(slice);
        }
    }
    out
}

/// Detect custom bitmap-font-remapped Shift-JIS `.cat` patches (where `[台詞：...]` syntax
/// remains Shift-JIS, but dialogue bytes map to JIS Level-2 kanji slots painted over with
/// replacement glyphs in an external `.gxt` font atlas, yielding >=20% JIS Level-2 kanji and
/// <25% kana — compared to <2% JIS Level-2 kanji and ~75% kana in normal Japanese scripts).
pub fn is_font_remapped_sjis_cat(subfiles: &[&[u8]]) -> bool {
    // `[台詞：` in Shift-JIS = 5B 91 E4 8E 8C 81 46
    const DIALOGUE_MARKER: &[u8] = &[0x5B, 0x91, 0xE4, 0x8E, 0x8C, 0x81, 0x46];
    const FULLWIDTH_COLON: &[u8] = &[0x81, 0x46];

    let mut kana = 0usize;
    let mut jis1_kanji = 0usize;
    let mut jis2_kanji = 0usize;

    for &sub in subfiles {
        let mut pos = 0usize;
        while let Some(rel) = find_subslice(&sub[pos..], DIALOGUE_MARKER) {
            let start = pos + rel + DIALOGUE_MARKER.len();
            // Advance respecting Shift-JIS double-byte sequences so trail byte 0x5D doesn't close `]`
            let mut end = start;
            let mut found_close = false;
            while end < sub.len() {
                let b = sub[end];
                if b == b']' {
                    found_close = true;
                    break;
                }
                if ((0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b)) && end + 1 < sub.len()
                {
                    end += 2;
                } else {
                    end += 1;
                }
            }
            if !found_close {
                break;
            }
            let block = &sub[start..end];
            pos = end + 1;

            // Dialogue text starts after the first fullwidth colon (skipping speaker name)
            let Some(sp_sep) = find_subslice(block, FULLWIDTH_COLON) else {
                continue;
            };
            let rest = &block[sp_sep + 2..];
            // Stop before the next fullwidth colon (voice_id field)
            let dlg = match find_subslice(rest, FULLWIDTH_COLON) {
                Some(v) => &rest[..v],
                None => rest,
            };

            let mut i = 0usize;
            while i < dlg.len() {
                let b1 = dlg[i];
                if ((0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1)) && i + 1 < dlg.len()
                {
                    let b2 = dlg[i + 1];
                    if (b1 == 0x82 && (0x9F..=0xF1).contains(&b2))
                        || (b1 == 0x83 && (0x40..=0x96).contains(&b2))
                    {
                        kana += 1;
                    } else if (0x88..=0x97).contains(&b1)
                        || (b1 == 0x98 && (0x40..=0x72).contains(&b2))
                    {
                        jis1_kanji += 1;
                    } else if (b1 == 0x98 && b2 >= 0x9F)
                        || (0x99..=0x9F).contains(&b1)
                        || (0xE0..=0xEA).contains(&b1)
                    {
                        jis2_kanji += 1;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }

    let total = kana + jis1_kanji + jis2_kanji;
    total >= 50 && jis2_kanji * 100 >= total * 20 && kana * 100 < total * 25
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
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

/// Extract cleaned dialogue & choice lines from a bracket-command scenario script
/// (`[台詞：speaker：dialogue：voice：...]` and `[選択肢ワード：choice]`).
pub fn parse_bracket_scenario_lines(raw: &[u8]) -> Vec<String> {
    let text = decode_bytes(raw, EncodingHint::ShiftJis);
    if !text.contains("[台詞：") && !text.contains("[選択肢ワード：") {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(open) = rest.find('[') {
        rest = &rest[open + 1..];
        let Some(close) = rest.find(']') else {
            break;
        };
        let block = &rest[..close];
        rest = &rest[close + 1..];

        if let Some(body) = block.strip_prefix("台詞：") {
            let parts: Vec<&str> = body.split('：').collect();
            let raw_dlg = if parts.len() >= 5 {
                // Format: speaker ： dialogue (may contain fullwidth colons) ： voice ： unk ： idx
                parts[1..parts.len() - 3].join("：")
            } else if parts.len() >= 2 {
                parts[1].to_owned()
            } else {
                continue;
            };
            let cleaned = clean_vita_scenario_text(&raw_dlg);
            if !cleaned.is_empty() {
                out.push(cleaned);
            }
        } else if let Some(choice) = block.strip_prefix("選択肢ワード：") {
            let cleaned = clean_vita_scenario_text(choice);
            if !cleaned.is_empty() {
                out.push(cleaned);
            }
        }
    }

    out
}

/// Strip inline color/ruby/control tags (`<c緑>`, `</c>`, `<color=...>`, `<ruby ...>`) and
/// normalize dialogue whitespace.
pub fn clean_vita_scenario_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '<' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&ch| ch == '>') {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                let lower = inner.to_ascii_lowercase();
                let is_color_tag = (lower.starts_with('c') && inner.chars().count() <= 12)
                    || lower == "/c"
                    || lower.starts_with("color")
                    || lower.starts_with("/color")
                    || lower.starts_with("size")
                    || lower.starts_with("/size")
                    || lower.starts_with("ruby")
                    || lower.starts_with("/ruby")
                    || lower.starts_with("r=")
                    || lower == "/r"
                    || matches!(lower.as_str(), "b" | "/b" | "i" | "/i" | "br" | "br/");
                if is_color_tag {
                    if lower.starts_with("br") {
                        out.push(' ');
                    }
                    i += rel_end + 2;
                    continue;
                }
            }
        }
        if c == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], 'n' | 'r') {
            out.push(' ');
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }

    let cleaned = clean_dialogue_line(&out);
    if cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}

fn extract_vita_plaintext_lines(raw: &[u8], name_lower: &str) -> Vec<String> {
    let text = decode_bytes(raw, EncodingHint::Auto);
    if text.contains("[台詞：") || text.contains("[選択肢ワード：") {
        return parse_bracket_scenario_lines(raw);
    }
    let mut out = Vec::new();
    if name_lower.ends_with(".json") {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
            collect_vita_json_strings(&val, &mut out);
            return out;
        }
    }
    for line in text.lines() {
        let cleaned = clean_vita_scenario_text(line);
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    out
}

fn collect_vita_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::String(s) => {
            let cleaned = clean_vita_scenario_text(s);
            if !cleaned.is_empty() {
                out.push(cleaned);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_vita_json_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if kl.contains("id")
                    || kl.contains("voice")
                    || kl.contains("image")
                    || kl.contains("path")
                {
                    continue;
                }
                collect_vita_json_strings(v, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Vita GXT (BC3/DXT5) Bitmap Font Atlas Geometric Punctuation Classifier
// ---------------------------------------------------------------------------

struct RemappedFontCounts {
    total_chars_all: u64,
    total_chars_no_punct: u64,
    unique_chars_no_punct: u64,
    line_count: u64,
    unique_line_count: u64,
    punct_slots_detected: usize,
}

/// Count characters in bitmap-font-remapped Shift-JIS `.cat` translation patches by pairing
/// `JIS_LEVEL2_filter.txt` with `font0.gxt` (512x512 BC3/DXT5 swizzled glyph pages) and
/// classifying remapped punctuation/space glyphs purely by alpha pixel geometry (no OCR).
fn count_font_remapped_cat_patch(
    game_dir: &Path,
    cat_paths: &[PathBuf],
) -> Option<RemappedFontCounts> {
    let font_dir = game_dir.join("romdata").join("font");
    let gxt_path = font_dir.join("font0.gxt");
    let filter_path = font_dir.join("JIS_LEVEL2_filter.txt");
    if !gxt_path.is_file() || !filter_path.is_file() {
        return None;
    }

    let filter_raw = std::fs::read(&filter_path).ok()?;
    let gxt_raw = std::fs::read(&gxt_path).ok()?;
    let mut atlas = VitaGxtBc3Atlas::parse(&gxt_raw, &filter_raw)?;

    let mut punct_cache: std::collections::HashMap<u16, bool> = std::collections::HashMap::new();
    let mut seen_lines: HashSet<Vec<u8>> = HashSet::new();
    let mut total_chars_all: u64 = 0;
    let mut total_chars_no_punct: u64 = 0;
    let mut unique_chars_no_punct: u64 = 0;
    let mut line_count: u64 = 0;
    let mut unique_line_count: u64 = 0;

    for cat_path in cat_paths {
        let Ok(raw) = std::fs::read(cat_path) else {
            continue;
        };
        for sub in extract_cat_subfiles(&raw) {
            for raw_dlg in extract_raw_bracket_dialogue_slices(sub) {
                let cleaned_bytes = strip_vita_tags_raw_sjis(&raw_dlg);
                if cleaned_bytes.is_empty() {
                    continue;
                }
                let mut line_all: u64 = 0;
                let mut line_np: u64 = 0;
                let mut i = 0usize;
                while i < cleaned_bytes.len() {
                    let b1 = cleaned_bytes[i];
                    if ((0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1))
                        && i + 1 < cleaned_bytes.len()
                    {
                        let b2 = cleaned_bytes[i + 1];
                        let code = u16::from_be_bytes([b1, b2]);
                        i += 2;
                        // Skip fullwidth space `0x8140`
                        if code == 0x8140 {
                            continue;
                        }
                        line_all += 1;
                        let is_punct = if b1 >= 0x98 {
                            *punct_cache
                                .entry(code)
                                .or_insert_with(|| atlas.is_slot_punct(code))
                        } else if b1 == 0x81 {
                            true
                        } else {
                            false
                        };
                        if !is_punct {
                            line_np += 1;
                        }
                    } else {
                        i += 1;
                        if b1.is_ascii_whitespace() || b1.is_ascii_control() {
                            continue;
                        }
                        line_all += 1;
                        if !b1.is_ascii_punctuation() {
                            line_np += 1;
                        }
                    }
                }
                if line_all == 0 {
                    continue;
                }
                line_count += 1;
                total_chars_all += line_all;
                total_chars_no_punct += line_np;
                if line_np <= 6 || seen_lines.insert(cleaned_bytes) {
                    unique_chars_no_punct += line_np;
                    unique_line_count += 1;
                }
            }
        }
    }

    if total_chars_no_punct == 0 {
        return None;
    }

    let punct_slots_detected = punct_cache.values().filter(|&&v| v).count();
    Some(RemappedFontCounts {
        total_chars_all,
        total_chars_no_punct,
        unique_chars_no_punct,
        line_count,
        unique_line_count,
        punct_slots_detected,
    })
}

fn extract_raw_bracket_dialogue_slices(sub: &[u8]) -> Vec<&[u8]> {
    // `[台詞：` = 5B 91 E4 8E 8C 81 46 ; `[選択肢ワード：` = 5B 91 49 91 F0 8E 88 83 8F 81 5B 83 68 81 46
    const DIALOGUE_MARKER: &[u8] = &[0x5B, 0x91, 0xE4, 0x8E, 0x8C, 0x81, 0x46];
    const CHOICE_MARKER: &[u8] = &[
        0x5B, 0x91, 0x49, 0x91, 0xF0, 0x8E, 0x88, 0x83, 0x8F, 0x81, 0x5B, 0x83, 0x68, 0x81, 0x46,
    ];
    const FULLWIDTH_COLON: &[u8] = &[0x81, 0x46];

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < sub.len() {
        let next_open = match memchr::memchr(b'[', &sub[pos..]) {
            Some(rel) => pos + rel,
            None => break,
        };
        // Find matching `]` respecting Shift-JIS double-byte sequences
        let mut end = next_open + 1;
        let mut found = false;
        while end < sub.len() {
            let b = sub[end];
            if b == b']' {
                found = true;
                break;
            }
            if ((0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b)) && end + 1 < sub.len() {
                end += 2;
            } else {
                end += 1;
            }
        }
        if !found {
            break;
        }
        let full = &sub[next_open..end];
        pos = end + 1;

        if let Some(body) = full.strip_prefix(DIALOGUE_MARKER) {
            if let Some(sp_sep) = find_subslice(body, FULLWIDTH_COLON) {
                let rest = &body[sp_sep + 2..];
                let dlg = match find_subslice(rest, FULLWIDTH_COLON) {
                    Some(v) => &rest[..v],
                    None => rest,
                };
                out.push(dlg);
            }
        } else if let Some(choice) = full.strip_prefix(CHOICE_MARKER) {
            out.push(choice);
        }
    }
    out
}

fn strip_vita_tags_raw_sjis(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'<' {
            if let Some(rel_end) = memchr::memchr(b'>', &raw[i + 1..raw.len().min(i + 20)]) {
                let inner = &raw[i + 1..i + 1 + rel_end];
                if inner.starts_with(b"c") || inner == b"/c" {
                    i += rel_end + 2;
                    continue;
                }
            }
        }
        if ((0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b)) && i + 1 < raw.len() {
            let b2 = raw[i + 1];
            if !(b == 0x81 && b2 == 0x40) {
                out.push(b);
                out.push(b2);
            }
            i += 2;
        } else {
            if !b.is_ascii_whitespace() && !b.is_ascii_control() {
                out.push(b);
            }
            i += 1;
        }
    }
    out
}

/// Pure-Rust Sony PlayStation Vita `GXT` (`512x512` `UBC3`/DXT5 swizzled) font atlas reader.
pub struct VitaGxtBc3Atlas<'a> {
    gxt: &'a [u8],
    page_offsets: Vec<usize>,
    slot_map: std::collections::HashMap<u16, usize>,
    decoded_pages: std::collections::HashMap<usize, Vec<u8>>,
}

impl<'a> VitaGxtBc3Atlas<'a> {
    pub fn parse(gxt: &'a [u8], jis_filter: &[u8]) -> Option<Self> {
        if gxt.len() < 32 || &gxt[0..4] != b"GXT\0" {
            return None;
        }
        let num_tex = u32::from_le_bytes(gxt[8..12].try_into().ok()?) as usize;
        if num_tex < 2 || num_tex > 128 || 32 + num_tex * 32 > gxt.len() {
            return None;
        }

        let mut page_offsets = Vec::with_capacity(num_tex);
        for i in 0..num_tex {
            let base = 32 + i * 32;
            let off = u32::from_le_bytes(gxt[base..base + 4].try_into().ok()?) as usize;
            let sz = u32::from_le_bytes(gxt[base + 4..base + 8].try_into().ok()?) as usize;
            let fmt = u32::from_le_bytes(gxt[base + 20..base + 24].try_into().ok()?);
            let w = u16::from_le_bytes(gxt[base + 24..base + 26].try_into().ok()?);
            let h = u16::from_le_bytes(gxt[base + 26..base + 28].try_into().ok()?);
            // Expect 512x512 BC3/DXT5 (`0x87000000`, 262,144 bytes per texture)
            if fmt != 0x8700_0000 || w != 512 || h != 512 || sz != 262_144 || off + sz > gxt.len() {
                return None;
            }
            page_offsets.push(off);
        }

        // Build Shift-JIS codepoint -> linear slot index from `JIS_LEVEL2_filter.txt`
        let mut slot_map = std::collections::HashMap::new();
        let mut idx = 0usize;
        for line in jis_filter.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            for pair in line.chunks_exact(2) {
                let code = u16::from_be_bytes([pair[0], pair[1]]);
                slot_map.insert(code, idx);
                idx += 1;
            }
        }
        if slot_map.is_empty() {
            return None;
        }

        Some(Self {
            gxt,
            page_offsets,
            slot_map,
            decoded_pages: std::collections::HashMap::new(),
        })
    }

    /// Classify a 32x32 glyph slot as punctuation/whitespace vs CJK character using its
    /// decoded BC3 alpha bounding box and lit pixel count.
    pub fn is_slot_punct(&mut self, sjis_code: u16) -> bool {
        let Some(&idx) = self.slot_map.get(&sjis_code) else {
            return false;
        };
        // Page 0 holds half-width ASCII; full-width JIS slots start at page 1 (256 glyphs/page).
        let page = 1 + (idx / 256);
        let rem = idx % 256;
        let row = rem / 16;
        let col = rem % 16;
        if page >= self.page_offsets.len() {
            return false;
        }
        let img = self.get_or_decode_page(page);

        let mut lit = 0usize;
        let mut min_x = 32usize;
        let mut max_x = 0usize;
        let mut min_y = 32usize;
        let mut max_y = 0usize;
        for dy in 0..32usize {
            let row_off = (row * 32 + dy) * 512 + col * 32;
            for dx in 0..32usize {
                if img[row_off + dx] > 80 {
                    lit += 1;
                    if dx < min_x {
                        min_x = dx;
                    }
                    if dx > max_x {
                        max_x = dx;
                    }
                    if dy < min_y {
                        min_y = dy;
                    }
                    if dy > max_y {
                        max_y = dy;
                    }
                }
            }
        }
        if lit == 0 {
            return true;
        }
        let bw = max_x + 1 - min_x;
        let bh = max_y + 1 - min_y;
        bw <= 12 || (bh <= 7 && (lit < 48 || bw >= 30))
    }

    fn get_or_decode_page(&mut self, page: usize) -> &[u8] {
        let off = self.page_offsets[page];
        let gxt = self.gxt;
        self.decoded_pages.entry(page).or_insert_with(|| {
            let raw = &gxt[off..off + 262_144];
            decode_bc3_swizzled_512_alpha(raw)
        })
    }
}

/// Decode the 512x512 alpha plane of a Vita Morton-swizzled UBC3/DXT5 texture (128x128 4x4 blocks).
pub fn decode_bc3_swizzled_512_alpha(raw: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 512 * 512];
    for bi in 0..(128 * 128) {
        let mut bx = 0usize;
        let mut by = 0usize;
        for bit in 0..7 {
            by |= ((bi >> (2 * bit)) & 1) << bit;
            bx |= ((bi >> (2 * bit + 1)) & 1) << bit;
        }
        let blk = &raw[bi * 16..bi * 16 + 16];
        let a0 = blk[0] as u16;
        let a1 = blk[1] as u16;
        let mut lut = [0u8; 8];
        lut[0] = a0 as u8;
        lut[1] = a1 as u8;
        if a0 > a1 {
            for k in 0..6u16 {
                lut[(2 + k) as usize] = (((6 - k) * a0 + (k + 1) * a1) / 7) as u8;
            }
        } else {
            for k in 0..4u16 {
                lut[(2 + k) as usize] = (((4 - k) * a0 + (k + 1) * a1) / 5) as u8;
            }
            lut[6] = 0;
            lut[7] = 255;
        }
        let bits = (blk[2] as u64)
            | ((blk[3] as u64) << 8)
            | ((blk[4] as u64) << 16)
            | ((blk[5] as u64) << 24)
            | ((blk[6] as u64) << 32)
            | ((blk[7] as u64) << 40);
        for py in 0..4usize {
            let row_off = (by * 4 + py) * 512 + bx * 4;
            for px in 0..4usize {
                let code = ((bits >> (3 * (py * 4 + px))) & 7) as usize;
                img[row_off + px] = lut[code];
            }
        }
    }
    img
}
