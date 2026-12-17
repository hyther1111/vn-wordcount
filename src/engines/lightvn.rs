//! Pure-Rust Light.vn (`.mcdat` encrypted asset directory + loose `Scripts/*.txt` & multilingual
//! `textTableLoad` `.csv` dialogue tables) scanner.
//!
//! Light.vn stores packed game assets in `Data/_/<id>.mcdat` obfuscated with the engine's
//! built-in `EncryptionMgr` 25-byte repeating XOR key over the first 100 bytes (forward) and
//! last 99 bytes (reverse). Dialogue lives either in multilingual localization CSV tables
//! (e.g. `jpn,chn,kor`) or inline in Light.vn `.txt` scripts.

use crate::count::{
    clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, DetectedLanguage, EncodingHint,
    TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct LightVnScanner;

/// Built-in Light.vn `EncryptionMgr` XOR key (25 bytes).
const LIGHTVN_XOR_KEY: &[u8] = b"d6c5fKI3GgBWpZF3Tz6ia3kF0";

/// Maximum size of a single `.mcdat` or script/CSV file to load into RAM (16 MiB).
const MAX_LIGHTVN_TEXT_FILE_BYTES: u64 = 16 * 1024 * 1024;

impl EngineScanner for LightVnScanner {
    fn id(&self) -> &'static str {
        "lightvn"
    }

    fn display_name(&self) -> &'static str {
        "Light.vn"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if find_mcdat_dir(game_dir).is_some() {
            return Some(EngineConfidence::Exact);
        }
        let has_config = game_dir.join("Config").join("Commands.xml").is_file()
            || game_dir.join("Config").join("MANUAL.md").is_file();
        let has_scripts = game_dir.join("Scripts").is_dir();
        if has_config && has_scripts {
            return Some(EngineConfidence::High);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut lang_counters: BTreeMap<String, TextCounter> = BTreeMap::new();
        let mut inline_counter = TextCounter::new();
        let mut csv_files_scanned = 0usize;
        let mut script_files_scanned = 0usize;
        let mut seen_csv_hashes: HashSet<[u8; 20]> = HashSet::new();
        let mut notes = Vec::new();

        // 1. Scan loose unencrypted `Scripts/` directory if present (e.g., unpacked or modded Light.vn)
        let scripts_dir = game_dir.join("Scripts");
        if scripts_dir.is_dir() {
            for entry in WalkDir::new(&scripts_dir)
                .max_depth(4)
                .into_iter()
                .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("bak"))
                {
                    continue;
                }
                let Ok(meta) = std::fs::metadata(p) else {
                    continue;
                };
                if meta.len() == 0 || meta.len() > MAX_LIGHTVN_TEXT_FILE_BYTES {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let Ok(raw) = std::fs::read(p) else {
                    continue;
                };
                if ext == "csv" {
                    let text = decode_bytes(&raw, EncodingHint::Auto);
                    if ingest_lightvn_csv(&text, &mut lang_counters, &mut seen_csv_hashes) {
                        csv_files_scanned += 1;
                    }
                } else if ext == "txt" {
                    let text = decode_bytes(&raw, EncodingHint::Auto);
                    if ingest_lightvn_script(&text, &mut inline_counter) > 0 {
                        script_files_scanned += 1;
                    }
                }
            }
        }

        // 2. Scan packed `Data/_/*.mcdat` (skipping audio/image/video/font headers via 4-byte peek)
        if let Some(mcdat_dir) = find_mcdat_dir(game_dir) {
            let mut mcdat_files: Vec<PathBuf> = std::fs::read_dir(&mcdat_dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("mcdat"))
                })
                .collect();
            mcdat_files.sort();

            let mut script_texts: Vec<String> = Vec::new();
            for p in &mcdat_files {
                // Skip `0.mcdat` (binary virtual path table)
                if p.file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s == "0")
                {
                    continue;
                }
                let Ok(meta) = std::fs::metadata(p) else {
                    continue;
                };
                if meta.len() < 16 || meta.len() > MAX_LIGHTVN_TEXT_FILE_BYTES {
                    continue;
                }

                // Fast 4-byte magic peek to skip media/font binaries without reading them into RAM
                let Ok(mut f) = File::open(p) else {
                    continue;
                };
                let mut head4 = [0u8; 4];
                if f.read_exact(&mut head4).is_err() {
                    continue;
                }
                if is_encrypted_media_prefix(head4) {
                    continue;
                }

                let Ok(raw) = std::fs::read(p) else {
                    continue;
                };
                let dec = decrypt_mcdat(&raw);
                if is_decrypted_binary_magic(&dec) {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&dec) else {
                    continue;
                };
                if ingest_lightvn_csv(text, &mut lang_counters, &mut seen_csv_hashes) {
                    csv_files_scanned += 1;
                } else {
                    // Defer inline script parsing until we know whether CSV tables carry all text
                    script_texts.push(text.to_owned());
                }
            }

            if csv_files_scanned == 0 {
                for text in &script_texts {
                    if ingest_lightvn_script(text, &mut inline_counter) > 0 {
                        script_files_scanned += 1;
                    }
                }
            }
        }

        lang_counters.retain(|_, c| c.total_chars_no_punct > 0);
        if !lang_counters.is_empty() {
            notes.push(format!(
                "Scanned {csv_files_scanned} Light.vn multilingual CSV dialogue tables"
            ));
            let primary_key = if lang_counters.contains_key("ja") {
                "ja".to_owned()
            } else {
                lang_counters
                    .iter()
                    .max_by_key(|(_, c)| c.line_count)
                    .map(|(k, _)| k.clone())
                    .unwrap_or_default()
            };
            let primary_counter = lang_counters.remove(&primary_key).unwrap_or_default();
            let mut res = ScanResult::from_counter(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Supported,
                csv_files_scanned,
                0,
                &primary_counter,
                opts,
                notes,
            );
            report_lightvn_languages(&primary_key, &primary_counter, &lang_counters, &mut res);
            return Ok(res);
        }

        if inline_counter.total_chars_no_punct > 0 {
            notes.push(format!(
                "Scanned {script_files_scanned} Light.vn inline script files"
            ));
            return Ok(ScanResult::from_counter(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Supported,
                script_files_scanned,
                0,
                &inline_counter,
                opts,
                notes,
            ));
        }

        let mut res = ScanResult::empty(
            game_dir,
            self.id(),
            self.display_name(),
            ScanStatus::EncryptedUnsupported,
        );
        res.notes.push(
            "Light.vn project detected, but no readable CSV dialogue tables or inline scripts were found"
                .into(),
        );
        Ok(res)
    }
}

fn find_mcdat_dir(game_dir: &Path) -> Option<PathBuf> {
    for cand in [game_dir.join("Data").join("_"), game_dir.join("Data")] {
        if cand.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&cand) {
                if rd.flatten().any(|e| {
                    e.path().is_file()
                        && e.path()
                            .extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("mcdat"))
                }) {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Decrypt a Light.vn `.mcdat` payload in memory using the engine's built-in head/tail XOR.
pub fn decrypt_mcdat(raw: &[u8]) -> Vec<u8> {
    let mut buf = raw.to_vec();
    let n = buf.len();
    let lim = n.min(100);
    let klen = LIGHTVN_XOR_KEY.len();
    for i in 0..lim {
        buf[i] ^= LIGHTVN_XOR_KEY[i % klen];
    }
    for i in 1..lim {
        buf[n - i] ^= LIGHTVN_XOR_KEY[i % klen];
    }
    buf
}

fn is_encrypted_media_prefix(head4: [u8; 4]) -> bool {
    let dec = [
        head4[0] ^ LIGHTVN_XOR_KEY[0],
        head4[1] ^ LIGHTVN_XOR_KEY[1],
        head4[2] ^ LIGHTVN_XOR_KEY[2],
        head4[3] ^ LIGHTVN_XOR_KEY[3],
    ];
    is_decrypted_binary_magic(&dec)
}

fn is_decrypted_binary_magic(b: &[u8]) -> bool {
    if b.len() < 4 {
        return false;
    }
    matches!(
        &b[..4],
        b"RIFF"
            | b"fLaC"
            | b"\x89PNG"
            | b"\x1aE\xdf\xa3"
            | b"OTTO"
            | b"\x00\x01\x00\x00"
            | b"OggS"
            | b"PK\x03\x04"
            | b"DDS "
            | b"BM\x00\x00"
    ) || b.starts_with(&[0xFF, 0xD8, 0xFF])
}

fn normalize_lightvn_lang_col(raw: &str) -> Option<&'static str> {
    match raw
        .trim()
        .trim_start_matches('\u{FEFF}')
        .trim_matches('"')
        .to_ascii_lowercase()
        .as_str()
    {
        "jpn" | "ja" | "jp" | "japanese" => Some("ja"),
        "chn" | "zh" | "zh-cn" | "zh_cn" | "cn" | "chs" | "schinese" => Some("zh_cn"),
        "cht" | "zh-tw" | "zh_tw" | "tchinese" => Some("zh_tw"),
        "kor" | "ko" | "kr" | "korean" => Some("ko"),
        "eng" | "en" | "english" => Some("en"),
        _ => None,
    }
}

/// Parse RFC-4180 CSV rows (supporting quoted fields, `""` escapes, and embedded newlines).
fn parse_csv_rows(text: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if !row.iter().all(|s| s.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !row.iter().all(|s| s.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if !row.iter().all(|s| s.is_empty()) {
            rows.push(row);
        }
    }
    rows
}

fn ingest_lightvn_csv(
    text: &str,
    lang_counters: &mut BTreeMap<String, TextCounter>,
    seen_hashes: &mut HashSet<[u8; 20]>,
) -> bool {
    let first_line = text.lines().next().unwrap_or("").trim();
    if first_line.is_empty() || !first_line.contains(',') {
        return false;
    }
    let header_cols: Vec<&str> = first_line.split(',').collect();
    // Skip speaker/voice lookup tables (`num,jpn,chn,kor`) and parameter tables (`P,S`)
    if header_cols
        .first()
        .is_some_and(|h| h.trim().eq_ignore_ascii_case("num"))
    {
        return false;
    }

    let lang_cols: Vec<(usize, &'static str)> = header_cols
        .iter()
        .enumerate()
        .filter_map(|(i, h)| normalize_lightvn_lang_col(h).map(|lang| (i, lang)))
        .collect();
    if lang_cols.is_empty() {
        return false;
    }

    // Deduplicate identical CSV payloads (e.g. duplicated sample/backup CSV tables)
    let hash: [u8; 20] = Sha1::digest(text.as_bytes()).into();
    if !seen_hashes.insert(hash) {
        return false;
    }

    let rows = parse_csv_rows(text);
    if rows.len() < 2 {
        return false;
    }

    // Skip engine test/fixture CSVs (e.g. `試験用文字列です`, `CSV1行めの、試験の文章です`)
    let data_rows = &rows[1..];
    let probe_n = data_rows.len().min(30);
    let test_hits = data_rows
        .iter()
        .take(probe_n)
        .filter(|r| {
            r.first()
                .is_some_and(|s| s.contains("試験用文字列") || s.contains("試験の文章"))
        })
        .count();
    if probe_n > 0 && test_hits * 3 >= probe_n {
        return false;
    }

    let mut added = false;
    for row in data_rows {
        for &(col_idx, lang) in &lang_cols {
            let Some(cell) = row.get(col_idx) else {
                continue;
            };
            let cleaned = clean_lightvn_text(cell);
            if cleaned.is_empty() {
                continue;
            }
            // For Korean/English columns, allow non-CJK lines if they pass dialogue checks
            if lang == "ko" {
                let has_hangul = cleaned
                    .chars()
                    .any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
                if has_hangul {
                    lang_counters
                        .entry(lang.to_owned())
                        .or_default()
                        .push_cleaned_line(cleaned);
                    added = true;
                }
            } else if lang == "en" {
                if is_likely_dialogue(&cleaned) {
                    lang_counters
                        .entry(lang.to_owned())
                        .or_default()
                        .push_line(&cleaned);
                    added = true;
                }
            } else if cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
                lang_counters
                    .entry(lang.to_owned())
                    .or_default()
                    .push_line(&cleaned);
                added = true;
            }
        }
    }

    added
}

fn ingest_lightvn_script(text: &str, counter: &mut TextCounter) -> usize {
    let mut hits = 0usize;
    let mut in_block_comment = false;

    for raw_line in text.lines() {
        let mut s = raw_line.trim();
        if in_block_comment {
            if let Some(end) = s.find("*/") {
                in_block_comment = false;
                s = s[end + 2..].trim();
            } else {
                continue;
            }
        }
        if s.starts_with("/*") {
            if let Some(end) = s[2..].find("*/") {
                s = s[2 + end + 2..].trim();
            } else {
                in_block_comment = true;
                continue;
            }
        }
        if let Some(idx) = s.find("//") {
            s = s[..idx].trim();
        }
        if s.is_empty() {
            continue;
        }
        // Light.vn commands begin with ASCII letters or punctuation (`script`, `bookmark`, `~`, `@`, `#`)
        let Some(first) = s.chars().next() else {
            continue;
        };
        if first.is_ascii_alphabetic() || matches!(first, '~' | '@' | '#' | '$' | ';') {
            continue;
        }
        let cleaned = clean_lightvn_text(s);
        if !cleaned.is_empty() && cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
            counter.push_line(&cleaned);
            hits += 1;
        }
    }

    hits
}

/// Strip Light.vn inline tags (`<ruby reading>base</>`, `<color ...>`, `<size ...>`, etc.)
/// while preserving base text and literal escaped angle brackets (`\<`, `\>`).
pub fn clean_lightvn_text(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'n' | 'r' => {
                    out.push(' ');
                    i += 2;
                    continue;
                }
                '<' | '>' => {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if c == '<' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&ch| ch == '>') {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                let lower = inner.trim().to_ascii_lowercase();
                if lower == "/"
                    || lower.starts_with("ruby ")
                    || lower == "ruby"
                    || lower == "/ruby"
                    || lower.starts_with("color")
                    || lower == "/color"
                    || lower.starts_with("size")
                    || lower == "/size"
                    || lower.starts_with("speed")
                    || lower == "/speed"
                    || lower.starts_with("font")
                    || lower == "/font"
                    || lower.starts_with("wait")
                    || lower.starts_with("br")
                    || matches!(lower.as_str(), "b" | "/b" | "i" | "/i")
                {
                    if lower.starts_with("br") {
                        out.push(' ');
                    }
                    i += rel_end + 2;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }

    clean_dialogue_line(&out)
}

fn report_lightvn_languages(
    primary_key: &str,
    primary_counter: &TextCounter,
    others: &BTreeMap<String, TextCounter>,
    result: &mut ScanResult,
) {
    let mut jp = None;
    let mut cn = None;
    for (name, c) in std::iter::once((primary_key, primary_counter))
        .chain(others.iter().map(|(k, v)| (k.as_str(), v)))
    {
        let lang = match name {
            "ja" => DetectedLanguage::Japanese,
            "zh_cn" | "zh_tw" => DetectedLanguage::Chinese,
            "en" => DetectedLanguage::English,
            _ => c.detected_language(),
        };
        let primary_tag = if name == primary_key { " (primary)" } else { "" };
        result.notes.push(format!(
            "Light.vn {name}{primary_tag}: {} chars, {} unique, {} lines",
            c.total_chars_no_punct, c.unique_chars_no_punct, c.line_count
        ));
        match lang {
            DetectedLanguage::Japanese if jp.is_none() => {
                jp = Some((c.total_chars_no_punct, c.unique_chars_no_punct));
            }
            DetectedLanguage::Chinese if cn.is_none() => {
                cn = Some((c.total_chars_no_punct, c.unique_chars_no_punct));
            }
            _ => {}
        }
    }
    if let Some((total, unique)) = jp {
        result.jp_chars_no_punct = total;
        result.unique_jp_chars_no_punct = unique;
    }
    if let Some((total, unique)) = cn {
        result.cn_chars_no_punct = total;
        result.unique_cn_chars_no_punct = unique;
    }
    if jp.is_some() && cn.is_some() {
        result.detected_language = DetectedLanguage::Mixed;
    }
}
