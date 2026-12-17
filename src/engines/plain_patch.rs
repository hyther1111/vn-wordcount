//! External plaintext / Chinese patch script scanner (`.json`, `.txt`, `.csv`).
//!
//! Strictly excludes README, license, config, log, and backup noise so only genuine
//! external translated script tables are counted.

use crate::count::{clean_dialogue_line, decode_bytes, is_cjk, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct PlainPatchScanner;

const DIALOGUE_JSON_KEYS: &[&str] = &[
    "text",
    "message",
    "msg",
    "translation",
    "translated",
    "trans",
    "chs",
    "cht",
    "cn",
    "zh",
    "dialogue",
    "line",
    "content",
    "str",
    "ori",
    "original",
    "jp",
];

impl EngineScanner for PlainPatchScanner {
    fn id(&self) -> &'static str {
        "plain_patch"
    }

    fn display_name(&self) -> &'static str {
        "Plaintext / External Patch"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if find_candidate_patch_files(game_dir).is_empty() {
            None
        } else {
            Some(EngineConfidence::Low)
        }
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let candidates = find_candidate_patch_files(game_dir);
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut notes = Vec::new();

        for path in candidates {
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if !is_readable_plaintext_bytes(&bytes) {
                continue;
            }
            let text = decode_bytes(&bytes, EncodingHint::Auto);
            if !is_readable_plaintext_str(&text) {
                continue;
            }

            let before = counter.line_count;
            let matched = match ext.as_str() {
                "json" => parse_json_script(&text, &mut counter),
                "csv" => parse_csv_script(&text, &mut counter),
                "txt" => parse_txt_script(&path, &text, &mut counter),
                _ => false,
            };

            if matched && counter.line_count > before {
                files_scanned += 1;
                if notes.len() < 8 {
                    let rel = path
                        .strip_prefix(game_dir)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned();
                    notes.push(format!(
                        "Scanned plaintext patch: {} (+{} lines)",
                        rel,
                        counter.line_count - before
                    ));
                }
            }
        }

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else {
            ScanStatus::Unknown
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

fn is_readable_plaintext_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return true;
    }
    let sample = &bytes[..bytes.len().min(2048)];
    let ctrl = sample
        .iter()
        .filter(|&&b| b < 0x20 && b != b'\r' && b != b'\n' && b != b'\t')
        .count();
    ctrl * 25 < sample.len()
}

fn is_readable_plaintext_str(text: &str) -> bool {
    let mut total = 0usize;
    let mut bad = 0usize;
    for c in text.chars().take(2048) {
        if c.is_whitespace() {
            continue;
        }
        total += 1;
        if c == '\u{FFFD}'
            || matches!(c, '\u{E000}'..='\u{F8FF}')
            || (c as u32) > 0xFFFF
            || c.is_control()
        {
            bad += 1;
        }
    }
    total > 0 && bad * 40 <= total
}

fn find_candidate_patch_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.into_path();
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "json" | "csv" | "txt") {
            continue;
        }
        if is_excluded_noise_file(&p) {
            continue;
        }
        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        // Must be non-trivial (>= 512 bytes) and bounded (<= 64 MB)
        if !(512..=64 * 1024 * 1024).contains(&size) {
            continue;
        }
        files.push(p);
    }
    files.sort();
    files
}

fn is_excluded_noise_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let noise_patterns = [
        "readme",
        "license",
        "lisence",
        "copying",
        "notice",
        "changelog",
        "history",
        "config",
        "setting",
        "package.json",
        "tsconfig",
        "manifest",
        "carrier_map",
        "uif_config",
        "tracklist",
        "error",
        "log",
        "credit",
        "staff",
        "manual",
        "faq",
        "help",
        "install",
        "setup",
        "请读我",
        "说明",
        "攻略",
        "必看",
        "はじめにお読み",
        "お読みください",
        "注意",
        "更新",
    ];
    if noise_patterns.iter().any(|pat| name.contains(pat)) {
        return true;
    }

    // Exclude files inside License/manual/Soundtrack/etc.
    for comp in path.components() {
        if let Some(s) = comp.as_os_str().to_str() {
            let l = s.to_ascii_lowercase();
            if matches!(
                l.as_str(),
                "license" | "licenses" | "manual" | "doc" | "docs" | "soundtrack"
            ) {
                return true;
            }
        }
    }

    false
}

/// Parse JSON translation tables:
/// 1. Array of objects (`[{"text": "..."}, {"translation": "...", "original": "..."}]`)
/// 2. Key-value string map (`{"JP line": "CN translation", ...}`) with >= 15 CJK entries
pub fn parse_json_script(text: &str, counter: &mut TextCounter) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };

    match val {
        serde_json::Value::Array(arr) => {
            if arr.len() < 10 {
                return false;
            }
            let mut extracted = Vec::new();
            for item in &arr {
                match item {
                    serde_json::Value::Object(map) => {
                        // Pick preferred translated field first, falling back to generic text field
                        let chosen = [
                            "translation",
                            "translated",
                            "trans",
                            "chs",
                            "cht",
                            "cn",
                            "zh",
                            "message",
                            "msg",
                            "text",
                            "dialogue",
                            "line",
                            "content",
                            "str",
                        ]
                        .iter()
                        .find_map(|k| map.get(*k).and_then(|v| v.as_str()))
                        .or_else(|| {
                            DIALOGUE_JSON_KEYS
                                .iter()
                                .find_map(|k| map.get(*k).and_then(|v| v.as_str()))
                        });
                        if let Some(s) = chosen {
                            let c = clean_dialogue_line(s);
                            if !c.is_empty() && c.chars().any(is_cjk) {
                                extracted.push(c);
                            }
                        }
                    }
                    serde_json::Value::String(s) => {
                        let c = clean_dialogue_line(s);
                        if !c.is_empty() && c.chars().any(is_cjk) {
                            extracted.push(c);
                        }
                    }
                    _ => {}
                }
            }
            if extracted.len() < 10 {
                return false;
            }
            for line in extracted {
                counter.push_line(&line);
            }
            true
        }
        serde_json::Value::Object(map) => {
            if map.len() < 15 {
                return false;
            }
            // Reject single-char mapping tables like carrier_map (`"字": 57344`)
            let mut extracted = Vec::new();
            for (k, v) in &map {
                let Some(s) = v.as_str() else {
                    continue;
                };
                if k.chars().count() <= 1 && s.chars().count() <= 1 {
                    continue;
                }
                let c = clean_dialogue_line(s);
                if c.chars().count() >= 2 && c.chars().any(is_cjk) {
                    extracted.push(c);
                }
            }
            if extracted.len() < 15 {
                return false;
            }
            for line in extracted {
                counter.push_line(&line);
            }
            true
        }
        _ => false,
    }
}

/// Parse CSV translation tables (`id,orig,trans` or `speaker,text`).
pub fn parse_csv_script(text: &str, counter: &mut TextCounter) -> bool {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols = split_csv_line(trimmed);
        if cols.len() >= 2 {
            rows.push(cols);
        }
    }
    if rows.len() < 15 {
        return false;
    }

    // Detect target column from header if present, otherwise pick the rightmost column with CJK dialogue
    let mut target_col: Option<usize> = None;
    if let Some(first) = rows.first() {
        for (idx, col) in first.iter().enumerate() {
            let l = col.trim().to_ascii_lowercase();
            if matches!(
                l.as_str(),
                "translation" | "translated" | "trans" | "chs" | "cht" | "cn" | "zh" | "text"
                    | "message" | "dialogue"
            ) {
                target_col = Some(idx);
            }
        }
    }

    let start_row = if target_col.is_some() { 1 } else { 0 };
    let col_idx = target_col.unwrap_or_else(|| {
        // Choose column with highest total CJK chars across first 50 rows
        let max_cols = rows.iter().take(50).map(|r| r.len()).max().unwrap_or(0);
        let mut best_c = 0usize;
        let mut best_score = 0usize;
        for c in 0..max_cols {
            let score: usize = rows
                .iter()
                .take(50)
                .filter_map(|r| r.get(c))
                .map(|s| s.chars().filter(|&ch| is_cjk(ch)).count())
                .sum();
            if score >= best_score {
                best_score = score;
                best_c = c;
            }
        }
        best_c
    });

    let mut extracted = Vec::new();
    for row in &rows[start_row..] {
        if let Some(cell) = row.get(col_idx) {
            let cleaned = clean_dialogue_line(cell);
            if cleaned.chars().any(is_cjk) {
                extracted.push(cleaned);
            }
        }
    }

    if extracted.len() < 15 {
        return false;
    }
    for line in extracted {
        counter.push_line(&line);
    }
    true
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' || c == '\t' {
            cols.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    cols.push(cur);
    cols
}

/// Parse structured `.txt` dialogue/patch files (e.g., `●0001●text`, `◇0001◇text`,
/// `orig=trans`, or script folders like `script/*.txt` / `scenario/*.txt`).
pub fn parse_txt_script(path: &Path, text: &str, counter: &mut TextCounter) -> bool {
    let mut structured_lines = Vec::new();
    let mut plain_dialogue_lines = 0usize;

    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with(';') || t.starts_with("//") || t.starts_with('#') {
            continue;
        }
        // Standard Chinese VN translation tool markers: `●id●text` (translated), skipping `○id○orig`
        if let Some(rest) = t.strip_prefix('●') {
            if let Some((_, body)) = rest.split_once('●') {
                let c = clean_dialogue_line(body);
                if c.chars().any(is_cjk) {
                    structured_lines.push(c);
                }
            }
            continue;
        }
        if t.starts_with('○') || t.starts_with('☆') {
            continue;
        }
        if let Some(rest) = t.strip_prefix('★') {
            if let Some((_, body)) = rest.split_once('★') {
                let c = clean_dialogue_line(body);
                if c.chars().any(is_cjk) {
                    structured_lines.push(c);
                }
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix('◆') {
            if let Some((_, body)) = rest.split_once('◆') {
                let c = clean_dialogue_line(body);
                if c.chars().any(is_cjk) {
                    structured_lines.push(c);
                }
            }
            continue;
        }
        if t.starts_with('◇') {
            continue;
        }
        if (t.contains('「') && t.contains('」')) || (t.contains('“') && t.contains('”')) {
            plain_dialogue_lines += 1;
        }
    }

    if structured_lines.len() >= 15 {
        for line in structured_lines {
            counter.push_line(&line);
        }
        return true;
    }

    // Only accept unstructured .txt if it lives inside an explicit script/text/patch directory
    // AND has high density of quoted VN dialogue lines (>= 25).
    let in_script_dir = path.components().any(|c| {
        c.as_os_str().to_str().is_some_and(|s| {
            let l = s.to_ascii_lowercase();
            matches!(
                l.as_str(),
                "script" | "scripts" | "scenario" | "text" | "texts" | "chs" | "cn" | "patch"
            )
        })
    });

    if in_script_dir && plain_dialogue_lines >= 25 {
        for raw in text.lines() {
            let t = raw.trim();
            if t.is_empty() || t.starts_with(';') || t.starts_with("//") {
                continue;
            }
            let c = clean_dialogue_line(t);
            if c.chars().any(is_cjk) {
                counter.push_line(&c);
            }
        }
        return true;
    }

    false
}
