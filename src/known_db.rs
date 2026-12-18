//! Verified reference word-count database (`known_wordcounts.json`) fallback for
//! encrypted or unsupported visual novel installations.
//!
//! Stores strictly numeric statistics and metadata (no decryption keys, cracking
//! routines, or copyrighted script text). Embedded into the binary as a built-in
//! default and overridable via an adjacent `known_wordcounts.json` or `--known-db`.

use crate::count::DetectedLanguage;
use crate::{ScanError, ScanResult, ScanSource, ScanStatus};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Built-in default reference database embedded at compile time.
pub const EMBEDDED_KNOWN_DB_JSON: &str = include_str!("../data/known_wordcounts.json");

/// Expected `schema_version` of `known_wordcounts.json`.
pub const KNOWN_DB_SCHEMA_VERSION: u32 = 1;

/// Filename searched next to the running `vn-wordcount` executable for external overrides.
pub const EXTERNAL_KNOWN_DB_FILENAME: &str = "known_wordcounts.json";

/// Root object of `known_wordcounts.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownWordcountsDb {
    pub schema_version: u32,
    pub updated_at: String,
    pub games: BTreeMap<String, KnownGameEntry>,
}

/// Verified reference entry for a single VNDB title.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownGameEntry {
    pub title: String,
    pub engine: String,
    pub default_language: String,
    pub languages: BTreeMap<String, KnownLanguageCount>,
    #[serde(default)]
    pub note: String,
}

/// Verified numeric character & line statistics for a single language of a title.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownLanguageCount {
    pub total_chars: u64,
    pub chars_no_punct: u64,
    pub unique_chars: u64,
    pub lines: u64,
    pub unique_lines: u64,
}

/// Normalize a VNDB ID string (`"v16044"`, `"V16044"`, `"16044"`, `" v16044 "`) into
/// canonical lowercase `"v<digits>"` form. Returns `None` for invalid/empty inputs.
pub fn normalize_vndb_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: u64 = digits.parse().ok()?;
    if parsed == 0 {
        return None;
    }
    Some(format!("v{parsed}"))
}

impl KnownWordcountsDb {
    /// Parse and validate a `known_wordcounts.json` payload.
    pub fn from_json_str(json: &str) -> Result<Self, ScanError> {
        let db: Self = serde_json::from_str(json)
            .map_err(|e| ScanError::Parse(format!("invalid known_wordcounts.json: {e}")))?;
        if db.schema_version != KNOWN_DB_SCHEMA_VERSION {
            return Err(ScanError::Parse(format!(
                "unsupported known_wordcounts.json schema_version {} (expected {KNOWN_DB_SCHEMA_VERSION})",
                db.schema_version
            )));
        }
        Ok(db)
    }

    /// Load the built-in embedded database.
    pub fn embedded() -> Result<Self, ScanError> {
        Self::from_json_str(EMBEDDED_KNOWN_DB_JSON)
    }

    /// Load from an explicit `--known-db <PATH>`, else an external `known_wordcounts.json`
    /// located next to the running executable, else the compile-time embedded database.
    pub fn load(explicit_path: Option<&Path>) -> Result<Self, ScanError> {
        if let Some(path) = explicit_path {
            let text = std::fs::read_to_string(path)?;
            return Self::from_json_str(&text);
        }

        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let adjacent = dir.join(EXTERNAL_KNOWN_DB_FILENAME);
                if adjacent.is_file() {
                    if let Ok(text) = std::fs::read_to_string(&adjacent) {
                        if let Ok(db) = Self::from_json_str(&text) {
                            return Ok(db);
                        }
                    }
                }
            }
        }

        Self::embedded()
    }

    /// Look up a title by raw or normalized VNDB ID (`"v16044"` or `"16044"`).
    pub fn lookup(&self, vndb_id: &str) -> Option<(String, &KnownGameEntry)> {
        let norm = normalize_vndb_id(vndb_id)?;
        if let Some(entry) = self.games.get(&norm) {
            return Some((norm, entry));
        }
        // Fallback case-insensitive match if an external override JSON used uppercase keys.
        for (k, v) in &self.games {
            if normalize_vndb_id(k).as_deref() == Some(norm.as_str()) {
                return Some((norm, v));
            }
        }
        None
    }
}

/// Returns `true` if a local scan result did not yield usable dialogue counts and is
/// therefore eligible for a `known_wordcounts.json` fallback.
pub fn should_fallback_to_known_db(res: &ScanResult) -> bool {
    match res.status {
        ScanStatus::Supported | ScanStatus::PartialEncrypted => res.total_chars_no_punct == 0,
        ScanStatus::EncryptedUnsupported | ScanStatus::Unknown => true,
    }
}

fn lang_tag_to_detected(tag: &str) -> DetectedLanguage {
    let norm = tag.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match norm.as_str() {
        "ja" | "jp" | "jajp" | "japanese" => DetectedLanguage::Japanese,
        "zh" | "cn" | "zhcn" | "zhhans" | "zhtw" | "zhhant" | "chs" | "cht" | "chinese" => {
            DetectedLanguage::Chinese
        }
        "en" | "enus" | "engb" | "english" => DetectedLanguage::English,
        _ => DetectedLanguage::Unknown,
    }
}

fn is_chinese_tag(tag: &str) -> bool {
    lang_tag_to_detected(tag) == DetectedLanguage::Chinese
}

fn is_japanese_tag(tag: &str) -> bool {
    lang_tag_to_detected(tag) == DetectedLanguage::Japanese
}

fn lang_sort_rank(tag: &str) -> (u8, &str) {
    let norm = tag.trim().to_ascii_lowercase().replace(['-', '_'], "");
    let rank = match norm.as_str() {
        "ja" | "jp" => 0,
        "zhhans" | "zhcn" | "chs" => 1,
        "zhhant" | "zhtw" | "cht" => 2,
        "zh" | "cn" => 3,
        "en" => 4,
        _ => 5,
    };
    (rank, tag)
}

/// Populate `res` from a matched [`KnownGameEntry`] while preserving `game_dir`, `elapsed_ms`,
/// and any detected local engine metadata.
pub fn populate_scan_result_from_known_entry(
    res: &mut ScanResult,
    norm_vndb_id: &str,
    entry: &KnownGameEntry,
) {
    if entry.languages.is_empty() {
        return;
    }

    let primary_key: String = if entry.languages.contains_key(&entry.default_language) {
        entry.default_language.clone()
    } else if entry.languages.contains_key("ja") {
        "ja".to_owned()
    } else {
        entry
            .languages
            .iter()
            .max_by_key(|(_, c)| c.chars_no_punct)
            .map(|(k, _)| k.clone())
            .unwrap_or_default()
    };

    let Some(primary) = entry.languages.get(&primary_key) else {
        return;
    };

    let prev_status = res.status;

    if res.engine_id.is_empty() || res.engine_id == "unknown" || res.engine_id == "error" {
        res.engine_id = "known_db".to_owned();
    }
    if res.engine_name.is_empty()
        || res.engine_name.eq_ignore_ascii_case("unknown")
        || res.engine_name.eq_ignore_ascii_case("error")
    {
        res.engine_name = entry.engine.clone();
    }

    res.status = ScanStatus::Supported;
    res.source = ScanSource::KnownDb;
    res.total_chars_all = primary.total_chars;
    res.total_chars_no_punct = primary.chars_no_punct;
    res.unique_chars_no_punct = primary.unique_chars;
    res.line_count = primary.lines;
    res.unique_line_count = primary.unique_lines;
    res.samples.clear();

    // Populate JP / CN aggregate breakdown fields for schema v1 consumers.
    let jp_entry = entry
        .languages
        .iter()
        .find(|(k, _)| is_japanese_tag(k))
        .map(|(_, v)| v);
    if let Some(jp) = jp_entry {
        res.jp_chars_no_punct = jp.chars_no_punct;
        res.unique_jp_chars_no_punct = jp.unique_chars;
    } else {
        res.jp_chars_no_punct = 0;
        res.unique_jp_chars_no_punct = 0;
    }

    let cn_entry = if is_chinese_tag(&primary_key) {
        Some(primary)
    } else {
        entry
            .languages
            .get("zh-Hans")
            .or_else(|| entry.languages.get("zh-Hant"))
            .or_else(|| {
                entry
                    .languages
                    .iter()
                    .find(|(k, _)| is_chinese_tag(k))
                    .map(|(_, v)| v)
            })
    };
    if let Some(cn) = cn_entry {
        res.cn_chars_no_punct = cn.chars_no_punct;
        res.unique_cn_chars_no_punct = cn.unique_chars;
    } else {
        res.cn_chars_no_punct = 0;
        res.unique_cn_chars_no_punct = 0;
    }

    res.detected_language = if entry.languages.len() >= 2 {
        DetectedLanguage::Mixed
    } else {
        lang_tag_to_detected(&primary_key)
    };

    // Emit clear provenance note plus per-language breakdown lines compatible with
    // HyggerPresence's multi-language selector (`<lang> (primary): <chars> chars, <unique> unique, <lines> lines`).
    res.notes.push(format!(
        "Reference count from known_wordcounts.json ({norm_vndb_id}: {}): local scan returned {prev_status}",
        entry.title
    ));
    if !entry.note.trim().is_empty() {
        res.notes.push(entry.note.trim().to_owned());
    }

    let mut ordered_langs: Vec<(&String, &KnownLanguageCount)> = entry.languages.iter().collect();
    ordered_langs.sort_by(|(a, _), (b, _)| lang_sort_rank(a).cmp(&lang_sort_rank(b)));
    for (lang_key, stats) in ordered_langs {
        let primary_tag = if *lang_key == primary_key {
            " (primary)"
        } else {
            ""
        };
        res.notes.push(format!(
            "{lang_key}{primary_tag}: {} chars, {} unique, {} lines",
            stats.chars_no_punct, stats.unique_chars, stats.lines
        ));
    }
}

/// Apply `known_wordcounts.json` fallback to `res` ONLY when the local scan did not succeed
/// with meaningful dialogue AND `vndb_id` matches an entry in the database.
pub fn apply_known_db_fallback(
    res: &mut ScanResult,
    vndb_id: Option<&str>,
    known_db_path: Option<&Path>,
) -> Result<bool, ScanError> {
    let Some(raw_id) = vndb_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    if !should_fallback_to_known_db(res) {
        return Ok(false);
    }
    let Some(norm_id) = normalize_vndb_id(raw_id) else {
        return Ok(false);
    };
    let db = KnownWordcountsDb::load(known_db_path)?;
    let Some((matched_id, entry)) = db.lookup(&norm_id) else {
        return Ok(false);
    };
    populate_scan_result_from_known_entry(res, &matched_id, entry);
    Ok(true)
}
