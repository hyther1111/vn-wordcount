//! Pure-Rust RPG Maker MV / MZ in-memory scanner.
//!
//! Supports standard loose `data/` (MZ) and `www/data/` (MV) JSON directories as well as
//! NW.js `package.nw` / appended-ZIP bundles. Extracts ONLY dialogue event commands:
//! - `code == 401` (Show Text)
//! - `code == 405` (Scrolling Text)
//! - `code == 102` (Show Choices)
//! while strictly excluding plugin commands (`356`/`357`), script calls (`355`/`655`),
//! comments (`108`/`408`), and map/item/skill/actor/system metadata.

use crate::count::{clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, EncodingHint, TextCounter};
use crate::engines::nwjs::{read_zip_entry_bytes, read_zip_index, ZipEntry};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct RpgMakerScanner;

const MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;

impl EngineScanner for RpgMakerScanner {
    fn id(&self) -> &'static str {
        "rpgmaker"
    }

    fn display_name(&self) -> &'static str {
        "RPG Maker MV / MZ"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if find_loose_data_dir(game_dir).is_some() {
            return Some(EngineConfidence::Exact);
        }
        if find_zip_rpgm_bundle(game_dir).is_some() {
            return Some(EngineConfidence::Exact);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;

        if let Some((data_dir, variant)) = find_loose_data_dir(game_dir) {
            let rel_dir = data_dir
                .strip_prefix(game_dir)
                .unwrap_or(&data_dir)
                .to_string_lossy()
                .into_owned();
            let json_files = collect_loose_event_jsons(&data_dir);
            notes.push(format!(
                "Detected {variant} loose JSON layout ({rel_dir}/, {} event JSON files)",
                json_files.len()
            ));

            for path in &json_files {
                let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                if len == 0 || len > MAX_JSON_BYTES {
                    continue;
                }
                let Ok(bytes) = std::fs::read(path) else {
                    continue;
                };
                let text = decode_bytes(&bytes, EncodingHint::Auto);
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if parse_rpgmaker_event_json(name, &text, &mut counter) {
                    files_scanned += 1;
                }
            }
        } else if let Some((zip_path, zip_base, entries, variant)) = find_zip_rpgm_bundle(game_dir) {
            let rel = zip_path
                .strip_prefix(game_dir)
                .unwrap_or(&zip_path)
                .to_string_lossy()
                .into_owned();
            notes.push(format!(
                "Detected {variant} packaged NW.js archive ({rel}, {} event JSON entries)",
                entries.len()
            ));
            let mut f = File::open(&zip_path)?;
            for (fname, entry) in &entries {
                if let Ok(bytes) = read_zip_entry_bytes(&mut f, zip_base, entry) {
                    let text = decode_bytes(&bytes, EncodingHint::Auto);
                    if parse_rpgmaker_event_json(fname, &text, &mut counter) {
                        files_scanned += 1;
                    }
                }
            }
        } else {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes
                .push("RPG Maker MV/MZ layout not found or encrypted".into());
            return Ok(res);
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

fn find_loose_data_dir(game_dir: &Path) -> Option<(PathBuf, &'static str)> {
    let candidates = [
        (game_dir.join("www").join("data"), "RPG Maker MV"),
        (game_dir.join("data"), "RPG Maker MZ / MV"),
    ];
    for (dir, label) in candidates {
        let sys = dir.join("System.json");
        if sys.is_file() && is_valid_rpgm_system_json(&sys) {
            let exact_label = if label == "RPG Maker MV" {
                "RPG Maker MV"
            } else if game_dir.join("js").join("rmmz_core.js").is_file()
                || game_dir.join("effects").is_dir()
            {
                "RPG Maker MZ"
            } else {
                "RPG Maker MV/MZ"
            };
            return Some((dir, exact_label));
        }
    }
    None
}

fn is_valid_rpgm_system_json(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.len() < 32 || bytes.len() as u64 > MAX_JSON_BYTES {
        return false;
    }
    let text = decode_bytes(&bytes, EncodingHint::Auto);
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.contains_key("gameTitle")
        || (obj.contains_key("switches") && obj.contains_key("variables"))
        || (obj.contains_key("advanced") && obj.contains_key("terms"))
}

fn is_event_json_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "commonevents.json" || lower == "troops.json" {
        return true;
    }
    if lower.starts_with("map") && lower.ends_with(".json") && lower != "mapinfos.json" {
        let mid = &lower[3..lower.len() - 5];
        return !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn collect_loose_event_jsons(data_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(data_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if is_event_json_filename(name) {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

fn find_zip_rpgm_bundle(game_dir: &Path) -> Option<(PathBuf, u64, Vec<(String, ZipEntry)>, &'static str)> {
    let mut candidates = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.into_path();
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name == "package.nw"
            || (name.ends_with(".exe")
                && !name.starts_with("unins")
                && !name.starts_with("notification_helper"))
        {
            candidates.push(p);
        }
    }
    candidates.sort();

    for path in candidates {
        let Ok(mut f) = File::open(&path) else {
            continue;
        };
        let Ok(zip) = read_zip_index(&mut f) else {
            continue;
        };
        let mut has_mv = false;
        let mut has_mz = false;
        let mut event_map: BTreeMap<String, (String, ZipEntry)> = BTreeMap::new();

        for e in zip.entries {
            let norm = e
                .name
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_ascii_lowercase();
            if norm == "www/data/system.json" {
                has_mv = true;
            } else if norm == "data/system.json" {
                has_mz = true;
            }
            if let Some(fname) = norm
                .strip_prefix("www/data/")
                .or_else(|| norm.strip_prefix("data/"))
            {
                if !fname.contains('/') && is_event_json_filename(fname) {
                    event_map.insert(norm.clone(), (fname.to_owned(), e));
                }
            }
        }

        if (has_mv || has_mz) && !event_map.is_empty() {
            let variant = if has_mv {
                "RPG Maker MV"
            } else {
                "RPG Maker MZ"
            };
            let entries: Vec<(String, ZipEntry)> = event_map.into_values().collect();
            return Some((path, zip.zip_base, entries, variant));
        }
    }
    None
}

/// Parse an RPG Maker MV/MZ event JSON file (`CommonEvents.json`, `Map*.json`, or `Troops.json`)
/// and push cleaned `401`, `405`, and `102` dialogue lines into `counter`.
pub fn parse_rpgmaker_event_json(filename: &str, json_text: &str, counter: &mut TextCounter) -> bool {
    let Ok(root) = serde_json::from_str::<Value>(json_text) else {
        return false;
    };
    let lower = filename.to_ascii_lowercase();

    if lower == "commonevents.json" {
        let Some(arr) = root.as_array() else {
            return false;
        };
        for ev in arr {
            if let Some(list) = ev.get("list").and_then(|v| v.as_array()) {
                extract_command_list(list, counter);
            }
        }
        return true;
    }

    if lower == "troops.json" {
        let Some(arr) = root.as_array() else {
            return false;
        };
        for troop in arr {
            if let Some(pages) = troop.get("pages").and_then(|v| v.as_array()) {
                for page in pages {
                    if let Some(list) = page.get("list").and_then(|v| v.as_array()) {
                        extract_command_list(list, counter);
                    }
                }
            }
        }
        return true;
    }

    // Map*.json: { events: [ null, { pages: [ { list: [ ... ] } ] }, ... ] }
    if let Some(events) = root.get("events").and_then(|v| v.as_array()) {
        for ev in events {
            if let Some(pages) = ev.get("pages").and_then(|v| v.as_array()) {
                for page in pages {
                    if let Some(list) = page.get("list").and_then(|v| v.as_array()) {
                        extract_command_list(list, counter);
                    }
                }
            }
        }
        return true;
    }

    false
}

fn extract_command_list(list: &[Value], counter: &mut TextCounter) {
    let mut text_buf: Vec<String> = Vec::new();
    let mut scroll_buf: Vec<String> = Vec::new();

    let flush_buf = |buf: &mut Vec<String>, counter: &mut TextCounter| {
        if buf.is_empty() {
            return;
        }
        let joined = buf.join(" ");
        buf.clear();
        let cleaned = clean_rpgmaker_dialogue(&joined);
        if !cleaned.is_empty() {
            counter.push_line(&cleaned);
        }
    };

    for cmd in list {
        let Some(code) = cmd.get("code").and_then(|v| v.as_i64()) else {
            continue;
        };
        match code {
            // 401 = Show Text body line
            401 => {
                flush_buf(&mut scroll_buf, counter);
                if let Some(s) = cmd
                    .get("parameters")
                    .and_then(|p| p.get(0))
                    .and_then(|v| v.as_str())
                {
                    let stripped = strip_rpgmaker_escape_codes(s);
                    let trimmed = stripped.trim();
                    if !trimmed.is_empty() {
                        text_buf.push(trimmed.to_owned());
                    }
                }
            }
            // 405 = Scrolling Text body line
            405 => {
                flush_buf(&mut text_buf, counter);
                if let Some(s) = cmd
                    .get("parameters")
                    .and_then(|p| p.get(0))
                    .and_then(|v| v.as_str())
                {
                    let stripped = strip_rpgmaker_escape_codes(s);
                    let trimmed = stripped.trim();
                    if !trimmed.is_empty() {
                        scroll_buf.push(trimmed.to_owned());
                    }
                }
            }
            // 102 = Show Choices (parameters[0] is an array of choice strings)
            102 => {
                flush_buf(&mut text_buf, counter);
                flush_buf(&mut scroll_buf, counter);
                if let Some(choices) = cmd
                    .get("parameters")
                    .and_then(|p| p.get(0))
                    .and_then(|v| v.as_array())
                {
                    for ch in choices {
                        if let Some(s) = ch.as_str() {
                            let cleaned = clean_rpgmaker_dialogue(&strip_rpgmaker_escape_codes(s));
                            if !cleaned.is_empty() {
                                counter.push_line(&cleaned);
                            }
                        }
                    }
                }
            }
            // Any other command (101 Show Text header, 108/408 Comment, 355/655 Script, 356/357 Plugin)
            // terminates the current 401/405 message box and is otherwise ignored.
            _ => {
                flush_buf(&mut text_buf, counter);
                flush_buf(&mut scroll_buf, counter);
            }
        }
    }

    flush_buf(&mut text_buf, counter);
    flush_buf(&mut scroll_buf, counter);
}

/// Strip RPG Maker MV/MZ inline message escape codes such as `\C[10]`, `\SE[55]`, `\N[1]`,
/// `\V[1]`, `\I[32]`, `\PX[10]`, `\FS[24]`, `\!`, `\.`, `\|`, `\^`, `\{`, `\}`, `\>`, `\<`,
/// and custom plugin tags like `<name:...>` or `\msg[...]` while preserving dialogue text.
pub fn strip_rpgmaker_escape_codes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' || c == '¥' {
            if i + 1 >= chars.len() {
                break;
            }
            let next = chars[i + 1];
            // Single-character control escapes: \!, \., \|, \^, \{, \}, \>, \<, \$, \\, \G
            if matches!(
                next,
                '!' | '.' | '|' | '^' | '{' | '}' | '>' | '<' | '$' | '\\' | 'G' | 'g'
            ) {
                if next == '\\' {
                    out.push('\\');
                }
                i += 2;
                continue;
            }
            // Multi-letter parameterized escape: \C[10], \SE[55], \N[1], \V[42], \FS[28], \PX[100], etc.
            if next.is_ascii_alphabetic() {
                let mut j = i + 1;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                if j < chars.len() && (chars[j] == '[' || chars[j] == '<') {
                    let close = if chars[j] == '[' { ']' } else { '>' };
                    if let Some(rel_end) = chars[j + 1..].iter().position(|&ch| ch == close) {
                        i = j + 1 + rel_end + 1;
                        continue;
                    }
                }
                // Bare 1-2 letter escape without brackets like `\n` (newline)
                if j == i + 2 && matches!(next, 'n' | 'N' | 'r' | 't') {
                    out.push(' ');
                    i = j;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }

    out
}

fn clean_rpgmaker_dialogue(raw: &str) -> String {
    let cleaned = clean_dialogue_line(raw);
    if cleaned.is_empty() {
        return String::new();
    }
    // Filter obvious dev/debug text boxes (e.g. `变量42:现在的迷宫数量`, `⇒未设定错误`)
    if cleaned.starts_with("⇒")
        || cleaned.starts_with("变量")
        || cleaned.starts_with("変数")
        || cleaned.starts_with("テスト")
        || cleaned.starts_with("DEBUG")
    {
        return String::new();
    }
    if cleaned.chars().any(is_cjk) {
        if is_likely_dialogue(&cleaned) {
            cleaned
        } else {
            String::new()
        }
    } else if cleaned.split_whitespace().count() >= 2 && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}
