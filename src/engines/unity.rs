//! Pure-Rust Unity (`*_Data` StreamingAssets scenarios, `.NET BinaryFormatter` NRBF, `UnityFS`
//! LZ4 bundles including streaming Addressables, `.pck.bytes` archives, multilingual CSV/TSV/JSON
//! scenarios, and `SerializedFile` `TextAsset` `classID = 49`) scanner.
//!
//! Verified against:
//! - `GEARS of DRAGOON 2` (`GoD_Data/StreamingAssets/scenario/*.bytes` NRBF serialized scenarios)
//! - `偽りのアリス -Retold Tale-` (`ItsualiRetold_Data/StreamingAssets/Database.pck.bytes` —
//!   IL2CPP AES-CBC encrypted `.tsv` archives, accurately reported as `EncryptedUnsupported`)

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

pub struct UnityScanner;

const MAX_UNITY_FILE_BYTES: u64 = 64 * 1024 * 1024;
const NRBF_MAGIC: &[u8] = &[
    0x00, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

impl EngineScanner for UnityScanner {
    fn id(&self) -> &'static str {
        "unity"
    }

    fn display_name(&self) -> &'static str {
        "Unity"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if find_unity_data_dir(game_dir).is_some() {
            return Some(EngineConfidence::High);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let Some(data_dir) = find_unity_data_dir(game_dir) else {
            return Ok(ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        };

        let mut notes = Vec::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;

        let streaming = data_dir.join("StreamingAssets");

        // 1. Check `StreamingAssets/scenario/*.bytes` (NRBF BinaryFormatter serialized scenarios,
        //    e.g., `GEARS of DRAGOON 2`) or other `StreamingAssets` scenario folders.
        if streaming.is_dir() {
            let scenario_bytes = find_streaming_scenario_bytes(&streaming);
            if !scenario_bytes.is_empty() {
                let mut nrbf_files = 0usize;
                for p in &scenario_bytes {
                    if is_system_unity_scenario_name(p) {
                        continue;
                    }
                    let Ok(raw) = std::fs::read(p) else {
                        continue;
                    };
                    if raw.starts_with(NRBF_MAGIC) {
                        let lines = extract_nrbf_dialogue_lines(&raw);
                        if !lines.is_empty() {
                            for line in lines {
                                counter.push_line(&line);
                            }
                            nrbf_files += 1;
                            files_scanned += 1;
                        }
                    }
                }
                if nrbf_files > 0 {
                    notes.push(format!(
                        "Scanned {nrbf_files} Unity StreamingAssets NRBF scenario .bytes files"
                    ));
                }
            }

            // 2. Check unencrypted `.pck.bytes` scenario archives under `StreamingAssets`
            //    (e.g., plaintext VisualArts/Unity v1 `.pck.bytes` containing `.tsv`/`.csv`/`.txt`)
            if counter.total_chars_no_punct == 0 {
                if let Some(pck_res) = scan_streaming_pck_archives(game_dir, &streaming, opts) {
                    return Ok(pck_res);
                }
            }

            // 3. Check loose plaintext scenario files under `StreamingAssets` (`.txt`/`.tsv`/`.csv`/`.ks`/`.scn`/`.json`)
            if counter.total_chars_no_punct == 0 {
                let loose_files = find_streaming_plaintext_scenarios(&streaming);
                let mut lang_counters: BTreeMap<String, TextCounter> = BTreeMap::new();
                let mut multi_files = 0usize;
                for p in &loose_files {
                    let Ok(raw) = std::fs::read(p) else {
                        continue;
                    };
                    let text = decode_bytes(&raw, EncodingHint::Auto);
                    let ext = p
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if matches!(ext.as_str(), "csv" | "tsv") {
                        let sep = if ext == "tsv" { '\t' } else { ',' };
                        if ingest_multilingual_delimited(&text, sep, &mut lang_counters) {
                            multi_files += 1;
                            continue;
                        }
                    }
                    let mut file_hits = 0usize;
                    if ext == "json" {
                        for line in extract_json_dialogue_lines(&text) {
                            counter.push_line(&line);
                            file_hits += 1;
                        }
                    } else {
                        for raw_line in text.lines() {
                            let cleaned = clean_unity_text_line(raw_line);
                            if !cleaned.is_empty() {
                                counter.push_line(&cleaned);
                                file_hits += 1;
                            }
                        }
                    }
                    if file_hits > 0 {
                        files_scanned += 1;
                    }
                }
                if !lang_counters.is_empty() && counter.total_chars_no_punct == 0 {
                    let mut extra_notes = vec![format!(
                        "Scanned {multi_files} Unity StreamingAssets multilingual table files"
                    )];
                    return Ok(build_multilingual_unity_result(
                        game_dir,
                        multi_files,
                        0,
                        lang_counters,
                        opts,
                        &mut extra_notes,
                    ));
                }
                if files_scanned > 0 {
                    notes.push(format!(
                        "Scanned {files_scanned} Unity StreamingAssets plaintext scenario files"
                    ));
                }
            }
        }

        // 4. Check `UnityFS` bundles (including streaming Addressables under `StreamingAssets`)
        //    and `SerializedFile` `.assets` for unencrypted story `TextAsset` (`classID = 49`)
        if counter.total_chars_no_punct == 0 {
            let mut asset_candidates = Vec::new();
            for name in &["resources.assets", "data.unity3d"] {
                let p = data_dir.join(name);
                if p.is_file()
                    && std::fs::metadata(&p)
                        .map(|m| m.len() <= MAX_UNITY_FILE_BYTES)
                        .unwrap_or(false)
                {
                    asset_candidates.push(p);
                }
            }
            if streaming.is_dir() {
                for entry in WalkDir::new(&streaming)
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
                        .is_some_and(|e| e.eq_ignore_ascii_case("bundle"))
                    {
                        asset_candidates.push(p.to_path_buf());
                    }
                }
            }
            asset_candidates.sort();
            for p in &asset_candidates {
                let text_assets = if is_unityfs_file(p) {
                    extract_text_assets_from_unityfs_file(p)
                } else {
                    let Ok(raw) = std::fs::read(p) else {
                        continue;
                    };
                    extract_text_assets_from_serialized_file(&raw)
                };
                let mut valid_assets = 0usize;
                for (asset_name, content) in text_assets {
                    if !is_story_text_asset(&asset_name, &content) {
                        continue;
                    }
                    let mut hits = 0usize;
                    for line in content.lines() {
                        let cleaned = clean_unity_text_line(line);
                        if !cleaned.is_empty() {
                            counter.push_line(&cleaned);
                            hits += 1;
                        }
                    }
                    if hits >= 3 {
                        valid_assets += 1;
                        files_scanned += 1;
                    }
                }
                if valid_assets > 0 {
                    let rel = p
                        .strip_prefix(game_dir)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .into_owned();
                    notes.push(format!("{rel}: {valid_assets} story TextAsset entries"));
                }
            }
        }

        // 5. If still zero, check for known encrypted Unity/IL2CPP formats so we report an accurate note
        if counter.total_chars_no_punct == 0 {
            let db_pck = streaming.join("Database.pck.bytes");
            let is_il2cpp = data_dir
                .join("il2cpp_data")
                .join("Metadata")
                .join("global-metadata.dat")
                .is_file();

            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            if let Some(summary) = describe_encrypted_database_pck(&db_pck) {
                res.files_encrypted_skipped = summary.entry_count;
                res.notes.push(summary.note);
            } else if is_il2cpp {
                res.notes.push(
                    "Unity IL2CPP game: no unencrypted story TextAsset or StreamingAssets scenarios found"
                        .into(),
                );
            } else {
                res.notes.push(
                    "Unity game detected, but no unencrypted story scenarios or TextAssets were found"
                        .into(),
                );
            }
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

fn find_unity_data_dir(game_dir: &Path) -> Option<PathBuf> {
    for entry in WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_dir() {
            continue;
        }
        let p = entry.path();
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.ends_with("_data")
            && (p.join("globalgamemanagers").is_file()
                || p.join("data.unity3d").is_file()
                || p.join("resources.assets").is_file()
                || p.join("level0").is_file())
        {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn find_streaming_scenario_bytes(streaming_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(streaming_dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext != "bytes" {
            continue;
        }
        let rel = p
            .strip_prefix(streaming_dir)
            .unwrap_or(p)
            .to_string_lossy()
            .to_ascii_lowercase();
        if rel.contains("scenario") || rel.contains("script") || rel.contains("story") {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn is_system_unity_scenario_name(path: &Path) -> bool {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    stem.starts_with('_')
        || stem.starts_with("old_")
        || stem.starts_with("test")
        || matches!(
            stem.as_str(),
            "cf-checker"
                | "carryover"
                | "carryselect"
                | "casualselect"
                | "chaptercall"
                | "difficulty"
                | "gameover"
                | "losesaver"
                | "medalbattle"
        )
}

fn find_streaming_plaintext_scenarios(streaming_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(streaming_dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let rel = p
            .strip_prefix(streaming_dir)
            .unwrap_or(p)
            .to_string_lossy()
            .to_ascii_lowercase();
        if !(rel.contains("scenario") || rel.contains("script") || rel.contains("story")) {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "txt" | "tsv" | "csv" | "ks" | "scn" | "json") {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

struct EncryptedPckSummary {
    entry_count: usize,
    note: String,
}

/// Parse a Unity/VisualArts v1 `.pck.bytes` archive table (`ver=1`, UTF-16LE names, `(offset, size)` entries).
pub fn parse_unity_pck_entries(bytes: &[u8]) -> Option<Vec<(String, &[u8])>> {
    if bytes.len() < 0x30 {
        return None;
    }
    let ver = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let cnt = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
    if ver != 1 || cnt == 0 || cnt > 20_000 {
        return None;
    }
    let p_str = 0x20usize.checked_add(cnt.checked_mul(4)?)?;
    if p_str >= bytes.len() {
        return None;
    }
    let mut name_lens = Vec::with_capacity(cnt);
    let mut total_name_bytes = 0usize;
    for i in 0..cnt {
        let len = u32::from_le_bytes(bytes[0x20 + i * 4..0x24 + i * 4].try_into().ok()?) as usize;
        if len > 1024 {
            return None;
        }
        name_lens.push(len);
        total_name_bytes = total_name_bytes.checked_add(len)?;
    }
    let p_tbl = p_str.checked_add(total_name_bytes)?;
    if p_tbl.checked_add(cnt.checked_mul(16)?)? > bytes.len() {
        return None;
    }

    let mut pos = p_str;
    let mut out = Vec::with_capacity(cnt);
    for (i, len) in name_lens.into_iter().enumerate() {
        let raw_name = &bytes[pos..pos + len];
        pos += len;
        let name = if len >= 2 && len % 2 == 0 && raw_name.iter().skip(1).step_by(2).any(|&b| b == 0)
        {
            encoding_rs::UTF_16LE.decode(raw_name).0.into_owned()
        } else {
            String::from_utf8_lossy(raw_name).into_owned()
        };
        let off = u64::from_le_bytes(bytes[p_tbl + i * 16..p_tbl + i * 16 + 8].try_into().ok()?)
            as usize;
        let sz =
            u64::from_le_bytes(bytes[p_tbl + i * 16 + 8..p_tbl + i * 16 + 16].try_into().ok()?)
                as usize;
        let end = off.checked_add(sz)?;
        if end > bytes.len() {
            return None;
        }
        out.push((name, &bytes[off..end]));
    }
    Some(out)
}

fn infer_pck_entry_lang(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("-ja-") || lower.ends_with("-ja.tsv") || lower.contains("_ja_") || lower.ends_with("_ja.tsv") {
        Some("ja")
    } else if lower.contains("-zh-cn-") || lower.ends_with("-zh-cn.tsv") || lower.contains("_zh_cn") {
        Some("zh_cn")
    } else if lower.contains("-zh-tw-") || lower.ends_with("-zh-tw.tsv") || lower.contains("_zh_tw") {
        Some("zh_tw")
    } else if lower.contains("-en-") || lower.ends_with("-en.tsv") || lower.contains("_en_") || lower.ends_with("_en.tsv") {
        Some("en")
    } else if lower.contains("-ko-") || lower.ends_with("-ko.tsv") {
        Some("ko")
    } else {
        None
    }
}

fn scan_streaming_pck_archives(
    game_dir: &Path,
    streaming_dir: &Path,
    opts: &ScanOptions,
) -> Option<ScanResult> {
    let mut lang_counters: BTreeMap<String, TextCounter> = BTreeMap::new();
    let mut scanned_entries = 0usize;
    let mut encrypted_entries = 0usize;
    let mut scanned_pcks = Vec::new();

    for entry in WalkDir::new(streaming_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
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
        if !name_lower.ends_with(".pck.bytes") {
            continue;
        }
        if name_lower.starts_with("bgm")
            || name_lower.starts_with("sound")
            || name_lower.starts_with("systemsound")
            || name_lower.starts_with('z')
        {
            continue;
        }
        let Ok(meta) = std::fs::metadata(p) else {
            continue;
        };
        if meta.len() > MAX_UNITY_FILE_BYTES {
            continue;
        }
        let Ok(raw) = std::fs::read(p) else {
            continue;
        };
        let Some(entries) = parse_unity_pck_entries(&raw) else {
            continue;
        };
        let mut pck_hits = 0usize;
        for (ename, payload) in entries {
            let lower = ename.to_ascii_lowercase();
            if !(lower.ends_with(".tsv") || lower.ends_with(".csv") || lower.ends_with(".txt")) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(payload) else {
                encrypted_entries += 1;
                continue;
            };
            let lang_key = infer_pck_entry_lang(&ename).unwrap_or("").to_owned();
            let c = lang_counters.entry(lang_key).or_default();
            let mut hits = 0usize;
            for line in text.lines() {
                if lower.ends_with(".tsv") {
                    for cell in line.split('\t') {
                        let cleaned = clean_unity_text_line(cell);
                        if !cleaned.is_empty() {
                            c.push_line(&cleaned);
                            hits += 1;
                        }
                    }
                } else {
                    let cleaned = clean_unity_text_line(line);
                    if !cleaned.is_empty() {
                        c.push_line(&cleaned);
                        hits += 1;
                    }
                }
            }
            if hits > 0 {
                scanned_entries += 1;
                pck_hits += 1;
            }
        }
        if pck_hits > 0 {
            scanned_pcks.push(format!("{name_lower} ({pck_hits} entries)"));
        }
    }

    lang_counters.retain(|_, c| c.total_chars_no_punct > 0);
    if lang_counters.is_empty() {
        return None;
    }

    let mut notes = vec![format!(
        "Scanned Unity StreamingAssets .pck.bytes: {}",
        scanned_pcks.join(", ")
    )];
    Some(build_multilingual_unity_result(
        game_dir,
        scanned_entries,
        encrypted_entries,
        lang_counters,
        opts,
        &mut notes,
    ))
}

fn describe_encrypted_database_pck(path: &Path) -> Option<EncryptedPckSummary> {
    if !path.is_file() {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let entries = parse_unity_pck_entries(&bytes)?;
    let sample_n = entries.len().min(16);
    let mod16_cnt = entries
        .iter()
        .take(sample_n)
        .filter(|(_, p)| !p.is_empty() && p.len() % 16 == 0 && std::str::from_utf8(p).is_err())
        .count();
    if mod16_cnt != sample_n {
        return None;
    }

    let mut lang_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (name, _) in &entries {
        if let Some(lang) = infer_pck_entry_lang(name) {
            *lang_counts.entry(lang).or_insert(0) += 1;
        }
    }
    let lang_detail = if lang_counts.is_empty() {
        String::new()
    } else {
        let parts: Vec<String> = lang_counts
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!(": {}", parts.join(", "))
    };
    Some(EncryptedPckSummary {
        entry_count: entries.len(),
        note: format!(
            "Unity IL2CPP game: StreamingAssets/Database.pck.bytes ({} entries{lang_detail}) scenario .tsv files are AES-CBC encrypted (key compiled into GameAssembly.dll)",
            entries.len()
        ),
    })
}

fn normalize_lang_header(raw: &str) -> Option<&'static str> {
    match raw.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "ja" | "jp" | "jpn" | "japanese" => Some("ja"),
        "zh" | "zh-cn" | "zh_cn" | "cn" | "chn" | "chs" | "schinese" | "chinese" => Some("zh_cn"),
        "zh-tw" | "zh_tw" | "cht" | "tchinese" => Some("zh_tw"),
        "en" | "eng" | "english" => Some("en"),
        "ko" | "kor" | "korean" => Some("ko"),
        _ => None,
    }
}

fn ingest_multilingual_delimited(
    text: &str,
    sep: char,
    counters: &mut BTreeMap<String, TextCounter>,
) -> bool {
    let mut lines = text.lines();
    let Some(header_line) = lines.next() else {
        return false;
    };
    let header_cols: Vec<&str> = header_line.split(sep).collect();
    let lang_cols: Vec<(usize, &'static str)> = header_cols
        .iter()
        .enumerate()
        .filter_map(|(i, h)| normalize_lang_header(h).map(|l| (i, l)))
        .collect();
    if lang_cols.len() < 2 {
        return false;
    }
    let mut added = false;
    for row in lines {
        let cols: Vec<&str> = row.split(sep).collect();
        for &(ci, lang) in &lang_cols {
            let Some(cell) = cols.get(ci) else {
                continue;
            };
            let cell = cell.trim().trim_matches('"');
            let cleaned = clean_unity_text_line(cell);
            if !cleaned.is_empty() {
                counters
                    .entry(lang.to_owned())
                    .or_default()
                    .push_line(&cleaned);
                added = true;
            }
        }
    }
    added
}

fn extract_json_dialogue_lines(text: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_json_strings(&val, &mut out);
    out
}

fn collect_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::String(s) => {
            let cleaned = clean_unity_text_line(s);
            if !cleaned.is_empty() {
                out.push(cleaned);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if kl.contains("id") || kl.contains("voice") || kl.contains("image") || kl.contains("path") {
                    continue;
                }
                collect_json_strings(v, out);
            }
        }
        _ => {}
    }
}

fn build_multilingual_unity_result(
    game_dir: &Path,
    files_scanned: usize,
    files_encrypted_skipped: usize,
    mut counters: BTreeMap<String, TextCounter>,
    opts: &ScanOptions,
    notes: &mut Vec<String>,
) -> ScanResult {
    let primary_key = if counters.contains_key("ja") {
        "ja".to_owned()
    } else if counters.contains_key("") {
        String::new()
    } else {
        counters
            .iter()
            .max_by_key(|(_, c)| c.line_count)
            .map(|(k, _)| k.clone())
            .unwrap_or_default()
    };
    let primary_counter = counters.remove(&primary_key).unwrap_or_default();
    let status = if files_encrypted_skipped > 0 {
        ScanStatus::PartialEncrypted
    } else {
        ScanStatus::Supported
    };
    let mut res = ScanResult::from_counter(
        game_dir,
        "unity",
        "Unity",
        status,
        files_scanned,
        files_encrypted_skipped,
        &primary_counter,
        opts,
        std::mem::take(notes),
    );
    if !counters.is_empty() || !primary_key.is_empty() {
        let mut jp = None;
        let mut cn = None;
        for (name, c) in std::iter::once((&primary_key, &primary_counter)).chain(&counters) {
            let lang = match name.as_str() {
                "ja" => DetectedLanguage::Japanese,
                "zh_cn" | "zh_tw" => DetectedLanguage::Chinese,
                "en" => DetectedLanguage::English,
                _ => c.detected_language(),
            };
            let label = if name.is_empty() { "base" } else { name.as_str() };
            let primary_tag = if *name == primary_key { " (primary)" } else { "" };
            res.notes.push(format!(
                "Unity {label}{primary_tag}: {} chars, {} unique, {} lines",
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
        if let Some((t, u)) = jp {
            res.jp_chars_no_punct = t;
            res.unique_jp_chars_no_punct = u;
        }
        if let Some((t, u)) = cn {
            res.cn_chars_no_punct = t;
            res.unique_cn_chars_no_punct = u;
        }
        if jp.is_some() && cn.is_some() {
            res.detected_language = DetectedLanguage::Mixed;
        }
    }
    res
}

/// Extract clean dialogue & narration lines from a `.NET BinaryFormatter` (NRBF) serialized scenario
/// `.bytes` file (walking `BinaryObjectString` `0x06` records with 7-bit varint UTF-8 lengths).
pub fn extract_nrbf_dialogue_lines(data: &[u8]) -> Vec<String> {
    if !data.starts_with(NRBF_MAGIC) {
        return Vec::new();
    }

    let mut raw_strings: Vec<String> = Vec::new();
    let mut i = NRBF_MAGIC.len();

    while i + 6 < data.len() {
        if data[i] == 0x06 {
            // In .NET NRBF `BinaryObjectString`, the 4-byte `objectId` is a small positive i32 (1..=500_000).
            let obj_id = i32::from_le_bytes(data[i + 1..i + 5].try_into().unwrap());
            if !(1..=500_000).contains(&obj_id) {
                i += 1;
                continue;
            }
            let mut p = i + 5; // skip record type (1) + i32 objectId (4)
            let mut len = 0usize;
            let mut shift = 0u32;
            let mut varint_ok = false;
            while p < data.len() && shift < 28 {
                let lb = data[p];
                p += 1;
                len |= ((lb & 0x7F) as usize) << shift;
                if (lb & 0x80) == 0 {
                    varint_ok = true;
                    break;
                }
                shift += 7;
            }

            if varint_ok && (2..=2048).contains(&len) && p + len <= data.len() {
                if let Ok(s) = std::str::from_utf8(&data[p..p + len]) {
                    if s.chars().any(is_cjk) && !s.contains('\u{FFFD}') {
                        raw_strings.push(s.to_owned());
                        i = p + len;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    // Pre-count frequency of each cleaned string inside this scenario file so we can drop
    // repeated unpunctuated metadata fields (e.g., quest/chapter titles like `ヴァネッサ派動向調査`
    // serialized onto every single command node in GoD2 NRBF graphs).
    let mut freq: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for s in &raw_strings {
        if s.contains('\t') || s.contains('\x0c') || s.contains('\x0b') {
            continue;
        }
        let cleaned = clean_unity_text_line(s);
        if !cleaned.is_empty() {
            *freq.entry(cleaned).or_insert(0) += 1;
        }
    }

    // Filter out NRBF tabular metadata strings (`\t`/`\x0c`), repeated character-name/role/quest
    // metadata labels, debug mode notices, and bare speaker names immediately next to quoted lines.
    let mut out = Vec::new();
    let mut seen_short_names: HashSet<String> = HashSet::new();

    for idx in 0..raw_strings.len() {
        let s = &raw_strings[idx];
        // Skip binary/tabular metadata blobs (e.g. `dd \t探索者 \t\x0c...`)
        if s.contains('\t') || s.contains('\x0c') || s.contains('\x0b') {
            continue;
        }
        let cleaned = clean_unity_text_line(s);
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.contains("デバッグモード") || cleaned.starts_with("CFリターン") {
            continue;
        }
        let char_cnt = cleaned.chars().count();
        let has_punct = cleaned.chars().any(|c| {
            matches!(
                c,
                '。' | '、' | '，' | '！' | '？' | '…' | '「' | '」' | '『' | '』' | '“' | '”'
                    | '—' | '―'
            )
        });

        // Skip unpunctuated metadata strings repeated >= 3 times within the same scenario file
        if !has_punct && freq.get(&cleaned).copied().unwrap_or(0) >= 3 {
            continue;
        }

        // In GoD2 NRBF scenarios, speaker names (e.g. `白艳`, `罗斯塔`, `探索者`) appear as short
        // unpunctuated strings right next to spoken dialogue lines; skip bare speaker tags!
        if !has_punct && char_cnt <= 8 {
            let next_is_quote = raw_strings.get(idx + 1).is_some_and(|n| {
                let t = n.trim_start();
                t.starts_with('“') || t.starts_with('「') || t.starts_with('『')
            });
            let prev_is_quote = idx > 0
                && raw_strings.get(idx - 1).is_some_and(|n| {
                    let t = n.trim_start();
                    t.starts_with('“') || t.starts_with('「') || t.starts_with('『')
                });
            if next_is_quote || prev_is_quote || !seen_short_names.insert(cleaned.clone()) {
                continue;
            }
            // Even on first occurrence, skip bare 1..=6 char unpunctuated labels (speaker/location headers)
            if char_cnt <= 6 {
                continue;
            }
        }

        out.push(cleaned);
    }

    out
}

fn clean_unity_text_line(raw: &str) -> String {
    // Strip Unity rich-text tags like `<color=#ffffff>`, `</color>`, `<b>`, `<i>`, `<size=24>`
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '<' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&ch| ch == '>') {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                let lower = inner.to_ascii_lowercase();
                if lower.starts_with("color")
                    || lower.starts_with("/color")
                    || lower.starts_with("size")
                    || lower.starts_with("/size")
                    || lower.starts_with("r=")
                    || lower.starts_with("ruby")
                    || matches!(
                        lower.as_str(),
                        "b" | "/b" | "i" | "/i" | "br" | "br/" | "/r" | "/ruby" | "/"
                    )
                {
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

// ---------------------------------------------------------------------------
// Pure-Rust UnityFS (LZ4) + Unity SerializedFile TextAsset (`classID == 49`) reader
// ---------------------------------------------------------------------------

/// Pure-Rust LZ4 block decompressor (used by Unity `UnityFS` bundle blocks & blocks-info).
pub fn decompress_lz4_block(src: &[u8], uncomp_len: usize) -> Option<Vec<u8>> {
    let mut dst = Vec::with_capacity(uncomp_len);
    let mut si = 0usize;

    while si < src.len() && dst.len() < uncomp_len {
        let tok = src[si];
        si += 1;

        let mut lit_len = (tok >> 4) as usize;
        if lit_len == 15 {
            loop {
                let b = *src.get(si)?;
                si += 1;
                lit_len = lit_len.checked_add(b as usize)?;
                if b != 255 {
                    break;
                }
            }
        }
        if si + lit_len > src.len() {
            return None;
        }
        dst.extend_from_slice(&src[si..si + lit_len]);
        si += lit_len;

        if si >= src.len() || dst.len() >= uncomp_len {
            break;
        }
        if si + 2 > src.len() {
            return None;
        }
        let offset = u16::from_le_bytes([src[si], src[si + 1]]) as usize;
        si += 2;
        if offset == 0 || offset > dst.len() {
            return None;
        }

        let mut match_len = ((tok & 0x0F) as usize) + 4;
        if (tok & 0x0F) == 15 {
            loop {
                let b = *src.get(si)?;
                si += 1;
                match_len = match_len.checked_add(b as usize)?;
                if b != 255 {
                    break;
                }
            }
        }

        for _ in 0..match_len {
            if dst.len() >= uncomp_len {
                break;
            }
            let b = dst[dst.len() - offset];
            dst.push(b);
        }
    }

    Some(dst)
}

fn read_be_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    let slice: [u8; 4] = data.get(*pos..*pos + 4)?.try_into().ok()?;
    *pos += 4;
    Some(u32::from_be_bytes(slice))
}

fn read_be_u64(data: &[u8], pos: &mut usize) -> Option<u64> {
    let slice: [u8; 8] = data.get(*pos..*pos + 8)?.try_into().ok()?;
    *pos += 8;
    Some(u64::from_be_bytes(slice))
}

fn read_cstr(data: &[u8], pos: &mut usize) -> Option<String> {
    let nul = memchr::memchr(0, data.get(*pos..)?)?;
    let s = String::from_utf8_lossy(&data[*pos..*pos + nul]).into_owned();
    *pos += nul + 1;
    Some(s)
}

fn is_unityfs_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && &magic == b"UnityFS\0"
}

/// Stream a `UnityFS` bundle from disk via `File::seek`, reading ONLY the LZ4 blocks needed
/// to decompress non-`.resS`/`.resource` `SerializedFile` nodes (safe even for multi-GB bundles).
pub fn extract_text_assets_from_unityfs_file(path: &Path) -> Vec<(String, String)> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return Vec::new();
    };
    if file_len < 64 {
        return Vec::new();
    }
    let head_len = file_len.min(512) as usize;
    let mut head = vec![0u8; head_len];
    if f.read_exact(&mut head).is_err() {
        return Vec::new();
    }
    let mut p = 0usize;
    let Some(sig) = read_cstr(&head, &mut p) else {
        return Vec::new();
    };
    if sig != "UnityFS" {
        return Vec::new();
    }
    let Some(ver) = read_be_u32(&head, &mut p) else {
        return Vec::new();
    };
    let _player = read_cstr(&head, &mut p);
    let _engine = read_cstr(&head, &mut p);
    let _total_size = read_be_u64(&head, &mut p);
    let Some(cbi) = read_be_u32(&head, &mut p) else {
        return Vec::new();
    };
    let Some(ubi) = read_be_u32(&head, &mut p) else {
        return Vec::new();
    };
    let Some(flags) = read_be_u32(&head, &mut p) else {
        return Vec::new();
    };
    if ver >= 7 {
        p = (p + 15) & !15;
    }

    let at_end = (flags & 0x80) != 0;
    let cbi_u64 = cbi as u64;
    let ubi = ubi as usize;
    if ubi > 32 * 1024 * 1024 || cbi_u64 > file_len {
        return Vec::new();
    }
    let bi_off = if at_end { file_len - cbi_u64 } else { p as u64 };
    if f.seek(SeekFrom::Start(bi_off)).is_err() {
        return Vec::new();
    }
    let mut bi_raw = vec![0u8; cbi as usize];
    if f.read_exact(&mut bi_raw).is_err() {
        return Vec::new();
    }
    let bi = match flags & 0x3F {
        0 => bi_raw,
        2 | 3 => match decompress_lz4_block(&bi_raw, ubi) {
            Some(v) => v,
            None => return Vec::new(),
        },
        _ => return Vec::new(),
    };

    if bi.len() < 20 {
        return Vec::new();
    }
    let mut bp = 16usize;
    let Some(blk_cnt) = read_be_u32(&bi, &mut bp) else {
        return Vec::new();
    };
    let mut data_pos = if at_end { p as u64 } else { (p as u64) + cbi_u64 };
    if (flags & 0x200) != 0 {
        data_pos = (data_pos + 15) & !15;
    }

    let mut blocks = Vec::with_capacity((blk_cnt as usize).min(200_000));
    let mut u_cursor = 0u64;
    let mut c_cursor = data_pos;
    for _ in 0..blk_cnt {
        let (Some(u_sz), Some(c_sz)) = (read_be_u32(&bi, &mut bp), read_be_u32(&bi, &mut bp))
        else {
            return Vec::new();
        };
        if bp + 2 > bi.len() {
            return Vec::new();
        }
        let b_flags = u16::from_be_bytes([bi[bp], bi[bp + 1]]);
        bp += 2;
        blocks.push((u_cursor, u_sz, c_cursor, c_sz, b_flags));
        u_cursor = u_cursor.saturating_add(u_sz as u64);
        c_cursor = c_cursor.saturating_add(c_sz as u64);
    }

    let Some(dir_cnt) = read_be_u32(&bi, &mut bp) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    const MAX_STREAM_NODE_BYTES: u64 = 64 * 1024 * 1024;
    for _ in 0..dir_cnt {
        let (Some(noff), Some(nsz), Some(_nfl), Some(nname)) = (
            read_be_u64(&bi, &mut bp),
            read_be_u64(&bi, &mut bp),
            read_be_u32(&bi, &mut bp),
            read_cstr(&bi, &mut bp),
        ) else {
            break;
        };
        if nname.ends_with(".resS") || nname.ends_with(".resource") || nsz == 0 || nsz > MAX_STREAM_NODE_BYTES {
            continue;
        }
        let nend = noff.saturating_add(nsz);
        let mut node_buf = Vec::with_capacity(nsz as usize);
        let mut ok = true;
        for &(b_uoff, b_usz, b_coff, b_csz, b_flags) in &blocks {
            let b_uend = b_uoff.saturating_add(b_usz as u64);
            if b_uend <= noff {
                continue;
            }
            if b_uoff >= nend {
                break;
            }
            if f.seek(SeekFrom::Start(b_coff)).is_err() {
                ok = false;
                break;
            }
            let mut raw_blk = vec![0u8; b_csz as usize];
            if f.read_exact(&mut raw_blk).is_err() {
                ok = false;
                break;
            }
            let dec = match b_flags & 0x3F {
                0 => raw_blk,
                2 | 3 => match decompress_lz4_block(&raw_blk, b_usz as usize) {
                    Some(v) => v,
                    None => {
                        ok = false;
                        break;
                    }
                },
                _ => {
                    ok = false;
                    break;
                }
            };
            let slice_start = noff.saturating_sub(b_uoff) as usize;
            let slice_end = (nend.min(b_uend) - b_uoff) as usize;
            if slice_start <= slice_end && slice_end <= dec.len() {
                node_buf.extend_from_slice(&dec[slice_start..slice_end]);
            }
        }
        if ok && node_buf.len() == nsz as usize {
            out.extend(extract_text_assets_from_serialized_file(&node_buf));
        }
    }

    out
}

/// Decompress a `UnityFS` bundle in RAM and extract any `TextAsset` (`classID == 49`) entries
/// from its internal `SerializedFile` nodes.
pub fn extract_text_assets_from_unityfs(data: &[u8]) -> Vec<(String, String)> {
    let mut p = 0usize;
    let Some(sig) = read_cstr(data, &mut p) else {
        return Vec::new();
    };
    if sig != "UnityFS" {
        return Vec::new();
    }
    let Some(ver) = read_be_u32(data, &mut p) else {
        return Vec::new();
    };
    let _player = read_cstr(data, &mut p);
    let _engine = read_cstr(data, &mut p);
    let _total_size = read_be_u64(data, &mut p);
    let Some(cbi) = read_be_u32(data, &mut p) else {
        return Vec::new();
    };
    let Some(ubi) = read_be_u32(data, &mut p) else {
        return Vec::new();
    };
    let Some(flags) = read_be_u32(data, &mut p) else {
        return Vec::new();
    };
    if ver >= 7 {
        p = (p + 15) & !15;
    }

    let at_end = (flags & 0x80) != 0;
    let cbi = cbi as usize;
    let ubi = ubi as usize;
    if ubi > 32 * 1024 * 1024 || cbi > data.len() {
        return Vec::new();
    }
    let bi_off = if at_end { data.len() - cbi } else { p };
    let bi_slice = match data.get(bi_off..bi_off + cbi) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let bi_comp = flags & 0x3F;
    let bi = match bi_comp {
        0 => bi_slice.to_vec(),
        2 | 3 => match decompress_lz4_block(bi_slice, ubi) {
            Some(v) => v,
            None => return Vec::new(),
        },
        _ => return Vec::new(),
    };

    if bi.len() < 20 {
        return Vec::new();
    }
    let mut bp = 16usize; // skip 16-byte hash
    let Some(blk_cnt) = read_be_u32(&bi, &mut bp) else {
        return Vec::new();
    };
    let mut data_pos = if at_end { p } else { p + cbi };
    if (flags & 0x200) != 0 {
        data_pos = (data_pos + 15) & !15;
    }

    let mut full = Vec::new();
    for _ in 0..blk_cnt {
        let (Some(u_sz), Some(c_sz)) = (read_be_u32(&bi, &mut bp), read_be_u32(&bi, &mut bp))
        else {
            return Vec::new();
        };
        if bp + 2 > bi.len() {
            return Vec::new();
        }
        let b_flags = u16::from_be_bytes([bi[bp], bi[bp + 1]]);
        bp += 2;
        let Some(chunk_raw) = data.get(data_pos..data_pos + c_sz as usize) else {
            return Vec::new();
        };
        data_pos += c_sz as usize;
        if full.len().saturating_add(u_sz as usize) > 128 * 1024 * 1024 {
            return Vec::new();
        }
        match b_flags & 0x3F {
            0 => full.extend_from_slice(chunk_raw),
            2 | 3 => {
                let Some(dec) = decompress_lz4_block(chunk_raw, u_sz as usize) else {
                    return Vec::new();
                };
                full.extend_from_slice(&dec);
            }
            _ => return Vec::new(),
        }
    }

    let Some(dir_cnt) = read_be_u32(&bi, &mut bp) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for _ in 0..dir_cnt {
        let (Some(noff), Some(nsz), Some(_nfl), Some(nname)) = (
            read_be_u64(&bi, &mut bp),
            read_be_u64(&bi, &mut bp),
            read_be_u32(&bi, &mut bp),
            read_cstr(&bi, &mut bp),
        ) else {
            break;
        };
        if nname.ends_with(".resS") || nname.ends_with(".resource") {
            continue;
        }
        let start = noff as usize;
        let end = start.saturating_add(nsz as usize);
        if end <= full.len() {
            out.extend(extract_text_assets_from_serialized_file(&full[start..end]));
        }
    }

    out
}

/// Lightweight pure-Rust Unity `SerializedFile` parser (v15..v22) extracting `TextAsset` (`classID = 49`).
pub fn extract_text_assets_from_serialized_file(data: &[u8]) -> Vec<(String, String)> {
    if data.len() < 24 {
        return Vec::new();
    }
    let meta_size = u32::from_be_bytes(data[0..4].try_into().unwrap()) as usize;
    let file_size = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
    let version = u32::from_be_bytes(data[8..12].try_into().unwrap());
    let data_offset = u32::from_be_bytes(data[12..16].try_into().unwrap()) as usize;

    // Support standard Unity 5 / 2017–2021 SerializedFile headers (v15..v21); v22 uses 64-bit header fields
    let (big_endian, mut pos, data_base) = if (15..=21).contains(&version) {
        if file_size == 0 || file_size > data.len() || data_offset > data.len() || meta_size == 0 {
            return Vec::new();
        }
        (data[16] != 0, 20usize, data_offset)
    } else if version >= 22 && data.len() >= 48 {
        let big_endian = data[16] != 0;
        let data_off_64 = u64::from_be_bytes(data[32..40].try_into().unwrap()) as usize;
        if data_off_64 >= data.len() {
            return Vec::new();
        }
        (big_endian, 48usize, data_off_64)
    } else {
        return Vec::new();
    };

    let read_u32 = |d: &[u8], p: &mut usize| -> Option<u32> {
        let b: [u8; 4] = d.get(*p..*p + 4)?.try_into().ok()?;
        *p += 4;
        Some(if big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let read_i32 = |d: &[u8], p: &mut usize| -> Option<i32> {
        read_u32(d, p).map(|v| v as i32)
    };
    let read_u64 = |d: &[u8], p: &mut usize| -> Option<u64> {
        let b: [u8; 8] = d.get(*p..*p + 8)?.try_into().ok()?;
        *p += 8;
        Some(if big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    };

    // Unity version string (NUL-terminated)
    let Some(_unity_ver) = read_cstr(data, &mut pos) else {
        return Vec::new();
    };
    let Some(_target_platform) = read_i32(data, &mut pos) else {
        return Vec::new();
    };
    if pos >= data.len() {
        return Vec::new();
    }
    let enable_type_tree = data[pos] != 0;
    pos += 1;

    let Some(type_count) = read_u32(data, &mut pos) else {
        return Vec::new();
    };
    if type_count > 10_000 {
        return Vec::new();
    }

    let mut type_class_ids: Vec<i32> = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        let Some(class_id) = read_i32(data, &mut pos) else {
            return Vec::new();
        };
        if version >= 16 {
            pos += 1; // isStrippedType
        }
        if version >= 17 {
            pos += 2; // scriptTypeIndex (i16)
        }
        if version >= 13 {
            let is_script = (version < 16 && class_id < 0)
                || (version >= 16 && class_id == 114);
            if is_script {
                pos += 16; // script_id hash
            }
            pos += 16; // old_type_hash
        }
        if enable_type_tree {
            let Some(node_cnt) = read_u32(data, &mut pos) else {
                return Vec::new();
            };
            let Some(str_buf_sz) = read_u32(data, &mut pos) else {
                return Vec::new();
            };
            let node_sz = if version >= 19 { 32usize } else { 24usize };
            pos = pos
                .saturating_add((node_cnt as usize).saturating_mul(node_sz))
                .saturating_add(str_buf_sz as usize);
            if version >= 21 {
                let Some(dep_cnt) = read_u32(data, &mut pos) else {
                    return Vec::new();
                };
                pos = pos.saturating_add((dep_cnt as usize).saturating_mul(4));
            }
        }
        type_class_ids.push(class_id);
    }

    let Some(obj_count) = read_u32(data, &mut pos) else {
        return Vec::new();
    };
    if obj_count > 500_000 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for _ in 0..obj_count {
        // Align to 4 bytes before pathID (v14+)
        pos = (pos + 3) & !3;
        let Some(_path_id) = read_u64(data, &mut pos) else {
            break;
        };
        let byte_start = if version >= 22 {
            let Some(v) = read_u64(data, &mut pos) else {
                break;
            };
            v as usize
        } else {
            let Some(v) = read_u32(data, &mut pos) else {
                break;
            };
            v as usize
        };
        let Some(byte_size) = read_u32(data, &mut pos) else {
            break;
        };
        let Some(type_id) = read_i32(data, &mut pos) else {
            break;
        };
        let class_id = if version < 16 {
            let Some(cid) = read_u32(data, &mut pos) else {
                break;
            };
            // Note: v15 has u16 classID + u16 isDestroyed, read above as 4 bytes
            (cid & 0xFFFF) as i32
        } else {
            type_class_ids.get(type_id as usize).copied().unwrap_or(0)
        };
        if version == 15 {
            pos += 1; // stripped
        }

        // `classID == 49` is Unity `TextAsset` (`string m_Name; string m_Script;`)
        if class_id == 49 && (byte_size as usize) >= 12 && (byte_size as usize) <= 8 * 1024 * 1024 {
            let abs = data_base.saturating_add(byte_start);
            if let Some(obj_slice) = data.get(abs..abs + byte_size as usize) {
                if let Some((name, script)) = parse_unity_text_asset(obj_slice, big_endian) {
                    out.push((name, script));
                }
            }
        }
    }

    out
}

fn parse_unity_text_asset(slice: &[u8], big_endian: bool) -> Option<(String, String)> {
    let read_len = |s: &[u8], off: usize| -> Option<usize> {
        let b: [u8; 4] = s.get(off..off + 4)?.try_into().ok()?;
        Some(if big_endian {
            u32::from_be_bytes(b) as usize
        } else {
            u32::from_le_bytes(b) as usize
        })
    };
    let name_len = read_len(slice, 0)?;
    if name_len > 256 || 4 + name_len > slice.len() {
        return None;
    }
    let name = std::str::from_utf8(&slice[4..4 + name_len]).ok()?.to_owned();
    let script_off = (4 + name_len + 3) & !3;
    let script_len = read_len(slice, script_off)?;
    if script_len < 4 || script_off + 4 + script_len > slice.len() {
        return None;
    }
    let script = std::str::from_utf8(&slice[script_off + 4..script_off + 4 + script_len])
        .ok()?
        .to_owned();
    Some((name, script))
}

fn is_story_text_asset(name: &str, content: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("shader")
        || lower.contains("font")
        || lower.contains("license")
        || lower.contains("readme")
        || lower.contains("config")
        || lower.contains("manifest")
        || lower.contains("credit")
        || lower.contains("atlas")
        || lower.contains("localization")
    {
        return false;
    }
    let trimmed = content.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('<') || trimmed.starts_with("Shader ") {
        return false;
    }
    // Must contain substantial CJK story text
    let cjk_cnt = content.chars().filter(|&c| is_cjk(c)).count();
    cjk_cnt >= 30
}
