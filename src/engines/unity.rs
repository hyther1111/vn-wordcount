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
use flate2::read::{DeflateDecoder, ZlibDecoder};
use sha1::{Digest, Sha1};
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

        // 4. Check `UnityFS` bundles (including streaming Addressables under `StreamingAssets`),
        //    PS Vita `archive.psarc` containers, and `SerializedFile` `.assets` for unencrypted
        //    story `TextAsset` (`classID = 49`)
        if counter.total_chars_no_punct == 0 {
            let mut asset_candidates = Vec::new();
            let top_psarc = game_dir.join("archive.psarc");
            if top_psarc.is_file() {
                asset_candidates.push(top_psarc);
            } else if let Some(parent) = data_dir.parent() {
                let sibling = parent.join("archive.psarc");
                if sibling.is_file() {
                    asset_candidates.push(sibling);
                }
            }
            for name in &["resources.assets", "data.unity3d"] {
                let p = data_dir.join(name);
                if p.is_file() {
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
            let mut seen = HashSet::new();
            let mut avg_counters = BTreeMap::new();
            let mut avg_files = 0;
            let mut avg_notes = Vec::new();
            for p in &asset_candidates {
                let text_assets = if p.extension().is_some_and(|ext| ext == "psarc") {
                    extract_text_assets_from_psarc_file(p)
                } else if is_unityfs_file(p) {
                    extract_text_assets_from_unityfs_file(p)
                } else {
                    extract_text_assets_from_serialized_file_streaming(p)
                };
                let mut valid_assets = 0usize;
                let mut localized = 0;
                for (asset_name, content) in text_assets {
                    // Bundles can repeat a serialized asset. Keep different translations
                    // with the same name and intentional repetitions within a script.
                    if !seen.insert((asset_name.clone(), Sha1::digest(content.as_bytes()))) {
                        continue;
                    }
                    if ingest_avg_scenario(&content, &mut avg_counters) {
                        localized += 1;
                        continue;
                    }
                    if let Some(sheet_lines) = extract_unity_sheet_json_dialogue(&content) {
                        if !sheet_lines.is_empty() {
                            for line in sheet_lines {
                                counter.push_line(&line);
                            }
                            valid_assets += 1;
                            files_scanned += 1;
                            continue;
                        }
                    }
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
                let rel = p.strip_prefix(game_dir).unwrap_or(p).display();
                if localized > 0 {
                    avg_files += localized;
                    avg_notes.push(format!("{rel}: {localized} localized AVG TextAsset entries"));
                }
                if valid_assets > 0 {
                    notes.push(format!("{rel}: {valid_assets} story TextAsset entries"));
                }
            }
            // The structured scenario supersedes heuristic hits from UI and lookup tables.
            if avg_files > 0 {
                return Ok(build_multilingual_unity_result(
                    game_dir, avg_files, 0, avg_counters, opts, &mut avg_notes,
                ));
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
    if crate::engines::psvita::is_psvita_app_dir(game_dir)
        && crate::engines::psvita::is_psvita_unity_layout(game_dir)
    {
        return Some(game_dir.join("Media"));
    }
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

/// AVG/AVG2 stores parallel Japanese, Simplified and Traditional Chinese
/// versions of each message in one row. Choices contain one such row per option.
/// Require both the script header and a localized message, since ※ may
/// just be punctuation in ordinary TextAssets.
fn ingest_avg_scenario(
    content: &str,
    counters: &mut BTreeMap<String, TextCounter>,
) -> bool {
    let mut lines = content.trim_start_matches('\u{feff}').trim_start().lines();
    let header = lines.next().unwrap_or_default();
    if !header.starts_with(r"@@@AVG\") && !header.starts_with(r"@@@AVG2\") {
        return false;
    }
    let mut added = false;
    let mut message = |row: &str| {
        let mut cells = row.split('※');
        let (Some(ja), Some(sc), Some(tc), None) =
            (cells.next(), cells.next(), cells.next(), cells.next())
        else {
            return;
        };
        for (lang, cell) in [("ja", ja), ("zh_cn", sc), ("zh_tw", tc)] {
            let cleaned = clean_unity_text_line(cell);
            if !cleaned.is_empty() {
                added |= counters.entry(lang.to_owned()).or_default().push_line(&cleaned);
            }
        }
    };
    for line in lines.map(str::trim) {
        if let Some(choices) = line.strip_prefix("^select,") {
            choices.split(',').for_each(&mut message);
        } else if !line.starts_with(['/', '@', '\\', '^', '％', '【']) {
            message(line);
        }
    }
    added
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

// ---------------------------------------------------------------------------
// Unity Tabular Scenario Sheet JSON (`{"Sheets": [{"Data": [[cmd, ...]]}]}`)
// ---------------------------------------------------------------------------

/// Extract dialogue and choice lines from Unity Excel-to-JSON scenario sheet `TextAsset`s
/// (`{"Sheets": [{"Name": ..., "Data": [[command, ...], ...]}]}`).
///
/// Returns `Some(lines)` when the JSON matches the `Sheets`/`Data` tabular schema (even if
/// a non-dialogue config sheet produces zero dialogue lines, preventing config tables from
/// falling through to generic heuristics); returns `None` for unrelated JSON.
pub fn extract_unity_sheet_json_dialogue(content: &str) -> Option<Vec<String>> {
    let trimmed = content.trim_start();
    if !trimmed.starts_with('{') || !trimmed.contains("\"Sheets\"") {
        return None;
    }
    let root: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let sheets = root.get("Sheets")?.as_array()?;
    let mut out = Vec::new();

    for sheet in sheets {
        let Some(rows) = sheet.get("Data").and_then(|v| v.as_array()) else {
            continue;
        };
        let is_scenario_sheet = rows.iter().any(|r| {
            r.as_array()
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .is_some_and(|cmd| {
                    matches!(
                        cmd,
                        "Conversation"
                            | "Talk"
                            | "Message"
                            | "Narration"
                            | "Selection"
                            | "LimitedSelection"
                            | "Choice"
                    )
                })
        });
        if !is_scenario_sheet {
            continue;
        }

        let mut sheet_lines = Vec::new();
        let mut total_conv_rows = 0usize;
        let mut debug_label_rows = 0usize;

        for row in rows {
            let Some(cols) = row.as_array() else {
                continue;
            };
            let Some(cmd) = cols.first().and_then(|v| v.as_str()) else {
                continue;
            };
            match cmd {
                "Conversation" | "Talk" | "Message" | "Narration" => {
                    let raw_text = cols
                        .get(6)
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| {
                            cols.iter()
                                .skip(1)
                                .rev()
                                .filter_map(|v| v.as_str())
                                .find(|s| {
                                    let t = s.trim();
                                    !t.is_empty() && t.chars().any(is_cjk)
                                })
                        });
                    if let Some(raw) = raw_text {
                        let cleaned = clean_unity_text_line(raw);
                        if !cleaned.is_empty() {
                            total_conv_rows += 1;
                            if is_debug_or_pose_test_label(&cleaned) {
                                debug_label_rows += 1;
                            } else {
                                sheet_lines.push(cleaned);
                            }
                        }
                    }
                }
                "Selection" | "LimitedSelection" | "Choice" => {
                    for ci in [1usize, 2usize] {
                        if let Some(raw) = cols.get(ci).and_then(|v| v.as_str()) {
                            let cleaned = clean_unity_text_line(raw);
                            if !cleaned.is_empty() && !is_debug_or_pose_test_label(&cleaned) {
                                sheet_lines.push(cleaned);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Skip developer QA/pose-test sheets where the majority of rows are underscore-joined labels
        if total_conv_rows > 0 && debug_label_rows * 2 >= total_conv_rows {
            continue;
        }
        out.extend(sheet_lines);
    }

    Some(out)
}

fn is_debug_or_pose_test_label(s: &str) -> bool {
    if !s.contains('_') {
        return false;
    }
    let has_sentence_punct = s.chars().any(|c| {
        matches!(
            c,
            '。' | '、' | '，' | '！' | '？' | '…' | '「' | '」' | '『' | '』' | '（' | '）'
        )
    });
    !has_sentence_punct && s.chars().any(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Pure-Rust Streaming Sony PSARC (`PSAR`) + Streaming SerializedFile Reader
// ---------------------------------------------------------------------------

struct PsarcEntryMeta {
    block_idx: usize,
    uncomp_size: u64,
    offset: u64,
}

struct PsarcEntryStream<'a, R: Read + Seek> {
    reader: &'a mut R,
    block_size: u64,
    uncomp_size: u64,
    block_offsets: Vec<(u64, u32)>,
    cache_block: Option<(usize, Vec<u8>)>,
}

impl<'a, R: Read + Seek> PsarcEntryStream<'a, R> {
    fn new(
        reader: &'a mut R,
        block_size: u64,
        meta: &PsarcEntryMeta,
        zsizes: &[u32],
    ) -> Option<Self> {
        let nblocks = if meta.uncomp_size == 0 {
            0
        } else {
            meta.uncomp_size.div_ceil(block_size) as usize
        };
        if meta.block_idx.checked_add(nblocks)? > zsizes.len() {
            return None;
        }
        let mut block_offsets = Vec::with_capacity(nblocks);
        let mut cur = meta.offset;
        for &zs in &zsizes[meta.block_idx..meta.block_idx + nblocks] {
            block_offsets.push((cur, zs));
            cur = cur.checked_add(if zs == 0 { block_size } else { zs as u64 })?;
        }
        Some(Self {
            reader,
            block_size,
            uncomp_size: meta.uncomp_size,
            block_offsets,
            cache_block: None,
        })
    }

    fn get_block(&mut self, bi: usize) -> Option<&[u8]> {
        if self.cache_block.as_ref().is_some_and(|(idx, _)| *idx == bi) {
            return self.cache_block.as_ref().map(|(_, data)| data.as_slice());
        }
        let &(off, zs) = self.block_offsets.get(bi)?;
        let chunk_uncomp = self
            .block_size
            .min(self.uncomp_size.saturating_sub((bi as u64) * self.block_size))
            as usize;
        self.reader.seek(SeekFrom::Start(off)).ok()?;

        let data = if zs == 0 {
            let mut buf = vec![0u8; chunk_uncomp];
            self.reader.read_exact(&mut buf).ok()?;
            buf
        } else {
            let mut raw = vec![0u8; zs as usize];
            self.reader.read_exact(&mut raw).ok()?;
            if (zs as usize) == chunk_uncomp {
                if looks_like_zlib(&raw) {
                    decompress_zlib_exact(&raw, chunk_uncomp).unwrap_or(raw)
                } else {
                    raw
                }
            } else if looks_like_zlib(&raw) {
                decompress_zlib_exact(&raw, chunk_uncomp)?
            } else {
                let mut dec = Vec::with_capacity(chunk_uncomp);
                let mut d = DeflateDecoder::new(&raw[..]).take(chunk_uncomp as u64 + 1);
                d.read_to_end(&mut dec).ok()?;
                dec
            }
        };

        self.cache_block = Some((bi, data));
        self.cache_block.as_ref().map(|(_, d)| d.as_slice())
    }

    fn read_at(&mut self, pos: u64, len: usize) -> Option<Vec<u8>> {
        if pos >= self.uncomp_size || len == 0 {
            return Some(Vec::new());
        }
        let end = pos.saturating_add(len as u64).min(self.uncomp_size);
        let total = (end - pos) as usize;
        let mut out = Vec::with_capacity(total);
        let mut cur = pos;
        while cur < end {
            let bi = (cur / self.block_size) as usize;
            let bo = (cur % self.block_size) as usize;
            let blk = self.get_block(bi)?;
            if bo >= blk.len() {
                return None;
            }
            let take = ((end - cur) as usize).min(blk.len() - bo);
            out.extend_from_slice(&blk[bo..bo + take]);
            cur += take as u64;
        }
        Some(out)
    }
}

fn looks_like_zlib(raw: &[u8]) -> bool {
    raw.len() >= 2 && raw[0] == 0x78 && matches!(raw[1], 0x01 | 0x5E | 0x9C | 0xDA)
}

fn decompress_zlib_exact(raw: &[u8], expected: usize) -> Option<Vec<u8>> {
    let mut dec = Vec::with_capacity(expected);
    let mut z = ZlibDecoder::new(raw).take(expected as u64 + 64);
    z.read_to_end(&mut dec).ok()?;
    Some(dec)
}

fn read_be_u40(slice: &[u8]) -> u64 {
    ((slice[0] as u64) << 32)
        | ((slice[1] as u64) << 24)
        | ((slice[2] as u64) << 16)
        | ((slice[3] as u64) << 8)
        | (slice[4] as u64)
}

/// Stream a Sony PSARC (`PSAR`) archive from disk via `File::seek` and extract Unity
/// `TextAsset` (`classID == 49`) entries from its internal `*.assets` / `mainData` files.
pub fn extract_text_assets_from_psarc_file(path: &Path) -> Vec<(String, String)> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    extract_text_assets_from_psarc_reader(&mut f)
}

/// Stream a Sony PSARC (`PSAR`) archive from any `Read + Seek` source and extract Unity
/// `TextAsset` (`classID == 49`) entries from its internal `*.assets` / `mainData` files.
pub fn extract_text_assets_from_psarc_reader<R: Read + Seek>(
    reader: &mut R,
) -> Vec<(String, String)> {
    if reader.seek(SeekFrom::Start(0)).is_err() {
        return Vec::new();
    }
    let mut hdr = [0u8; 32];
    if reader.read_exact(&mut hdr).is_err() || &hdr[0..4] != b"PSAR" {
        return Vec::new();
    }
    let comp = &hdr[8..12];
    if comp != b"zlib" {
        return Vec::new();
    }
    let toc_len = u32::from_be_bytes(hdr[12..16].try_into().unwrap()) as usize;
    let entry_size = u32::from_be_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let num_files = u32::from_be_bytes(hdr[20..24].try_into().unwrap()) as usize;
    let block_size = u32::from_be_bytes(hdr[24..28].try_into().unwrap()) as u64;

    if entry_size < 30
        || num_files < 2
        || num_files > 200_000
        || block_size == 0
        || block_size > 16 * 1024 * 1024
        || toc_len < 32 + num_files * entry_size
        || toc_len > 64 * 1024 * 1024
    {
        return Vec::new();
    }

    let mut toc_buf = vec![0u8; toc_len - 32];
    if reader.read_exact(&mut toc_buf).is_err() {
        return Vec::new();
    }

    let mut entries = Vec::with_capacity(num_files);
    for i in 0..num_files {
        let base = i * entry_size;
        let block_idx = u32::from_be_bytes(toc_buf[base + 16..base + 20].try_into().unwrap()) as usize;
        let uncomp_size = read_be_u40(&toc_buf[base + 20..base + 25]);
        let offset = read_be_u40(&toc_buf[base + 25..base + 30]);
        entries.push(PsarcEntryMeta {
            block_idx,
            uncomp_size,
            offset,
        });
    }

    let zsize_width = if block_size <= 65_536 {
        2usize
    } else if block_size <= 16_777_216 {
        3usize
    } else {
        4usize
    };
    let ztable_raw = &toc_buf[num_files * entry_size..];
    let zcount = ztable_raw.len() / zsize_width;
    let mut zsizes = Vec::with_capacity(zcount);
    for i in 0..zcount {
        let s = &ztable_raw[i * zsize_width..(i + 1) * zsize_width];
        let v = match zsize_width {
            2 => u16::from_be_bytes([s[0], s[1]]) as u32,
            3 => ((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32),
            _ => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
        };
        zsizes.push(v);
    }

    // Entry 0 is the newline-delimited manifest mapping entries 1..num_files -> paths
    let manifest_bytes = {
        let Some(mut stream0) = PsarcEntryStream::new(reader, block_size, &entries[0], &zsizes)
        else {
            return Vec::new();
        };
        let manifest_len = entries[0].uncomp_size.min(8 * 1024 * 1024) as usize;
        match stream0.read_at(0, manifest_len) {
            Some(b) => b,
            None => return Vec::new(),
        }
    };
    let manifest = String::from_utf8_lossy(&manifest_bytes);

    let mut out = Vec::new();
    for (idx_minus_one, raw_name) in manifest.lines().enumerate() {
        let entry_idx = idx_minus_one + 1;
        if entry_idx >= entries.len() {
            break;
        }
        let lower = raw_name.trim().to_ascii_lowercase();
        if lower.ends_with(".resource")
            || lower.ends_with(".ress")
            || lower.contains("unity default resources")
            || lower.contains("unity_builtin_extra")
        {
            continue;
        }
        if !(lower.ends_with(".assets") || lower.ends_with("/maindata") || lower == "maindata") {
            continue;
        }
        let Some(mut stream) =
            PsarcEntryStream::new(reader, block_size, &entries[entry_idx], &zsizes)
        else {
            continue;
        };
        let total_size = stream.uncomp_size;
        out.extend(extract_text_assets_from_serialized_source(
            total_size,
            |pos, len| stream.read_at(pos, len),
        ));
    }

    out
}

fn extract_text_assets_from_serialized_file_streaming(path: &Path) -> Vec<(String, String)> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let Ok(total_size) = f.metadata().map(|m| m.len()) else {
        return Vec::new();
    };
    extract_text_assets_from_serialized_source(total_size, |pos, len| {
        if pos >= total_size || len == 0 {
            return Some(Vec::new());
        }
        let to_read = (len as u64).min(total_size - pos) as usize;
        f.seek(SeekFrom::Start(pos)).ok()?;
        let mut buf = vec![0u8; to_read];
        f.read_exact(&mut buf).ok()?;
        Some(buf)
    })
}

/// Streaming Unity `SerializedFile` (v15..v22+) `TextAsset` (`classID == 49`) extractor.
/// Reads ONLY the small metadata header and the byte slices of `classID == 49` objects.
fn extract_text_assets_from_serialized_source<F>(
    total_size: u64,
    mut read_at: F,
) -> Vec<(String, String)>
where
    F: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    if total_size < 48 {
        return Vec::new();
    }
    let Some(hdr) = read_at(0, 48) else {
        return Vec::new();
    };
    if hdr.len() < 24 {
        return Vec::new();
    }
    let meta_size_32 = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) as u64;
    let file_size_32 = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as u64;
    let version = u32::from_be_bytes(hdr[8..12].try_into().unwrap());
    let data_offset_32 = u32::from_be_bytes(hdr[12..16].try_into().unwrap()) as u64;

    let (big_endian, mut pos, data_base, meta_read_len) = if (15..=21).contains(&version) {
        if file_size_32 == 0
            || file_size_32 > total_size
            || data_offset_32 > total_size
            || meta_size_32 == 0
            || meta_size_32 > 32 * 1024 * 1024
        {
            return Vec::new();
        }
        (
            hdr[16] != 0,
            20usize,
            data_offset_32,
            (meta_size_32 as usize).saturating_add(48),
        )
    } else if version >= 22 && hdr.len() >= 48 {
        let meta_size_22 = u32::from_be_bytes(hdr[20..24].try_into().unwrap()) as u64;
        let data_off_64 = u64::from_be_bytes(hdr[32..40].try_into().unwrap());
        if data_off_64 >= total_size || meta_size_22 == 0 || meta_size_22 > 32 * 1024 * 1024 {
            return Vec::new();
        }
        (
            hdr[16] != 0,
            48usize,
            data_off_64,
            (meta_size_22 as usize).saturating_add(64),
        )
    } else {
        return Vec::new();
    };

    let Some(meta) = read_at(0, meta_read_len) else {
        return Vec::new();
    };

    let read_u16 = |d: &[u8], p: &mut usize| -> Option<u16> {
        let b: [u8; 2] = d.get(*p..*p + 2)?.try_into().ok()?;
        *p += 2;
        Some(if big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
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
    let read_i32 = |d: &[u8], p: &mut usize| -> Option<i32> { read_u32(d, p).map(|v| v as i32) };
    let read_u64 = |d: &[u8], p: &mut usize| -> Option<u64> {
        let b: [u8; 8] = d.get(*p..*p + 8)?.try_into().ok()?;
        *p += 8;
        Some(if big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    };

    if read_cstr(&meta, &mut pos).is_none() || read_i32(&meta, &mut pos).is_none() {
        return Vec::new();
    }
    if pos >= meta.len() {
        return Vec::new();
    }
    let enable_type_tree = meta[pos] != 0;
    pos += 1;

    let Some(type_count) = read_u32(&meta, &mut pos) else {
        return Vec::new();
    };
    if type_count > 10_000 {
        return Vec::new();
    }

    let mut type_class_ids: Vec<i32> = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        let Some(class_id) = read_i32(&meta, &mut pos) else {
            return Vec::new();
        };
        if version >= 16 {
            pos += 1;
        }
        if version >= 17 {
            pos += 2;
        }
        if version >= 13 {
            let is_script =
                (version < 16 && class_id < 0) || (version >= 16 && class_id == 114);
            if is_script {
                pos += 16;
            }
            pos += 16;
        }
        if enable_type_tree {
            let Some(node_cnt) = read_u32(&meta, &mut pos) else {
                return Vec::new();
            };
            let Some(str_buf_sz) = read_u32(&meta, &mut pos) else {
                return Vec::new();
            };
            let node_sz = if version >= 19 { 32usize } else { 24usize };
            pos = pos
                .saturating_add((node_cnt as usize).saturating_mul(node_sz))
                .saturating_add(str_buf_sz as usize);
            if version >= 21 {
                let Some(dep_cnt) = read_u32(&meta, &mut pos) else {
                    return Vec::new();
                };
                pos = pos.saturating_add((dep_cnt as usize).saturating_mul(4));
            }
        }
        type_class_ids.push(class_id);
    }

    let Some(obj_count) = read_u32(&meta, &mut pos) else {
        return Vec::new();
    };
    if obj_count > 500_000 {
        return Vec::new();
    }

    let mut text_ranges: Vec<(u64, usize)> = Vec::new();
    for _ in 0..obj_count {
        pos = (pos + 3) & !3;
        if read_u64(&meta, &mut pos).is_none() {
            break;
        }
        let byte_start = if version >= 22 {
            let Some(v) = read_u64(&meta, &mut pos) else {
                break;
            };
            v
        } else {
            let Some(v) = read_u32(&meta, &mut pos) else {
                break;
            };
            v as u64
        };
        let Some(byte_size) = read_u32(&meta, &mut pos) else {
            break;
        };
        let Some(type_id) = read_i32(&meta, &mut pos) else {
            break;
        };
        let class_id = if version < 16 {
            let Some(cid) = read_u16(&meta, &mut pos) else {
                break;
            };
            pos += 2; // isDestroyed / scriptTypeIndex
            cid as i32
        } else {
            type_class_ids.get(type_id as usize).copied().unwrap_or(0)
        };
        if version == 15 {
            pos += 1; // stripped
        }

        if class_id == 49 && (12..=8 * 1024 * 1024).contains(&(byte_size as usize)) {
            let abs = data_base.saturating_add(byte_start);
            if abs.saturating_add(byte_size as u64) <= total_size {
                text_ranges.push((abs, byte_size as usize));
            }
        }
    }

    // Sort by offset so block-compressed archives (e.g. PSARC) read sequentially with maximal cache hits
    text_ranges.sort_unstable_by_key(|&(off, _)| off);

    let mut out = Vec::with_capacity(text_ranges.len());
    for (abs, sz) in text_ranges {
        if let Some(obj_buf) = read_at(abs, sz) {
            if let Some((name, script)) = parse_unity_text_asset(&obj_buf, big_endian) {
                out.push((name, script));
            }
        }
    }
    out
}
