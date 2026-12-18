//! Pure-Rust Electron `.asar` archive scanner (TyranoScript `.ks` and dialogue `.json`/`.txt`).
//!
//! Parses standard Electron `.asar` Chromium Pickle headers directly in memory with zero external
//! dependencies and reads only script byte slices.

use crate::count::{decode_bytes, EncodingHint, TextCounter};
use crate::engines::kirikiri::{is_system_script_name, parse_ks_script};
use crate::engines::plain_patch::{parse_json_script, parse_txt_script};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct AsarScanner;

#[derive(Debug, Clone)]
pub struct AsarEntry {
    pub path: String,
    pub offset: u64,
    pub size: u64,
    pub unpacked: bool,
}

#[derive(Debug, Clone)]
pub struct AsarArchive {
    pub data_base: u64,
    pub entries: Vec<AsarEntry>,
}

impl EngineScanner for AsarScanner {
    fn id(&self) -> &'static str {
        "electron_asar"
    }

    fn display_name(&self) -> &'static str {
        "Electron / ASAR"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let asars = find_asar_files(game_dir);
        if asars.is_empty() {
            return None;
        }
        for p in &asars {
            if is_valid_asar(p) {
                return Some(EngineConfidence::Exact);
            }
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let asars = find_asar_files(game_dir);
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut has_ks = false;

        // Electron runtime precedence: unpacked `resources/app/` overrides `resources/app.asar`.
        let mut loose_app_dirs: Vec<PathBuf> = Vec::new();
        for asar_path in &asars {
            if let Some(parent) = asar_path.parent() {
                let app_dir = parent.join("app");
                if app_dir.is_dir() && !loose_app_dirs.contains(&app_dir) {
                    loose_app_dirs.push(app_dir);
                }
            }
        }
        for app_dir in &loose_app_dirs {
            let mut ks_paths = Vec::new();
            for entry in WalkDir::new(app_dir)
                .max_depth(6)
                .into_iter()
                .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let rel = entry
                    .path()
                    .strip_prefix(app_dir)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                if is_candidate_asar_ks(&rel) {
                    ks_paths.push(entry.into_path());
                }
            }
            ks_paths.sort();
            if !ks_paths.is_empty() {
                has_ks = true;
                let mut ks_hits = 0usize;
                for p in ks_paths {
                    let Ok(bytes) = std::fs::read(&p) else {
                        continue;
                    };
                    let text = decode_bytes(&bytes, EncodingHint::Auto);
                    parse_ks_script(&text, &mut counter);
                    files_scanned += 1;
                    ks_hits += 1;
                }
                let rel_app = app_dir
                    .strip_prefix(game_dir)
                    .unwrap_or(app_dir)
                    .to_string_lossy()
                    .into_owned();
                notes.push(format!(
                    "{rel_app}: scanned {ks_hits} unpacked .ks scenario scripts (overrides app.asar)"
                ));
            }
        }

        let mut base_jp_counter = TextCounter::new();
        let used_loose_app = counter.total_chars_no_punct > 0;
        let target_counter = if used_loose_app {
            &mut base_jp_counter
        } else {
            &mut counter
        };

        for asar_path in &asars {
            let Ok(mut f) = File::open(asar_path) else {
                continue;
            };
            let archive = match read_asar_index(&mut f) {
                Ok(a) => a,
                Err(e) => {
                    if !used_loose_app {
                        if let Some(name) = asar_path.file_name().and_then(|s| s.to_str()) {
                            notes.push(format!("{name}: unreadable ASAR ({e})"));
                        }
                    }
                    continue;
                }
            };

            let rel_asar = asar_path
                .strip_prefix(game_dir)
                .unwrap_or(asar_path)
                .to_string_lossy()
                .into_owned();

            // Pass 1: Collect TyranoScript / KAG `.ks` scenario scripts inside the ASAR
            let mut ks_entries: Vec<&AsarEntry> = archive
                .entries
                .iter()
                .filter(|e| !e.unpacked && is_candidate_asar_ks(&e.path))
                .collect();
            ks_entries.sort_by(|a, b| a.path.cmp(&b.path));

            if !ks_entries.is_empty() {
                has_ks = true;
                let mut ks_hits = 0usize;
                for entry in ks_entries {
                    let Ok(bytes) = read_asar_entry_bytes(&mut f, &archive, entry) else {
                        continue;
                    };
                    let text = decode_bytes(&bytes, EncodingHint::Auto);
                    parse_ks_script(&text, target_counter);
                    if !used_loose_app {
                        files_scanned += 1;
                    }
                    ks_hits += 1;
                }
                if !used_loose_app {
                    notes.push(format!(
                        "{rel_asar}: scanned {ks_hits} .ks scenario scripts in memory"
                    ));
                }
                continue;
            }

            if used_loose_app {
                continue;
            }

            // Pass 2: If no `.ks` scripts exist, look for dialogue `.json` / `.txt` in scenario/data folders
            let mut doc_entries: Vec<&AsarEntry> = archive
                .entries
                .iter()
                .filter(|e| !e.unpacked && is_candidate_asar_dialogue_doc(&e.path, e.size))
                .collect();
            doc_entries.sort_by(|a, b| a.path.cmp(&b.path));

            let mut doc_hits = 0usize;
            for entry in doc_entries {
                let Ok(bytes) = read_asar_entry_bytes(&mut f, &archive, entry) else {
                    continue;
                };
                let text = decode_bytes(&bytes, EncodingHint::Auto);
                let lower = entry.path.to_ascii_lowercase();
                let before = target_counter.line_count;
                let matched = if lower.ends_with(".json") {
                    parse_json_script(&text, target_counter)
                } else {
                    parse_txt_script(Path::new(&entry.path), &text, target_counter)
                };
                if matched && target_counter.line_count > before {
                    files_scanned += 1;
                    doc_hits += 1;
                }
            }
            if doc_hits > 0 {
                notes.push(format!(
                    "{rel_asar}: scanned {doc_hits} dialogue .json/.txt files in memory"
                ));
            } else {
                notes.push(format!(
                    "{rel_asar}: {} archived files, no VN dialogue scripts (.ks/.json/.txt) found",
                    archive.entries.len()
                ));
            }
        }

        let display_name = if has_ks {
            "TyranoScript / Electron (ASAR)"
        } else {
            self.display_name()
        };

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else {
            ScanStatus::Unknown
        };

        let mut res = ScanResult::from_counter(
            game_dir,
            self.id(),
            display_name,
            status,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        );
        if used_loose_app {
            crate::apply_base_jp_companion(&mut res, &base_jp_counter, "app.asar");
        }
        Ok(res)
    }
}

fn find_asar_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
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
                .is_some_and(|s| s.eq_ignore_ascii_case("asar"))
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

fn is_valid_asar(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 16];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    let size_pickle_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let header_size = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let header_obj_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let json_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap());

    size_pickle_len == 4
        && header_size >= 8
        && header_size <= 128 * 1024 * 1024
        && header_obj_size <= header_size
        && json_len >= 2
        && json_len <= header_obj_size
}

/// Parse an Electron `.asar` archive header and file tree from any `Read + Seek` stream.
pub fn read_asar_index<R: Read + Seek>(reader: &mut R) -> Result<AsarArchive, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 18 {
        return Err(ScanError::Parse("ASAR file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 16];
    reader.read_exact(&mut hdr)?;
    let size_pickle_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let header_size = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let header_obj_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let json_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap());

    if size_pickle_len != 4
        || header_size < 8
        || header_size > 128 * 1024 * 1024
        || json_len > header_obj_size
        || 16u64 + (json_len as u64) > file_len
    {
        return Err(ScanError::Parse("invalid ASAR Chromium Pickle header".into()));
    }

    let data_base = 8u64.saturating_add(header_size as u64);
    if data_base > file_len {
        return Err(ScanError::Parse("ASAR header exceeds file size".into()));
    }

    let mut json_buf = vec![0u8; json_len as usize];
    reader.read_exact(&mut json_buf)?;

    let root: serde_json::Value = serde_json::from_slice(&json_buf)
        .map_err(|e| ScanError::Parse(format!("invalid ASAR JSON tree: {e}")))?;

    let mut entries = Vec::new();
    collect_asar_tree(&root, "", &mut entries);

    Ok(AsarArchive { data_base, entries })
}

fn collect_asar_tree(node: &serde_json::Value, prefix: &str, out: &mut Vec<AsarEntry>) {
    let Some(obj) = node.as_object() else {
        return;
    };
    if let Some(files) = obj.get("files").and_then(|v| v.as_object()) {
        for (name, child) in files {
            let child_path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            collect_asar_tree(child, &child_path, out);
        }
        return;
    }

    let unpacked = obj
        .get("unpacked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let size = obj.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let offset = obj
        .get("offset")
        .and_then(|v| {
            v.as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| v.as_u64())
        })
        .unwrap_or(0);

    if !prefix.is_empty() {
        out.push(AsarEntry {
            path: prefix.to_owned(),
            offset,
            size,
            unpacked,
        });
    }
}

/// Read an archived file slice from an `.asar` stream completely in memory.
pub fn read_asar_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    archive: &AsarArchive,
    entry: &AsarEntry,
) -> Result<Vec<u8>, ScanError> {
    if entry.unpacked {
        return Err(ScanError::Parse("ASAR entry is unpacked".into()));
    }
    if entry.size > 32 * 1024 * 1024 {
        return Err(ScanError::Parse("ASAR entry too large".into()));
    }
    let abs_off = archive
        .data_base
        .checked_add(entry.offset)
        .ok_or_else(|| ScanError::Parse("ASAR offset overflow".into()))?;
    reader.seek(SeekFrom::Start(abs_off))?;
    let mut buf = vec![0u8; entry.size as usize];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn is_candidate_asar_ks(vpath: &str) -> bool {
    let norm = vpath.replace('\\', "/").to_ascii_lowercase();
    if !norm.ends_with(".ks") {
        return false;
    }
    if norm.contains("node_modules/")
        || norm.starts_with("tyrano/")
        || norm.contains("/tyrano/")
        || norm.contains("/others/")
        || norm.contains("/plugin/")
        || norm.contains("/plugins/")
    {
        return false;
    }
    !is_system_script_name(&norm)
}

fn is_candidate_asar_dialogue_doc(vpath: &str, size: u64) -> bool {
    if !(512..=16 * 1024 * 1024).contains(&size) {
        return false;
    }
    let norm = vpath.replace('\\', "/").to_ascii_lowercase();
    if !(norm.ends_with(".json") || norm.ends_with(".txt")) {
        return false;
    }
    if norm.contains("node_modules/")
        || norm.contains("/locales/")
        || norm.contains("package.json")
        || norm.contains("package-lock")
        || norm.contains("tsconfig")
        || norm.contains("manifest")
        || norm.contains("readme")
        || norm.contains("license")
        || norm.contains("changelog")
        || norm.contains("config")
    {
        return false;
    }
    norm.contains("scenario/")
        || norm.contains("script/")
        || norm.contains("scripts/")
        || norm.contains("story/")
        || norm.contains("dialogue/")
        || norm.contains("text/")
        || norm.contains("data/")
}
