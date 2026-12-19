//! `vn-wordcount`: Read-only, in-memory visual novel script scanner and character counter.
//!
//! Designed as a standalone pure-Rust library (GPL-3.0-or-later) ready for direct integration
//! into desktop apps such as Hygger Presence via [`scan_game_dir`].

pub mod count;
pub mod engines;
pub mod known_db;
pub mod vfs;

pub use known_db::{normalize_vndb_id, KnownGameEntry, KnownLanguageCount, KnownWordcountsDb};
pub use vfs::{vfs_scan_game_dir, VfsScanOptions};

use count::DetectedLanguage;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;
use thiserror::Error;
use walkdir::WalkDir;

/// JSON output schema version for `info`, `scan`, and `vfs-scan`.
pub const SCHEMA_VERSION: u32 = 1;

/// Crate version string reported in CLI and JSON outputs.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

fn default_tool_version() -> String {
    TOOL_VERSION.to_owned()
}

/// Machine-readable metadata returned by `vn-wordcount info --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    pub schema_version: u32,
    pub tool_version: String,
    pub supported_engines: Vec<String>,
    pub supported_engines_count: usize,
}

/// Build [`ToolInfo`] listing the schema version, crate version, and sorted engine names.
pub fn tool_info() -> ToolInfo {
    let mut supported_engines: Vec<String> = engines::primary_scanners()
        .into_iter()
        .map(|s| s.display_name().to_owned())
        .collect();
    supported_engines.sort();
    supported_engines.dedup();
    let supported_engines_count = supported_engines.len();
    ToolInfo {
        schema_version: SCHEMA_VERSION,
        tool_version: TOOL_VERSION.to_owned(),
        supported_engines,
        supported_engines_count,
    }
}

/// Confidence returned by an [`engines::EngineScanner::detect`] probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EngineConfidence {
    Low = 1,
    Medium = 2,
    High = 3,
    Exact = 4,
}

/// Overall support / encryption status of a scan result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanStatus {
    Supported,
    PartialEncrypted,
    EncryptedUnsupported,
    Unknown,
}

impl std::fmt::Display for ScanStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanStatus::Supported => write!(f, "Supported"),
            ScanStatus::PartialEncrypted => write!(f, "PartialEncrypted"),
            ScanStatus::EncryptedUnsupported => write!(f, "EncryptedUnsupported"),
            ScanStatus::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Provenance of a [`ScanResult`]: computed directly from local game scripts (`local_scan`)
/// or loaded from the verified reference database (`known_db`) when local scripts are encrypted
/// or unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanSource {
    #[default]
    LocalScan,
    KnownDb,
}

impl std::fmt::Display for ScanSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanSource::LocalScan => write!(f, "local_scan"),
            ScanSource::KnownDb => write!(f, "known_db"),
        }
    }
}

/// Options controlling scanning behavior.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    /// Number of evenly-spaced cleaned dialogue sample lines to include for human QA.
    pub sample_count: usize,
    /// Optional VNDB ID (e.g. `"v16044"` or `"16044"`) for `known_wordcounts.json` fallback
    /// when local scanning returns encrypted/unsupported/zero dialogue.
    #[serde(default)]
    pub vndb_id: Option<String>,
    /// Optional path to an external `known_wordcounts.json` file overriding the built-in DB.
    #[serde(default)]
    pub known_db: Option<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            sample_count: 10,
            vndb_id: None,
            known_db: None,
        }
    }
}

/// Serializable scan report for a single visual novel directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_tool_version")]
    pub tool_version: String,
    pub game_dir: String,
    pub engine_id: String,
    pub engine_name: String,
    pub status: ScanStatus,
    #[serde(default)]
    pub source: ScanSource,
    pub detected_language: DetectedLanguage,
    #[serde(default)]
    pub has_runtime_cn_patch: bool,
    pub files_scanned: usize,
    pub files_encrypted_skipped: usize,
    pub total_chars_all: u64,
    pub total_chars_no_punct: u64,
    pub unique_chars_no_punct: u64,
    #[serde(default)]
    pub jp_chars_no_punct: u64,
    #[serde(default)]
    pub cn_chars_no_punct: u64,
    #[serde(default)]
    pub unique_jp_chars_no_punct: u64,
    #[serde(default)]
    pub unique_cn_chars_no_punct: u64,
    pub line_count: u64,
    pub unique_line_count: u64,
    pub samples: Vec<String>,
    pub elapsed_ms: u64,
    pub notes: Vec<String>,
}

impl ScanResult {
    pub fn empty(game_dir: &Path, engine_id: &str, engine_name: &str, status: ScanStatus) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tool_version: TOOL_VERSION.to_owned(),
            game_dir: game_dir.to_string_lossy().into_owned(),
            engine_id: engine_id.to_owned(),
            engine_name: engine_name.to_owned(),
            status,
            source: ScanSource::LocalScan,
            detected_language: DetectedLanguage::Unknown,
            has_runtime_cn_patch: false,
            files_scanned: 0,
            files_encrypted_skipped: 0,
            total_chars_all: 0,
            total_chars_no_punct: 0,
            unique_chars_no_punct: 0,
            jp_chars_no_punct: 0,
            cn_chars_no_punct: 0,
            unique_jp_chars_no_punct: 0,
            unique_cn_chars_no_punct: 0,
            line_count: 0,
            unique_line_count: 0,
            samples: Vec::new(),
            elapsed_ms: 0,
            notes: Vec::new(),
        }
    }

    /// Build a [`ScanResult`] from a populated [`count::TextCounter`], filling per-script JP/CN
    /// breakdowns and automatically recording a bilingual/mixed-script note when applicable.
    #[allow(clippy::too_many_arguments)]
    pub fn from_counter(
        game_dir: &Path,
        engine_id: &str,
        engine_name: &str,
        status: ScanStatus,
        files_scanned: usize,
        files_encrypted_skipped: usize,
        counter: &count::TextCounter,
        opts: &ScanOptions,
        mut notes: Vec<String>,
    ) -> Self {
        let breakdown = counter.script_breakdown();
        if let Some(mixed_note) = counter.bilingual_or_mixed_note() {
            notes.push(mixed_note);
        }
        Self {
            schema_version: SCHEMA_VERSION,
            tool_version: TOOL_VERSION.to_owned(),
            game_dir: game_dir.to_string_lossy().into_owned(),
            engine_id: engine_id.to_owned(),
            engine_name: engine_name.to_owned(),
            status,
            source: ScanSource::LocalScan,
            detected_language: counter.detected_language(),
            has_runtime_cn_patch: false,
            files_scanned,
            files_encrypted_skipped,
            total_chars_all: counter.total_chars_all,
            total_chars_no_punct: counter.total_chars_no_punct,
            unique_chars_no_punct: counter.unique_chars_no_punct,
            jp_chars_no_punct: breakdown.jp_chars_no_punct,
            cn_chars_no_punct: breakdown.cn_chars_no_punct,
            unique_jp_chars_no_punct: breakdown.unique_jp_chars_no_punct,
            unique_cn_chars_no_punct: breakdown.unique_cn_chars_no_punct,
            line_count: counter.line_count,
            unique_line_count: counter.unique_line_count,
            samples: counter.take_samples(opts.sample_count),
            elapsed_ms: 0,
            notes,
        }
    }
}

/// Errors that can occur while scanning a game directory.
#[derive(Debug, Error)]
pub enum ScanError {
    #[error("path does not exist: {0}")]
    PathNotFound(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse error: {0}")]
    Parse(String),
}

/// Entry produced by [`batch_scan_path`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchScanEntry {
    pub game_name: String,
    pub category: String,
    pub result: ScanResult,
}

/// Discovered game folder inside a root library directory.
#[derive(Debug, Clone)]
pub struct DiscoveredGame {
    pub game_name: String,
    pub category: String,
    pub path: PathBuf,
}

/// Lightweight directory inspection report returned by [`inspect_game_dir`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectReport {
    pub game_dir: String,
    pub resolved_dir: String,
    pub extension_counts: BTreeMap<String, usize>,
    pub largest_files: Vec<InspectedFile>,
    pub magic_samples: Vec<InspectedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectedFile {
    pub rel_path: String,
    pub size_bytes: u64,
    pub magic_hex: String,
    pub magic_ascii: String,
}

/// Primary library entry point: scan a single game directory with default options.
pub fn scan_game_dir(path: impl AsRef<Path>) -> Result<ScanResult, ScanError> {
    scan_game_dir_with_options(path, &ScanOptions::default())
}

/// Scan a single game directory with custom [`ScanOptions`].
///
/// Automatically resolves up to two levels of nested extraction folders.
/// Strictly read-only and in-memory.
pub fn scan_game_dir_with_options(
    path: impl AsRef<Path>,
    opts: &ScanOptions,
) -> Result<ScanResult, ScanError> {
    let input_path = path.as_ref();
    if !input_path.exists() {
        return Err(ScanError::PathNotFound(
            input_path.to_string_lossy().into_owned(),
        ));
    }

    let start = Instant::now();
    let resolved = resolve_nested_game_dir(input_path);
    let mut res = engines::scan_resolved_dir(&resolved, opts)?;
    res.game_dir = input_path.to_string_lossy().into_owned();
    if resolved != input_path {
        if let Some(sub) = resolved.file_name().and_then(|s| s.to_str()) {
            res.notes
                .push(format!("Resolved nested game folder: {sub}"));
        }
    }
    known_db::apply_known_db_fallback(
        &mut res,
        opts.vndb_id.as_deref(),
        opts.known_db.as_deref(),
    )?;
    apply_runtime_cn_patch_flag(&mut res, input_path, &resolved);
    res.elapsed_ms = start.elapsed().as_millis() as u64;
    Ok(res)
}

/// Set `res.has_runtime_cn_patch = true` when counted text is predominantly Japanese (>80% JP)
/// and the game directory contains known runtime-hook Chinese translation patch indicators.
pub(crate) fn apply_runtime_cn_patch_flag(
    res: &mut ScanResult,
    input_dir: &Path,
    resolved_dir: &Path,
) {
    let is_predominantly_jp = res.detected_language == DetectedLanguage::Japanese
        && res.total_chars_no_punct > 0
        && res.jp_chars_no_punct.saturating_mul(5) > res.total_chars_no_punct.saturating_mul(4);
    if !is_predominantly_jp {
        res.has_runtime_cn_patch = false;
        return;
    }
    let has_indicator = has_runtime_cn_patch_indicator(resolved_dir)
        || (resolved_dir != input_dir && has_runtime_cn_patch_indicator(input_dir));
    res.has_runtime_cn_patch = has_indicator;
}

/// When a localized Chinese patch overlay (e.g., EVB, dotfile `.hcb`, unpacked `resources/app/`)
/// overrides an original Japanese base script corpus, attach the base Japanese totals to the
/// Chinese `ScanResult` without disturbing primary totals/samples, and mark `Mixed`.
pub(crate) fn apply_base_jp_companion(
    res: &mut ScanResult,
    base_jp: &count::TextCounter,
    source_label: &str,
) {
    if res.detected_language != DetectedLanguage::Chinese
        || res.total_chars_no_punct == 0
        || base_jp.detected_language() != DetectedLanguage::Japanese
        || base_jp.total_chars_no_punct < 10
    {
        return;
    }
    res.jp_chars_no_punct = base_jp.total_chars_no_punct;
    res.unique_jp_chars_no_punct = base_jp.unique_chars_no_punct;
    res.cn_chars_no_punct = res.total_chars_no_punct;
    res.unique_cn_chars_no_punct = res.unique_chars_no_punct;
    res.detected_language = DetectedLanguage::Mixed;
    res.notes.push(format!(
        "Original JP base ({source_label}): {} chars, {} unique, {} lines",
        base_jp.total_chars_no_punct, base_jp.unique_chars_no_punct, base_jp.line_count
    ));
}

/// Check whether `dir` (up to depth 2, skipping ignored backup/save directories) contains
/// known runtime-hook Chinese translation patch indicator files:
/// `xmoe_*.dll`, `*.xmoe`, `word.mai`, `kDays.dll`, `*_chs.exe`, `*_cn.exe`, `*_chs.dll`, `*_cn.dll`.
pub fn has_runtime_cn_patch_indicator(dir: &Path) -> bool {
    for entry in WalkDir::new(dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str() else {
            continue;
        };
        if is_runtime_cn_patch_indicator_filename(name) {
            return true;
        }
    }
    false
}

fn is_runtime_cn_patch_indicator_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("xmoe_") && lower.ends_with(".dll"))
        || (lower.ends_with(".xmoe") && lower.len() > ".xmoe".len())
        || lower == "word.mai"
        || lower == "kdays.dll"
        || lower == "zodgame.dll"
        || lower == "cht_hook.ini"
        || lower == "fvpkernel.dll"
        || lower == "sakurachs.exe"
        || (lower.ends_with("_patch.dll") && lower.len() > "_patch.dll".len())
        || (lower.ends_with("-chs.dat") && lower.len() > "-chs.dat".len())
        || (lower.ends_with("_chs.exe") && lower.len() > "_chs.exe".len())
        || (lower.ends_with("_chs_tw.exe") && lower.len() > "_chs_tw.exe".len())
        || (lower.ends_with("_cht.exe") && lower.len() > "_cht.exe".len())
        || (lower.ends_with("_cn.exe") && lower.len() > "_cn.exe".len())
        || (lower.ends_with("_chs.dll") && lower.len() > "_chs.dll".len())
        || (lower.ends_with("_cht.dll") && lower.len() > "_cht.dll".len())
        || (lower.ends_with("_cn.dll") && lower.len() > "_cn.dll".len())
}

/// If `dir` contains no `.exe` or major archive files at its top level and has a single
/// child directory, look through up to two wrappers for game markers.
pub fn resolve_nested_game_dir(dir: &Path) -> PathBuf {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return dir.to_path_buf();
    };

    let mut has_top_exe = false;
    let mut has_top_archive = false;
    let mut subdirs = Vec::new();

    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                let ext = ext.to_ascii_lowercase();
                if ext == "exe" {
                    has_top_exe = true;
                } else if matches!(
                    ext.as_str(),
                    "xp3" | "arc" | "pfs" | "hcb" | "pck" | "tcd" | "ypf" | "int" | "war"
                        | "nsa" | "rpa" | "asar" | "ain" | "noa" | "3ds" | "cci" | "psarc"
                        | "cpk"
                ) {
                    has_top_archive = true;
                }
            }
        } else if p.is_dir() {
            subdirs.push(p);
        }
    }

    if has_top_exe || has_top_archive || dir.join("sce_sys").join("param.sfo").is_file() {
        return dir.to_path_buf();
    }

    // An extra disc wrapper may contain only the actual installation.
    // Never descend through a directory with its own assets or sibling games.
    if subdirs.len() == 1 {
        let child = &subdirs[0];
        if !is_ignored_dir_name(child) {
            if let Ok(mut entries) = std::fs::read_dir(child) {
                if let (Some(Ok(only)), None) = (entries.next(), entries.next()) {
                    let nested = only.path();
                    if only.file_type().is_ok_and(|t| t.is_dir())
                        && !is_ignored_dir_name(&nested)
                        && dir_has_top_exe(&nested)
                    {
                        return nested;
                    }
                }
            }
        }
        if dir_has_game_markers(child) {
            return child.clone();
        }
    }

    // Otherwise check if exactly one non-backup subdirectory has top-level .exe
    let mut exe_subdirs: Vec<PathBuf> = subdirs
        .into_iter()
        .filter(|d| !is_ignored_dir_name(d) && dir_has_top_exe(d))
        .collect();
    if exe_subdirs.len() == 1 {
        return exe_subdirs.remove(0);
    }

    dir.to_path_buf()
}

fn dir_has_top_exe(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        e.path().is_file()
            && e.path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
    })
}

fn dir_has_game_markers(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file() {
            if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "exe" | "xp3" | "arc" | "pfs" | "hcb" | "mes" | "pck" | "tcd" | "ypf"
                        | "int" | "war" | "rpa" | "nsa" | "pack" | "alf" | "bin" | "iso"
                        | "ain" | "noa" | "csx" | "3ds" | "cci" | "mcdat" | "sd" | "psarc"
                        | "cpk"
                ) {
                    return true;
                }
            }
        } else if p.is_dir() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if name.eq_ignore_ascii_case("AdvData")
                    || name.eq_ignore_ascii_case("GameData")
                    || name.eq_ignore_ascii_case("data")
                    || name.eq_ignore_ascii_case("game")
                    || name.eq_ignore_ascii_case("sce_sys")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Directory names that typically store backups, patches, saves, or tools rather than primary game files.
pub fn is_ignored_dir_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.starts_with("_original")
        || lower.starts_with("_backup")
        || lower.starts_with("_tc_patch_backup")
        || lower == "_tools"
        || lower == "_work"
        || lower == "backup"
        || lower == "sc_backup"
        || lower == "savedata"
        || lower == "savedata_cn"
        || lower == "save"
        || lower == "save_cn"
        || lower == "directx"
        || lower == "manual"
        || lower == "soundtrack"
        || lower == "artbook"
        || lower == "patch_files"
        || lower.contains("备份")
        || lower.contains("備份")
        || lower.contains("存档")
        || lower.contains("特典")
        || lower.contains("补丁")
        || lower.contains("補丁")
        || lower.contains("patch_backup")
}

/// Discover all game directories under a library root like `C:\Games\Library` (`Category\GameName`)
/// OR a flat collection of game directories like `C:\Games\Collection` (`GameName`).
pub fn discover_game_dirs(root: &Path) -> Result<Vec<DiscoveredGame>, ScanError> {
    if !root.exists() {
        return Err(ScanError::PathNotFound(root.to_string_lossy().into_owned()));
    }

    let mut out = Vec::new();
    let mut subdirs: Vec<PathBuf> = std::fs::read_dir(root)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();

    // Detect flat directory layout (e.g. `C:\Games\Collection\GameName`):
    // if immediate child directories directly contain game markers (`.exe`, major archives,
    // `SEEN.TXT`, `data/System.json`, `www/data/System.json`, etc.), treat them as games directly
    // rather than descending into asset subdirectories like `bgm/`, `data/`, `g00/`.
    let root_label = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("root")
        .to_owned();
    let direct_game_hits = subdirs
        .iter()
        .filter(|d| dir_is_direct_game_root(d))
        .count();
    let is_flat_collection = !subdirs.is_empty() && direct_game_hits * 2 >= subdirs.len();

    if is_flat_collection {
        for game_dir in subdirs {
            let game_name = game_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            out.push(DiscoveredGame {
                game_name,
                category: root_label.clone(),
                path: game_dir,
            });
        }
        return Ok(out);
    }

    for cat_dir in subdirs {
        let cat_name = cat_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();

        let mut games: Vec<PathBuf> = match std::fs::read_dir(&cat_dir) {
            Ok(rd) => rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect(),
            Err(_) => continue,
        };
        games.sort();

        for game_dir in games {
            let game_name = game_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            out.push(DiscoveredGame {
                game_name,
                category: cat_name.clone(),
                path: game_dir,
            });
        }
    }

    Ok(out)
}

fn dir_is_direct_game_root(dir: &Path) -> bool {
    if dir.join("data").join("System.json").is_file()
        || dir.join("www").join("data").join("System.json").is_file()
        || dir.join("SEEN.TXT").is_file()
        || dir.join("seen.txt").is_file()
    {
        return true;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        let p = e.path();
        if !p.is_file() {
            return false;
        }
        p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "exe" | "xp3" | "arc" | "pfs" | "hcb" | "pck" | "tcd" | "ypf" | "int"
                        | "war" | "nsa" | "rpa" | "asar" | "ain" | "noa" | "csx"
                )
            })
    })
}

/// Batch-scan either a library root directory (e.g. `C:\Games\Library`) OR a Hygger Presence `games.json` file.
pub fn batch_scan_path(
    path: impl AsRef<Path>,
    opts: &ScanOptions,
) -> Result<Vec<BatchScanEntry>, ScanError> {
    let path = path.as_ref();
    if !path.exists() {
        return Err(ScanError::PathNotFound(path.to_string_lossy().into_owned()));
    }

    let targets: Vec<DiscoveredGame> = if path.is_file() {
        parse_hygger_games_json(path)?
    } else {
        discover_game_dirs(path)?
    };

    let mut entries = Vec::with_capacity(targets.len());
    for g in targets {
        let result = match scan_game_dir_with_options(&g.path, opts) {
            Ok(r) => r,
            Err(e) => {
                let mut r = ScanResult::empty(&g.path, "error", "Error", ScanStatus::Unknown);
                r.notes.push(e.to_string());
                r
            }
        };
        entries.push(BatchScanEntry {
            game_name: g.game_name,
            category: g.category,
            result,
        });
    }

    Ok(entries)
}

/// Parse Hygger Presence `games.json` (array or `{ games: [...] }` object with `name`/`title`,
/// `path`/`install_path`/`exe_path`/`dir`, and optional `category`/`status`).
fn parse_hygger_games_json(json_path: &Path) -> Result<Vec<DiscoveredGame>, ScanError> {
    let text = std::fs::read_to_string(json_path)?;
    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| ScanError::Parse(e.to_string()))?;

    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val.get("games").and_then(|v| v.as_array()) {
        a
    } else {
        return Err(ScanError::Parse(
            "expected JSON array or object with `games` array".into(),
        ));
    };

    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let raw_path = obj
            .get("game_dir")
            .or_else(|| obj.get("dir"))
            .or_else(|| obj.get("install_path"))
            .or_else(|| obj.get("path"))
            .or_else(|| obj.get("exe_path"))
            .and_then(|v| v.as_str());
        let Some(raw_path) = raw_path else {
            continue;
        };
        let mut pb = PathBuf::from(raw_path);
        if pb.is_file() {
            if let Some(parent) = pb.parent() {
                pb = parent.to_path_buf();
            }
        }
        let game_name = obj
            .get("name")
            .or_else(|| obj.get("title"))
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                pb.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(raw_path)
                    .to_owned()
            });
        let category = obj
            .get("category")
            .or_else(|| obj.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("games.json")
            .to_owned();
        out.push(DiscoveredGame {
            game_name,
            category,
            path: pb,
        });
    }
    Ok(out)
}

/// Inspect a game directory (top-level & depth-2 extensions, largest files, and magic bytes)
/// for reverse-engineering and adding future engine scanners. Strictly read-only.
pub fn inspect_game_dir(path: impl AsRef<Path>) -> Result<InspectReport, ScanError> {
    let input = path.as_ref();
    if !input.exists() {
        return Err(ScanError::PathNotFound(
            input.to_string_lossy().into_owned(),
        ));
    }
    let resolved = resolve_nested_game_dir(input);

    let mut ext_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut all_files: Vec<(PathBuf, u64)> = Vec::new();

    for entry in WalkDir::new(&resolved).max_depth(3).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.into_path();
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_else(|| "(none)".to_owned());
        *ext_counts.entry(ext).or_insert(0) += 1;
        let sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        all_files.push((p, sz));
    }

    all_files.sort_by(|a, b| b.1.cmp(&a.1));

    let largest_files: Vec<InspectedFile> = all_files
        .iter()
        .take(12)
        .map(|(p, sz)| read_file_magic(&resolved, p, *sz))
        .collect();

    // Pick one representative file per interesting extension for magic inspection
    let mut seen_ext = std::collections::HashSet::new();
    let mut magic_samples = Vec::new();
    for (p, sz) in &all_files {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            ext.as_str(),
            "xp3" | "arc" | "pfs" | "000" | "001" | "hcb" | "mes" | "pck" | "tcd" | "dat"
                | "bin" | "pack" | "pak" | "ypf" | "int" | "war" | "rpa" | "nsa" | "alf"
                | "asar" | "ks" | "scn" | "json" | "bytes" | "ain" | "noa" | "csx"
        ) && seen_ext.insert(ext)
        {
            magic_samples.push(read_file_magic(&resolved, p, *sz));
        }
    }

    Ok(InspectReport {
        game_dir: input.to_string_lossy().into_owned(),
        resolved_dir: resolved.to_string_lossy().into_owned(),
        extension_counts: ext_counts,
        largest_files,
        magic_samples,
    })
}

fn read_file_magic(base: &Path, path: &Path, size_bytes: u64) -> InspectedFile {
    let rel_path = path
        .strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned();
    let mut buf = [0u8; 24];
    let n = File::open(path)
        .and_then(|mut f| f.read(&mut buf))
        .unwrap_or(0);
    let magic_hex = buf[..n]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let magic_ascii = buf[..n]
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();

    InspectedFile {
        rel_path,
        size_bytes,
        magic_hex,
        magic_ascii,
    }
}
