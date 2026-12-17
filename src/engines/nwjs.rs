//! Pure-Rust TyranoScript / NW.js scanner (`package.nw`, appended-ZIP `.exe`, `*.tpatch`, and loose NW.js).
//!
//! Parses standard ZIP archives (including self-contained NW.js executables where a ZIP archive is
//! appended after the PE binary) strictly in memory with zero external dependencies, overlaying
//! `.tpatch` translation archives on top of base bundles and passing `.ks` scripts through
//! [`crate::engines::kirikiri::parse_ks_script`].

use crate::count::{decode_bytes, EncodingHint, TextCounter};
use crate::engines::kirikiri::{is_system_script_name, parse_ks_script};
use crate::engines::plain_patch::{parse_json_script, parse_txt_script};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use flate2::read::DeflateDecoder;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct NwjsScanner;

const MAX_EOCD_SCAN: u64 = 65_557 + 22;
const MAX_ZIP_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CD_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

#[derive(Debug, Clone)]
pub struct ZipArchive {
    pub zip_base: u64,
    pub entries: Vec<ZipEntry>,
}

enum ScriptSource {
    Zip {
        archive_path: PathBuf,
        zip_base: u64,
        entry: ZipEntry,
    },
    Loose(PathBuf),
}

impl EngineScanner for NwjsScanner {
    fn id(&self) -> &'static str {
        "tyrano_nwjs"
    }

    fn display_name(&self) -> &'static str {
        "TyranoScript / NW.js"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        // Yield to Electron / ASAR when an `.asar` archive is present
        if has_asar_file(game_dir) {
            return None;
        }
        // Yield to RPG Maker MV/MZ when standard RPG Maker data layout is present
        if game_dir.join("data").join("System.json").is_file()
            || game_dir.join("www").join("data").join("System.json").is_file()
        {
            return None;
        }

        let has_nw_pak = find_nw_pak(game_dir);
        let archives = discover_nwjs_archives(game_dir);

        for (kind, path) in &archives {
            if let Ok(mut f) = File::open(path) {
                if let Ok(zip) = read_zip_index(&mut f) {
                    if zip_looks_like_tyrano_or_nwjs(&zip) {
                        return Some(EngineConfidence::Exact);
                    }
                    // `package.nw` or `.tpatch` with any `.ks` or `package.json`
                    if matches!(kind, ArchiveKind::PackageNw | ArchiveKind::Tpatch)
                        && !zip.entries.is_empty()
                    {
                        return Some(EngineConfidence::High);
                    }
                }
            }
        }

        // Unpacked NW.js folder (nw.pak + loose data/scenario/*.ks)
        if has_nw_pak && !find_loose_scenario_ks(game_dir).is_empty() {
            return Some(EngineConfidence::Exact);
        }

        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();

        // Map normalized lowercase virtual path -> winning ScriptSource.
        // Precedence (lowest to highest): appended-ZIP .exe < package.nw < *.tpatch < loose files.
        let mut ks_map: BTreeMap<String, ScriptSource> = BTreeMap::new();
        let mut doc_map: BTreeMap<String, ScriptSource> = BTreeMap::new();
        let mut archive_summaries: Vec<String> = Vec::new();

        let archives = discover_nwjs_archives(game_dir);
        for (kind, path) in &archives {
            let Ok(mut f) = File::open(path) else {
                continue;
            };
            let Ok(zip) = read_zip_index(&mut f) else {
                continue;
            };
            if !zip_looks_like_tyrano_or_nwjs(&zip)
                && !matches!(kind, ArchiveKind::PackageNw | ArchiveKind::Tpatch)
            {
                continue;
            }

            let rel = path
                .strip_prefix(game_dir)
                .unwrap_or(path)
                .to_string_lossy()
                .into_owned();
            let mut ks_added = 0usize;
            let mut doc_added = 0usize;

            for entry in zip.entries {
                if entry.name.ends_with('/') || entry.uncompressed_size == 0 {
                    continue;
                }
                let norm = normalize_vpath(&entry.name);
                if is_candidate_nwjs_ks(&norm) {
                    ks_map.insert(
                        norm,
                        ScriptSource::Zip {
                            archive_path: path.clone(),
                            zip_base: zip.zip_base,
                            entry,
                        },
                    );
                    ks_added += 1;
                } else if is_candidate_nwjs_doc(&norm, entry.uncompressed_size) {
                    doc_map.insert(
                        norm,
                        ScriptSource::Zip {
                            archive_path: path.clone(),
                            zip_base: zip.zip_base,
                            entry,
                        },
                    );
                    doc_added += 1;
                }
            }

            if ks_added > 0 || doc_added > 0 {
                let kind_label = match kind {
                    ArchiveKind::ExeBundle => "appended-ZIP exe",
                    ArchiveKind::PackageNw => "package.nw",
                    ArchiveKind::Tpatch => "tpatch overlay",
                };
                archive_summaries.push(format!("{rel} ({kind_label}: {ks_added} .ks)"));
            }
        }

        // Overlay any loose `data/scenario/*.ks` files on top
        let loose_ks = find_loose_scenario_ks(game_dir);
        for p in loose_ks {
            let rel = p
                .strip_prefix(game_dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned();
            let norm = normalize_vpath(&rel);
            if is_candidate_nwjs_ks(&norm) {
                ks_map.insert(norm, ScriptSource::Loose(p));
            }
        }

        if !archive_summaries.is_empty() {
            notes.push(format!("NW.js sources: {}", archive_summaries.join(", ")));
        }

        let mut files_scanned = 0usize;
        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();

        if !ks_map.is_empty() {
            for (_vpath, src) in &ks_map {
                let Some(bytes) = read_script_source(src, &mut open_files) else {
                    continue;
                };
                let text = decode_bytes(&bytes, EncodingHint::Auto);
                parse_ks_script(&text, &mut counter);
                files_scanned += 1;
            }
            notes.push(format!(
                "Scanned {files_scanned} deduplicated .ks scenario scripts in memory"
            ));
        } else if !doc_map.is_empty() {
            for (vpath, src) in &doc_map {
                let Some(bytes) = read_script_source(src, &mut open_files) else {
                    continue;
                };
                let text = decode_bytes(&bytes, EncodingHint::Auto);
                let before = counter.line_count;
                let matched = if vpath.ends_with(".json") {
                    parse_json_script(&text, &mut counter)
                } else {
                    parse_txt_script(Path::new(vpath), &text, &mut counter)
                };
                if matched && counter.line_count > before {
                    files_scanned += 1;
                }
            }
            if files_scanned > 0 {
                notes.push(format!(
                    "Scanned {files_scanned} dialogue .json/.txt scripts in memory"
                ));
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ArchiveKind {
    ExeBundle = 0,
    PackageNw = 1,
    Tpatch = 2,
}

fn has_asar_file(game_dir: &Path) -> bool {
    WalkDir::new(game_dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
        .any(|e| {
            e.file_type().is_file()
                && e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("asar"))
        })
}

fn find_nw_pak(game_dir: &Path) -> bool {
    WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
        .any(|e| {
            e.file_type().is_file()
                && e.path()
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| {
                        n.eq_ignore_ascii_case("nw.pak")
                            || n.eq_ignore_ascii_case("nw_100_percent.pak")
                    })
        })
}

fn discover_nwjs_archives(game_dir: &Path) -> Vec<(ArchiveKind, PathBuf)> {
    let mut found = Vec::new();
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
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if name == "package.nw" {
            found.push((ArchiveKind::PackageNw, p));
        } else if ext == "tpatch" {
            found.push((ArchiveKind::Tpatch, p));
        } else if ext == "exe"
            && !name.starts_with("unins")
            && !name.starts_with("setup")
            && !name.starts_with("config")
        {
            // Self-contained NW.js executables with appended ZIP are larger than a bare stub
            if std::fs::metadata(&p).is_ok_and(|m| m.len() >= 1024) {
                found.push((ArchiveKind::ExeBundle, p));
            }
        }
    }
    found.sort();
    found
}

fn find_loose_scenario_ks(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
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
            .is_some_and(|s| s.eq_ignore_ascii_case("ks"))
        {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn read_script_source(
    src: &ScriptSource,
    open_files: &mut BTreeMap<PathBuf, File>,
) -> Option<Vec<u8>> {
    match src {
        ScriptSource::Loose(p) => std::fs::read(p).ok(),
        ScriptSource::Zip {
            archive_path,
            zip_base,
            entry,
        } => {
            if !open_files.contains_key(archive_path) {
                let f = File::open(archive_path).ok()?;
                open_files.insert(archive_path.clone(), f);
            }
            let f = open_files.get_mut(archive_path)?;
            read_zip_entry_bytes(f, *zip_base, entry).ok()
        }
    }
}

fn zip_looks_like_tyrano_or_nwjs(zip: &ZipArchive) -> bool {
    let mut has_package_json = false;
    let mut has_tyrano_or_ks = false;
    for e in &zip.entries {
        let lower = e.name.replace('\\', "/").to_ascii_lowercase();
        if lower == "package.json" || lower.ends_with("/package.json") {
            has_package_json = true;
        }
        if lower.starts_with("tyrano/")
            || lower.contains("/tyrano/")
            || lower.starts_with("data/scenario/")
            || lower.contains("/data/scenario/")
            || lower.ends_with(".ks")
        {
            has_tyrano_or_ks = true;
        }
        if has_package_json && has_tyrano_or_ks {
            return true;
        }
    }
    has_tyrano_or_ks
}

fn normalize_vpath(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_ascii_lowercase()
}

fn is_candidate_nwjs_ks(norm: &str) -> bool {
    if !norm.ends_with(".ks") {
        return false;
    }
    if norm.contains("node_modules/")
        || norm.starts_with("tyrano/")
        || norm.contains("/tyrano/")
        || norm.contains("/others/")
        || norm.contains("/plugin/")
        || norm.contains("/plugins/")
        || norm.contains("/system/")
        || norm.starts_with("system/")
        || norm.contains("/backup/")
        || norm.contains("/_backup/")
        || norm.contains("バックアップ")
        || norm.contains("备份")
    {
        return false;
    }
    let stem = norm
        .rsplit('/')
        .next()
        .unwrap_or(norm)
        .trim_end_matches(".ks");
    if stem == "_preview"
        || stem == "preview"
        || stem == "senario_test"
        || stem == "scenario_test"
        || stem == "test"
        || stem.starts_with("test_")
        || stem.ends_with("_test")
        || stem.starts_with("debug")
        || stem.starts_with('_')
    {
        return false;
    }
    !is_system_script_name(norm)
}

fn is_candidate_nwjs_doc(norm: &str, size: u64) -> bool {
    if !(512..=16 * 1024 * 1024).contains(&size) {
        return false;
    }
    if !(norm.ends_with(".json") || norm.ends_with(".txt")) {
        return false;
    }
    if norm.contains("node_modules/")
        || norm.starts_with("tyrano/")
        || norm.contains("/tyrano/")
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
}

// ---------------------------------------------------------------------------
// Pure-Rust in-memory ZIP reader (handles standard ZIP + appended-to-EXE ZIP)
// ---------------------------------------------------------------------------

/// Parse the Central Directory of a standard ZIP or self-extracting / NW.js appended ZIP.
pub fn read_zip_index<R: Read + Seek>(reader: &mut R) -> Result<ZipArchive, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 22 {
        return Err(ScanError::Parse("file too small to contain ZIP EOCD".into()));
    }

    let tail_len = file_len.min(MAX_EOCD_SCAN) as usize;
    let tail_start = file_len - (tail_len as u64);
    reader.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    reader.read_exact(&mut tail)?;

    // Scan backwards for EOCD signature `PK\x05\x06` whose comment length reaches EOF
    let mut eocd_rel: Option<usize> = None;
    let mut i = tail_len - 22;
    loop {
        if tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06 {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail_len {
                eocd_rel = Some(i);
                break;
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }

    let eocd_idx = eocd_rel.ok_or_else(|| ScanError::Parse("ZIP EOCD not found".into()))?;
    let eocd_pos = tail_start + (eocd_idx as u64);
    let cd_count = u16::from_le_bytes([tail[eocd_idx + 10], tail[eocd_idx + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        tail[eocd_idx + 12],
        tail[eocd_idx + 13],
        tail[eocd_idx + 14],
        tail[eocd_idx + 15],
    ]) as u64;
    let cd_offset = u32::from_le_bytes([
        tail[eocd_idx + 16],
        tail[eocd_idx + 17],
        tail[eocd_idx + 18],
        tail[eocd_idx + 19],
    ]) as u64;

    if cd_size > MAX_CD_BYTES || cd_size > eocd_pos {
        return Err(ScanError::Parse("invalid ZIP central directory size".into()));
    }
    let cd_abs_pos = eocd_pos - cd_size;
    if cd_abs_pos < cd_offset {
        return Err(ScanError::Parse("invalid ZIP base offset".into()));
    }
    let zip_base = cd_abs_pos - cd_offset;

    reader.seek(SeekFrom::Start(cd_abs_pos))?;
    let mut cd = vec![0u8; cd_size as usize];
    reader.read_exact(&mut cd)?;

    let mut entries = Vec::with_capacity(cd_count.min(65_536));
    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([cd[pos + 10], cd[pos + 11]]);
        let compressed_size = u32::from_le_bytes([
            cd[pos + 20],
            cd[pos + 21],
            cd[pos + 22],
            cd[pos + 23],
        ]) as u64;
        let uncompressed_size = u32::from_le_bytes([
            cd[pos + 24],
            cd[pos + 25],
            cd[pos + 26],
            cd[pos + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let local_header_offset = u32::from_le_bytes([
            cd[pos + 42],
            cd[pos + 43],
            cd[pos + 44],
            cd[pos + 45],
        ]) as u64;

        let name_start = pos + 46;
        let next_pos = name_start
            .saturating_add(name_len)
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        if next_pos > cd.len() {
            break;
        }

        let raw_name = &cd[name_start..name_start + name_len];
        // Prefer strict UTF-8 first; otherwise auto-detect GBK vs Shift-JIS (e.g. Chinese
        // patch packs storing `バックアップ` in CP936 GBK or Japanese packs in CP932 Shift-JIS).
        let name = if let Ok(s) = std::str::from_utf8(raw_name) {
            s.to_owned()
        } else {
            decode_bytes(raw_name, EncodingHint::Auto)
        };

        entries.push(ZipEntry {
            name,
            method,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });

        pos = next_pos;
    }

    if entries.is_empty() && cd_count > 0 {
        return Err(ScanError::Parse("ZIP central directory had no valid entries".into()));
    }

    Ok(ZipArchive { zip_base, entries })
}

/// Decompress a single ZIP entry strictly in memory (supports Store=0 and Deflate=8).
pub fn read_zip_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    zip_base: u64,
    entry: &ZipEntry,
) -> Result<Vec<u8>, ScanError> {
    if entry.compressed_size > MAX_ZIP_ENTRY_BYTES || entry.uncompressed_size > MAX_ZIP_ENTRY_BYTES {
        return Err(ScanError::Parse("ZIP entry exceeds size cap".into()));
    }

    let lfh_pos = zip_base
        .checked_add(entry.local_header_offset)
        .ok_or_else(|| ScanError::Parse("ZIP local header offset overflow".into()))?;
    reader.seek(SeekFrom::Start(lfh_pos))?;

    let mut lfh = [0u8; 30];
    reader.read_exact(&mut lfh)?;
    if &lfh[0..4] != b"PK\x03\x04" {
        return Err(ScanError::Parse("invalid ZIP local file header".into()));
    }
    let name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as u64;
    let extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as u64;
    let data_pos = lfh_pos + 30 + name_len + extra_len;
    reader.seek(SeekFrom::Start(data_pos))?;

    let mut comp_buf = vec![0u8; entry.compressed_size as usize];
    reader.read_exact(&mut comp_buf)?;

    match entry.method {
        0 => Ok(comp_buf),
        8 => {
            let mut decoder = DeflateDecoder::new(&comp_buf[..]);
            let mut out = Vec::with_capacity((entry.uncompressed_size as usize).min(4 * 1024 * 1024));
            decoder.read_to_end(&mut out)?;
            Ok(out)
        }
        m => Err(ScanError::Parse(format!("unsupported ZIP compression method {m}"))),
    }
}
