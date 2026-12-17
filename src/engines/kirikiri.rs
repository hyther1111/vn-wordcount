//! Pure-Rust Kirikiri / KAG (`.xp3` v1/v2 + `.ks` + KrkrZ `.scn` PSB/MDF) scanner.

use crate::count::{decode_bytes, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use byteorder::{LittleEndian, ReadBytesExt};
use flate2::read::ZlibDecoder;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const XP3_MAGIC: &[u8; 11] = b"XP3\r\n \n\x1a\x8bg\x01";

pub struct KirikiriScanner;

#[derive(Debug, Clone)]
pub struct Xp3Segment {
    pub compressed: bool,
    pub offset: u64,
    pub orig_size: u64,
    pub packed_size: u64,
}

#[derive(Debug, Clone)]
pub struct Xp3Entry {
    pub name: String,
    pub encrypted: bool,
    pub orig_size: u64,
    pub segments: Vec<Xp3Segment>,
}

#[derive(Debug)]
pub enum Xp3IndexResult {
    Entries(Vec<Xp3Entry>),
    EncryptedIndex,
}

impl EngineScanner for KirikiriScanner {
    fn id(&self) -> &'static str {
        "kirikiri"
    }

    fn display_name(&self) -> &'static str {
        "Kirikiri / KAG"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        // Top-level .xp3 files are an exact match
        if let Ok(rd) = std::fs::read_dir(game_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case("xp3"))
                {
                    if has_xp3_magic(&p) {
                        return Some(EngineConfidence::Exact);
                    }
                }
            }
        }

        // Loose .ks files (e.g. unpacked KAG or TyranoScript data/scenario/*.ks)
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
                    .is_some_and(|s| s.eq_ignore_ascii_case("ks"))
            {
                return Some(EngineConfidence::High);
            }
        }

        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut xp3_files: Vec<(i32, PathBuf)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(game_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case("xp3"))
                    && has_xp3_magic(&p)
                {
                    let prio = xp3_priority(&p);
                    xp3_files.push((prio, p));
                }
            }
        }
        // Sort descending by priority so higher-priority patch archives are scanned FIRST
        // and cleanly supersede base scripts by either exact virtual path OR basename
        // (matching Kirikiri's flat `Storages.addAutoPath` lookup behavior).
        xp3_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        #[derive(Clone)]
        enum ScriptSource {
            Xp3 {
                archive_path: PathBuf,
                entry: Xp3Entry,
            },
            Loose(PathBuf),
        }

        struct CandidateScript {
            source_id: usize,
            norm: String,
            basename: String,
            src: ScriptSource,
        }

        let mut candidates: Vec<CandidateScript> = Vec::new();
        let mut encrypted_archives = 0usize;
        let mut encrypted_script_entries = 0usize;
        let mut notes: Vec<String> = Vec::new();

        // Source 0: loose .ks files (highest priority, excluding backup/patch backup dirs)
        let loose_source_id = 0usize;
        let mut loose_paths: Vec<PathBuf> = Vec::new();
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
            if p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("ks"))
            {
                loose_paths.push(p);
            }
        }
        loose_paths.sort();
        for p in loose_paths {
            let rel = p
                .strip_prefix(game_dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned();
            let norm = normalize_virtual_path(&rel);
            if is_system_script_name(&norm) {
                continue;
            }
            let basename = virtual_basename(&norm).to_owned();
            candidates.push(CandidateScript {
                source_id: loose_source_id,
                norm,
                basename,
                src: ScriptSource::Loose(p),
            });
        }

        // Sources 1..N: XP3 archives in descending priority order (patches first, base archives last)
        for (idx, (_prio, xp3_path)) in xp3_files.iter().enumerate() {
            let source_id = idx + 1;
            let fname_lower = xp3_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            match read_xp3_index(xp3_path) {
                Ok(Xp3IndexResult::Entries(entries)) => {
                    let mut script_hits = 0usize;
                    let mut enc_hits = 0usize;
                    // Collect entries within this archive keyed by exact norm path (preferring unencrypted)
                    let mut arc_map: BTreeMap<String, Xp3Entry> = BTreeMap::new();
                    for entry in entries {
                        let norm = normalize_virtual_path(&entry.name);
                        if !is_candidate_script_path(&norm) || is_system_script_name(&norm) {
                            continue;
                        }
                        if entry.encrypted {
                            enc_hits += 1;
                        }
                        script_hits += 1;
                        let replace = match arc_map.get(&norm) {
                            None => true,
                            Some(old) => old.encrypted && !entry.encrypted,
                        };
                        if replace {
                            arc_map.insert(norm, entry);
                        }
                    }
                    for (norm, entry) in arc_map {
                        let basename = virtual_basename(&norm).to_owned();
                        candidates.push(CandidateScript {
                            source_id,
                            norm,
                            basename,
                            src: ScriptSource::Xp3 {
                                archive_path: xp3_path.clone(),
                                entry,
                            },
                        });
                    }
                    if script_hits > 0 {
                        notes.push(format!(
                            "{}: {} script entries ({} flagged encrypted)",
                            fname_lower, script_hits, enc_hits
                        ));
                    }
                }
                Ok(Xp3IndexResult::EncryptedIndex) => {
                    encrypted_archives += 1;
                    if !is_media_only_xp3_name(&fname_lower) {
                        notes.push(format!("{fname_lower}: encrypted/obfuscated XP3 index"));
                    }
                }
                Err(e) => {
                    encrypted_archives += 1;
                    if !is_media_only_xp3_name(&fname_lower) {
                        notes.push(format!("{fname_lower}: unreadable ({e})"));
                    }
                }
            }
        }

        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut loose_encrypted = 0usize;
        let mut superseded_count = 0usize;
        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut seen_vpaths: HashSet<String> = HashSet::new();
        // Tracks basename -> source_id of the highest-priority readable script with that basename.
        // Same-archive subdirectories share source_id and are NOT collapsed; lower-priority archives
        // with the same basename ARE cleanly superseded.
        let mut seen_basenames: HashMap<String, usize> = HashMap::new();

        for cand in &candidates {
            if seen_vpaths.contains(&cand.norm) {
                superseded_count += 1;
                continue;
            }
            if let Some(&prev_src) = seen_basenames.get(&cand.basename) {
                if prev_src != cand.source_id {
                    superseded_count += 1;
                    continue;
                }
            }

            let bytes = match &cand.src {
                ScriptSource::Loose(p) => match std::fs::read(p) {
                    Ok(b) => b,
                    Err(_) => continue,
                },
                ScriptSource::Xp3 {
                    archive_path,
                    entry,
                } => {
                    let f = match open_files.entry(archive_path.clone()) {
                        std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                        std::collections::btree_map::Entry::Vacant(v) => match File::open(archive_path) {
                            Ok(file) => v.insert(file),
                            Err(_) => continue,
                        },
                    };
                    match read_xp3_entry_bytes(f, entry) {
                        Ok(b) => {
                            if entry.encrypted {
                                // Some Kirikiri patches set the encrypted flag even on plaintext,
                                // while truly encrypted entries yield binary garbage.
                                if !looks_like_valid_krkr_script(&cand.norm, &b) {
                                    encrypted_script_entries += 1;
                                    continue;
                                }
                            }
                            b
                        }
                        Err(_) => {
                            encrypted_script_entries += 1;
                            continue;
                        }
                    }
                }
            };

            if !looks_like_valid_krkr_script(&cand.norm, &bytes) {
                if matches!(cand.src, ScriptSource::Loose(_)) {
                    loose_encrypted += 1;
                } else {
                    encrypted_script_entries += 1;
                }
                continue;
            }

            seen_vpaths.insert(cand.norm.clone());
            seen_basenames
                .entry(cand.basename.clone())
                .or_insert(cand.source_id);

            if is_psb_or_mdf(&bytes) {
                let before = counter.line_count;
                if extract_psb_scn_dialogue(&bytes, &mut counter) && counter.line_count > before {
                    files_scanned += 1;
                } else if counter.line_count == before {
                    // Valid PSB with no dialogue lines (e.g. macro/setup scn)
                    files_scanned += 1;
                }
            } else {
                let text = decode_bytes(&bytes, EncodingHint::Auto);
                parse_ks_script(&text, &mut counter);
                files_scanned += 1;
            }
        }

        if superseded_count > 0 {
            notes.push(format!(
                "Patch overlay deduplicated {superseded_count} superseded base script entries"
            ));
        }

        let files_encrypted_skipped = encrypted_script_entries + loose_encrypted + encrypted_archives;
        let status = if counter.total_chars_no_punct > 0 {
            if encrypted_script_entries > 0 {
                ScanStatus::PartialEncrypted
            } else {
                ScanStatus::Supported
            }
        } else if files_encrypted_skipped > 0 || !xp3_files.is_empty() {
            if files_encrypted_skipped == 0 && !xp3_files.is_empty() {
                notes.push("XP3 archives present but contain no readable unencrypted scripts (likely encrypted/hashed filenames)".into());
            }
            ScanStatus::EncryptedUnsupported
        } else {
            ScanStatus::Unknown
        };

        if loose_encrypted > 0 {
            notes.push(format!(
                "{loose_encrypted} loose .ks files appear encrypted/custom-obfuscated"
            ));
        }

        let display_name = if xp3_files.is_empty()
            && game_dir.join("package.json").exists()
            && game_dir.join("tyrano").exists()
        {
            "TyranoScript (KAG .ks)"
        } else {
            self.display_name()
        };

        Ok(ScanResult::from_counter(
            game_dir,
            self.id(),
            display_name,
            status,
            files_scanned,
            files_encrypted_skipped,
            &counter,
            opts,
            notes,
        ))
    }
}

fn has_xp3_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 11];
    f.read_exact(&mut magic).is_ok() && &magic == XP3_MAGIC
}

fn xp3_priority(path: &Path) -> i32 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == "data.xp3" || name == "scn.xp3" || name == "scenario.xp3" {
        return 0;
    }
    if name == "patch.xp3" {
        return 10;
    }
    if let Some(rest) = name.strip_prefix("patch") {
        if let Some(num) = rest.strip_suffix(".xp3") {
            if let Ok(n) = num.parse::<i32>() {
                return 10 + n;
            }
        }
    }
    if name.contains("chs")
        || name.contains("cht")
        || name.contains("cn")
        || name.contains("claude")
        || name.contains("patch")
        || !name.is_ascii()
    {
        return 50;
    }
    5
}

fn is_media_only_xp3_name(name_lower: &str) -> bool {
    name_lower.starts_with("voice")
        || name_lower.starts_with("bgm")
        || name_lower.starts_with("video")
        || name_lower.starts_with("sound")
        || name_lower.starts_with("evimage")
        || name_lower.starts_with("bgimage")
        || name_lower.starts_with("fgimage")
        || name_lower.starts_with("image")
        || name_lower.starts_with("sys_img")
}

fn normalize_virtual_path(name: &str) -> String {
    let replaced = name.replace('\\', "/").to_ascii_lowercase();
    replaced.trim_start_matches("./").to_owned()
}

fn is_candidate_script_path(norm: &str) -> bool {
    norm.ends_with(".ks") || norm.ends_with(".scn") || norm.ends_with(".ks.scn")
}

fn virtual_basename(norm: &str) -> &str {
    norm.rsplit('/').next().unwrap_or(norm)
}

pub fn is_system_script_name(norm: &str) -> bool {
    let base = virtual_basename(norm);
    let stem = base
        .strip_suffix(".ks.scn")
        .or_else(|| base.strip_suffix(".txt.scn"))
        .or_else(|| base.strip_suffix(".scn"))
        .or_else(|| base.strip_suffix(".ks"))
        .unwrap_or(base);
    matches!(
        stem,
        "first"
            | "initialize"
            | "init"
            | "macro"
            | "macros"
            | "parsermacro"
            | "system"
            | "rclick"
            | "config"
            | "option"
            | "title"
            | "replay"
            | "dummy_replay"
            | "gallery"
            | "cgmode"
            | "cg_mode"
            | "cg_list"
            | "cg"
            | "event_mode"
            | "sound_mode"
            | "soundmode"
            | "voicemode"
            | "scenemode"
            | "scnchart"
            | "chartmap"
            | "extramode"
            | "sysmenu"
            | "backlog"
            | "brows"
            | "brows_conf"
            | "brows_help"
            | "bgm"
            | "music"
            | "sound"
            | "define"
            | "chara_define"
            | "envinit"
            | "envplay"
            | "loadinit"
            | "staff"
            | "credit"
            | "credits"
            | "conductor"
            | "afterinit"
            | "default"
            | "kag"
            | "make"
            | "sampletext"
            | "brand_rogo"
            | "brand_rogo_voice"
            | "exlink"
            | "fragment_mode"
            | "version"
            | "about"
    ) || stem.starts_with("macro_")
        || stem.starts_with("sys_")
        || stem.starts_with("system_")
        || stem.starts_with("config_")
        || stem.starts_with("staffroll")
        || stem.starts_with("debug")
        || norm.contains("/system/")
        || norm.starts_with("system/")
        || norm.contains("/sysscn/")
        || norm.starts_with("sysscn/")
        || norm.contains("/staffroll/")
        || norm.contains("/plugin/")
        || norm.contains("/plugins/")
}

/// Read an XP3 archive's index (supports both XP3 v1 and v2 headers, compressed or raw index).
pub fn read_xp3_index(path: &Path) -> Result<Xp3IndexResult, ScanError> {
    let mut f = File::open(path)?;
    read_xp3_index_from_reader(&mut f)
}

/// Read an XP3 index from any `Read + Seek` stream (usable for in-memory fixtures in unit tests).
pub fn read_xp3_index_from_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<Xp3IndexResult, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;

    let mut magic = [0u8; 11];
    reader.read_exact(&mut magic)?;
    if &magic != XP3_MAGIC {
        return Err(ScanError::Parse("invalid XP3 magic".into()));
    }

    let first_u64 = reader.read_u64::<LittleEndian>()?;
    let index_offset = if first_u64 == 0x17 {
        // Possible XP3 v2 header: minor_ver(u32=1), flag(u8=0x80), index_size(u64), index_offset(u64)
        let minor = reader.read_u32::<LittleEndian>()?;
        let flag = reader.read_u8()?;
        let _idx_size = reader.read_u64::<LittleEndian>()?;
        let idx_off = reader.read_u64::<LittleEndian>()?;
        if minor == 1 && (flag & 0x80) != 0 && idx_off < file_len {
            idx_off
        } else {
            first_u64
        }
    } else {
        first_u64
    };

    if index_offset >= file_len {
        return Ok(Xp3IndexResult::EncryptedIndex);
    }

    reader.seek(SeekFrom::Start(index_offset))?;
    let idx_flag = reader.read_u8()?;

    let index_bytes = if (idx_flag & 0x01) != 0 {
        let comp_size = reader.read_u64::<LittleEndian>()?;
        let uncomp_size = reader.read_u64::<LittleEndian>()?;
        if comp_size > 128 * 1024 * 1024 || uncomp_size > 256 * 1024 * 1024 {
            return Ok(Xp3IndexResult::EncryptedIndex);
        }
        let mut comp = vec![0u8; comp_size as usize];
        if reader.read_exact(&mut comp).is_err() {
            return Ok(Xp3IndexResult::EncryptedIndex);
        }
        let mut dec = ZlibDecoder::new(Cursor::new(&comp));
        let mut out = Vec::with_capacity(uncomp_size.min(32 * 1024 * 1024) as usize);
        if dec.read_to_end(&mut out).is_err() {
            return Ok(Xp3IndexResult::EncryptedIndex);
        }
        out
    } else if idx_flag == 0 {
        let raw_size = reader.read_u64::<LittleEndian>()?;
        if raw_size > 256 * 1024 * 1024 {
            return Ok(Xp3IndexResult::EncryptedIndex);
        }
        let mut out = vec![0u8; raw_size as usize];
        if reader.read_exact(&mut out).is_err() {
            return Ok(Xp3IndexResult::EncryptedIndex);
        }
        out
    } else {
        return Ok(Xp3IndexResult::EncryptedIndex);
    };

    let entries = parse_xp3_index_bytes(&index_bytes);
    if entries.is_empty() && !index_bytes.is_empty() {
        return Ok(Xp3IndexResult::EncryptedIndex);
    }
    Ok(Xp3IndexResult::Entries(entries))
}

fn parse_xp3_index_bytes(buf: &[u8]) -> Vec<Xp3Entry> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut pending_yuzu_name: Option<String> = None;

    while pos + 12 <= buf.len() {
        let tag = &buf[pos..pos + 4];
        let chunk_size = u64::from_le_bytes(buf[pos + 4..pos + 12].try_into().unwrap()) as usize;
        pos += 12;
        if chunk_size > buf.len().saturating_sub(pos) {
            break;
        }
        let chunk = &buf[pos..pos + chunk_size];
        pos += chunk_size;

        // YuzuSoft XP3 stores the real UTF-16LE virtual filename in a `Yuzu` chunk immediately
        // before the MD5-named `File` chunk: u32 hash, u16 char_count, UTF-16LE name.
        if tag == b"Yuzu" {
            pending_yuzu_name = parse_yuzu_chunk_name(chunk);
            continue;
        }

        if tag != b"File" {
            pending_yuzu_name = None;
            continue;
        }

        let mut name = String::new();
        let mut encrypted = false;
        let mut orig_size = 0u64;
        let mut segments = Vec::new();

        let mut cpos = 0usize;
        while cpos + 12 <= chunk.len() {
            let stag = &chunk[cpos..cpos + 4];
            let ssize =
                u64::from_le_bytes(chunk[cpos + 4..cpos + 12].try_into().unwrap()) as usize;
            cpos += 12;
            if ssize > chunk.len().saturating_sub(cpos) {
                break;
            }
            let sdata = &chunk[cpos..cpos + ssize];
            cpos += ssize;

            if stag == b"info" && sdata.len() >= 22 {
                let flags = u32::from_le_bytes(sdata[0..4].try_into().unwrap());
                encrypted = (flags & 0x8000_0000) != 0;
                orig_size = u64::from_le_bytes(sdata[4..12].try_into().unwrap());
                let name_len = u16::from_le_bytes(sdata[20..22].try_into().unwrap()) as usize;
                let byte_len = name_len.saturating_mul(2);
                if 22 + byte_len <= sdata.len() {
                    let units: Vec<u16> = sdata[22..22 + byte_len]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    name = String::from_utf16_lossy(&units);
                }
            } else if stag == b"segm" {
                let mut sp = 0usize;
                while sp + 28 <= sdata.len() {
                    let sflags = u32::from_le_bytes(sdata[sp..sp + 4].try_into().unwrap());
                    let offset = u64::from_le_bytes(sdata[sp + 4..sp + 12].try_into().unwrap());
                    let s_orig = u64::from_le_bytes(sdata[sp + 12..sp + 20].try_into().unwrap());
                    let s_pack = u64::from_le_bytes(sdata[sp + 20..sp + 28].try_into().unwrap());
                    segments.push(Xp3Segment {
                        compressed: (sflags & 0x07) != 0,
                        offset,
                        orig_size: s_orig,
                        packed_size: s_pack,
                    });
                    sp += 28;
                }
            }
        }

        if let Some(yuzu_name) = pending_yuzu_name.take() {
            if !yuzu_name.is_empty() && (name.is_empty() || !name.contains('.')) {
                name = yuzu_name;
            }
        }

        if !name.is_empty() && !segments.is_empty() {
            entries.push(Xp3Entry {
                name,
                encrypted,
                orig_size,
                segments,
            });
        }
    }

    entries
}

fn parse_yuzu_chunk_name(chunk: &[u8]) -> Option<String> {
    if chunk.len() < 6 {
        return None;
    }
    let name_len = u16::from_le_bytes([chunk[4], chunk[5]]) as usize;
    let byte_len = name_len.saturating_mul(2);
    if name_len == 0 || 6 + byte_len > chunk.len() {
        return None;
    }
    let units: Vec<u16> = chunk[6..6 + byte_len]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    let trimmed = s.trim_end_matches('\0');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Candidate script discovered from an XP3 archive index (usable by live VFS extraction).
#[derive(Debug, Clone)]
pub struct Xp3ScriptCandidate {
    pub archive_name: String,
    pub archive_path: PathBuf,
    pub internal_path: String,
    pub norm_path: String,
    pub basename: String,
    pub encrypted: bool,
    pub source_id: usize,
}

/// Result of inspecting top-level `.xp3` archives in a Kirikiri game directory for VFS streaming.
#[derive(Debug, Clone)]
pub struct Xp3CandidatePlan {
    pub candidates: Vec<Xp3ScriptCandidate>,
    pub xp3_files: Vec<PathBuf>,
    pub encrypted_index_count: usize,
    pub notes: Vec<String>,
}

/// Enumerate deduplicated candidate `.ks` / `.scn` script paths across all top-level `.xp3`
/// archives in descending patch priority order. Strictly read-only.
pub fn enumerate_xp3_script_candidates(game_dir: &Path) -> Xp3CandidatePlan {
    let mut xp3_files: Vec<(i32, PathBuf)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(game_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("xp3"))
                && has_xp3_magic(&p)
            {
                let prio = xp3_priority(&p);
                xp3_files.push((prio, p));
            }
        }
    }
    xp3_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut candidates = Vec::new();
    let mut encrypted_index_count = 0usize;
    let mut notes = Vec::new();
    let mut seen_vpaths: HashSet<String> = HashSet::new();
    let mut seen_basenames: HashMap<String, usize> = HashMap::new();
    let mut superseded = 0usize;

    for (idx, (_prio, xp3_path)) in xp3_files.iter().enumerate() {
        let source_id = idx + 1;
        let archive_name = xp3_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        let fname_lower = archive_name.to_ascii_lowercase();

        match read_xp3_index(xp3_path) {
            Ok(Xp3IndexResult::Entries(entries)) => {
                let mut script_hits = 0usize;
                let mut enc_hits = 0usize;
                let mut arc_map: BTreeMap<String, Xp3Entry> = BTreeMap::new();
                for entry in entries {
                    let norm = normalize_virtual_path(&entry.name);
                    if !is_candidate_script_path(&norm) || is_system_script_name(&norm) {
                        continue;
                    }
                    script_hits += 1;
                    if entry.encrypted {
                        enc_hits += 1;
                    }
                    let replace = match arc_map.get(&norm) {
                        None => true,
                        Some(old) => old.encrypted && !entry.encrypted,
                    };
                    if replace {
                        arc_map.insert(norm, entry);
                    }
                }
                for (norm, entry) in arc_map {
                    let basename = virtual_basename(&norm).to_owned();
                    if seen_vpaths.contains(&norm) {
                        superseded += 1;
                        continue;
                    }
                    if let Some(&prev_src) = seen_basenames.get(&basename) {
                        if prev_src != source_id {
                            superseded += 1;
                            continue;
                        }
                    }
                    seen_vpaths.insert(norm.clone());
                    seen_basenames.entry(basename.clone()).or_insert(source_id);
                    candidates.push(Xp3ScriptCandidate {
                        archive_name: archive_name.clone(),
                        archive_path: xp3_path.clone(),
                        internal_path: entry.name,
                        norm_path: norm,
                        basename,
                        encrypted: entry.encrypted,
                        source_id,
                    });
                }
                if script_hits > 0 {
                    notes.push(format!(
                        "{fname_lower}: {script_hits} script entries ({enc_hits} flagged encrypted)"
                    ));
                }
            }
            Ok(Xp3IndexResult::EncryptedIndex) => {
                encrypted_index_count += 1;
                if !is_media_only_xp3_name(&fname_lower) {
                    notes.push(format!("{fname_lower}: encrypted/obfuscated XP3 index"));
                }
            }
            Err(e) => {
                encrypted_index_count += 1;
                if !is_media_only_xp3_name(&fname_lower) {
                    notes.push(format!("{fname_lower}: unreadable ({e})"));
                }
            }
        }
    }

    if superseded > 0 {
        notes.push(format!(
            "Patch overlay deduplicated {superseded} superseded base script entries"
        ));
    }

    Xp3CandidatePlan {
        candidates,
        xp3_files: xp3_files.into_iter().map(|(_, p)| p).collect(),
        encrypted_index_count,
        notes,
    }
}

/// Feed a decrypted in-memory Kirikiri `.ks` or M2 PSB/MDF `.scn` buffer directly into
/// `TextCounter` using the exact same validation, bilingual splitting, and noise filters as static
/// scans. Returns `true` if the buffer was recognized as a valid Kirikiri script.
pub fn parse_krkr_script_bytes(vpath: &str, bytes: &[u8], counter: &mut TextCounter) -> bool {
    let norm = normalize_virtual_path(vpath);
    if is_psb_or_mdf(bytes) {
        return extract_psb_scn_dialogue(bytes, counter);
    }
    if let Some(decoded_text) = decode_krkr_text_stream(bytes) {
        parse_ks_script(&decoded_text, counter);
        return true;
    }
    if !looks_like_valid_krkr_script(&norm, bytes) {
        return false;
    }
    let text = decode_bytes(bytes, EncodingHint::Auto);
    parse_ks_script(&text, counter);
    true
}

/// Decode Kirikiri2 / KirikiriZ built-in obfuscated/compressed `TextStream` envelopes:
/// - `FE FE 00 FF FE`: UTF-16LE simple XOR (`c >= 0x20 => c ^= ((c & 0xFE) << 8) ^ 1`)
/// - `FE FE 01 FF FE`: UTF-16LE adjacent bit-pair swap (`((c & 0xAAAA) >> 1) | ((c & 0x5555) << 1)`)
/// - `FE FE 02 FF FE`: `u64 comp_size`, `u64 uncomp_size`, zlib-compressed UTF-16LE payload
pub fn decode_krkr_text_stream(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 5 || bytes[0] != 0xFE || bytes[1] != 0xFE || bytes[3] != 0xFF || bytes[4] != 0xFE
    {
        return None;
    }
    let mode = bytes[2];
    let payload = &bytes[5..];
    match mode {
        0 => {
            let mut units = Vec::with_capacity(payload.len() / 2);
            for chunk in payload.chunks_exact(2) {
                let mut c = u16::from_le_bytes([chunk[0], chunk[1]]);
                if c >= 0x20 {
                    c ^= ((c & 0xFE) << 8) ^ 1;
                }
                units.push(c);
            }
            Some(String::from_utf16_lossy(&units))
        }
        1 => {
            let mut units = Vec::with_capacity(payload.len() / 2);
            for chunk in payload.chunks_exact(2) {
                let c = u16::from_le_bytes([chunk[0], chunk[1]]);
                let dec = ((c & 0xAAAA) >> 1) | ((c & 0x5555) << 1);
                units.push(dec);
            }
            Some(String::from_utf16_lossy(&units))
        }
        2 => {
            if payload.len() < 16 {
                return None;
            }
            let comp_size = u64::from_le_bytes(payload[0..8].try_into().unwrap()) as usize;
            let uncomp_size = u64::from_le_bytes(payload[8..16].try_into().unwrap()) as usize;
            if comp_size > 64 * 1024 * 1024 || uncomp_size > 64 * 1024 * 1024 {
                return None;
            }
            let zdata = payload.get(16..16 + comp_size).unwrap_or(&payload[16..]);
            let mut dec = ZlibDecoder::new(Cursor::new(zdata));
            let mut raw = Vec::with_capacity(uncomp_size.min(16 * 1024 * 1024));
            dec.read_to_end(&mut raw).ok()?;
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        _ => None,
    }
}

/// Extract referenced Kirikiri script storage paths (`.ks`, `.scn`, `.tjs`) from a `.ks` or `.tjs`
/// file for BFS discovery when an `.xp3` index is encrypted.
pub fn extract_krkr_crawl_refs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_ref = |raw: &str| {
        let cleaned = raw.trim().trim_matches(|c| c == '"' || c == '\'' || c == ';');
        let cleaned = cleaned.replace('\\', "/");
        let cleaned = cleaned.trim_start_matches("./");
        if cleaned.is_empty() || cleaned.len() > 160 || cleaned.contains('*') || cleaned.contains('&')
        {
            return;
        }
        let lower = cleaned.to_ascii_lowercase();
        let is_script = lower.ends_with(".ks")
            || lower.ends_with(".scn")
            || lower.ends_with(".ks.scn")
            || lower.ends_with(".tjs");
        if is_script && seen.insert(lower) {
            out.push(cleaned.to_owned());
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();

        // 1. `[jump storage=...]`, `[call storage=...]`, `@jump storage=...`, `@call storage=...`
        if lower.contains("storage=") {
            let mut search = trimmed;
            while let Some(idx) = search.to_ascii_lowercase().find("storage=") {
                let rest = &search[idx + "storage=".len()..];
                let rest_trim = rest.trim_start();
                if let Some(val) = if let Some(s) = rest_trim.strip_prefix('"') {
                    s.find('"').map(|e| &s[..e])
                } else if let Some(s) = rest_trim.strip_prefix('\'') {
                    s.find('\'').map(|e| &s[..e])
                } else {
                    let end = rest_trim
                        .find(|c: char| c.is_whitespace() || c == ']')
                        .unwrap_or(rest_trim.len());
                    Some(&rest_trim[..end])
                } {
                    push_ref(val);
                    // KAG allows omitting `.ks` extension on storage= in [jump]/[call]
                    let v = val.trim();
                    if !v.is_empty() && !v.contains('.') && !v.contains('&') && !v.contains('%') {
                        push_ref(&format!("{v}.ks"));
                    }
                }
                search = &rest[1.min(rest.len())..];
            }
        }

        // 2. `Scripts.execStorage("...")` / `KAGLoadScript("...")` / quoted `.ks`/`.scn`/`.tjs`
        for quote in ['"', '\''] {
            let mut rest = trimmed;
            while let Some(q1) = rest.find(quote) {
                let after = &rest[q1 + 1..];
                let Some(q2) = after.find(quote) else {
                    break;
                };
                let lit = &after[..q2];
                push_ref(lit);
                rest = &after[q2 + 1..];
            }
        }
    }

    out
}

/// Read and decompress an XP3 entry completely in memory.
pub fn read_xp3_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &Xp3Entry,
) -> Result<Vec<u8>, ScanError> {
    if entry.orig_size > 64 * 1024 * 1024 {
        return Err(ScanError::Parse("XP3 script entry too large".into()));
    }
    let mut out = Vec::with_capacity(entry.orig_size as usize);
    for seg in &entry.segments {
        if seg.packed_size > 64 * 1024 * 1024 {
            return Err(ScanError::Parse("XP3 segment too large".into()));
        }
        reader.seek(SeekFrom::Start(seg.offset))?;
        let mut raw = vec![0u8; seg.packed_size as usize];
        reader.read_exact(&mut raw)?;
        if seg.compressed {
            let mut dec = ZlibDecoder::new(Cursor::new(&raw));
            dec.read_to_end(&mut out)
                .map_err(|e| ScanError::Parse(format!("zlib segment error: {e}")))?;
        } else {
            out.extend_from_slice(&raw);
        }
    }
    Ok(out)
}

fn is_psb_or_mdf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PSB\0") || bytes.starts_with(b"mdf\0")
}

fn looks_like_valid_krkr_script(vpath: &str, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if is_psb_or_mdf(bytes) {
        return true;
    }
    if vpath.ends_with(".scn") {
        // Non-PSB .scn is likely encrypted
        return false;
    }
    // Check UTF-16 BOM
    let has_utf16_bom = bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);
    // Check for high ratio of control bytes (encrypted binary)
    let sample = &bytes[..bytes.len().min(2048)];
    if !has_utf16_bom {
        let ctrl = sample
            .iter()
            .filter(|&&b| b < 0x20 && b != b'\r' && b != b'\n' && b != b'\t')
            .count();
        if ctrl * 10 >= sample.len() {
            return false;
        }
    }

    // Decode a prefix and verify it is genuine text rather than XOR-obfuscated binary
    let decoded = decode_bytes(sample, EncodingHint::Auto);
    if sample.len() >= 256 && !decoded.contains('\n') && !decoded.contains('\r') {
        return false;
    }
    let mut total = 0usize;
    let mut repl = 0usize;
    let mut pua = 0usize;
    let mut hw_kana = 0usize;
    let mut rare_cjk = 0usize;
    let mut supplementary = 0usize;
    let mut han = 0usize;
    let mut hiragana = 0usize;
    let mut cjk_punct = 0usize;

    for c in decoded.chars() {
        if c.is_whitespace() {
            continue;
        }
        total += 1;
        if (c as u32) > 0xFFFF {
            supplementary += 1;
            continue;
        }
        match c {
            '\u{FFFD}' => repl += 1,
            '\u{E000}'..='\u{F8FF}' => pua += 1,
            '\u{FF61}'..='\u{FF9F}' => hw_kana += 1,
            '\u{3400}'..='\u{4DBF}' | '\u{F900}'..='\u{FAFF}' => rare_cjk += 1,
            '\u{3041}'..='\u{3096}' => hiragana += 1,
            '\u{4E00}'..='\u{9FFF}' => han += 1,
            '「' | '」' | '『' | '』' | '、' | '。' | '，' | '！' | '？' | '…' | '―' | '—'
            | '（' | '）' | '：' | '；' => cjk_punct += 1,
            _ => {}
        }
    }

    if total == 0 {
        return true;
    }
    // XOR-obfuscated .ks files decode as replacement-char / PUA / Plane-2 / halfwidth-kana soup
    if supplementary > 0
        || repl * 25 > total
        || pua * 40 > total
        || hw_kana * 10 > total
        || rare_cjk * 10 > total
    {
        return false;
    }
    // XOR-encrypted text decoded as GBK yields dense Hanzi with zero Hiragana and zero CJK punctuation
    if han >= 40 && hiragana == 0 && cjk_punct == 0 {
        return false;
    }
    // Also reject XOR'd UTF-16LE / XOR'd Shift-JIS where NUL/ASCII became dense symbol soup
    let tilde_or_paren = decoded
        .chars()
        .filter(|&c| matches!(c, '~' | ')' | '}' | '､'))
        .count();
    if total >= 40 && tilde_or_paren * 8 > total {
        return false;
    }
    let weird_ascii_punct = decoded
        .chars()
        .filter(|&c| {
            matches!(
                c,
                '!' | '$' | '%' | '&' | '*' | '+' | '<' | '=' | '>' | '^' | '`' | '|' | '\\' | '#'
            )
        })
        .count();
    if total >= 40 && weird_ascii_punct * 8 > total && hiragana == 0 && cjk_punct == 0 {
        return false;
    }
    true
}

/// Clean and count dialogue lines from a KAG / Kirikiri / TyranoScript `.ks` script.
pub fn parse_ks_script(text: &str, counter: &mut TextCounter) {
    let mut in_script_block = false;
    let mut in_macro_block = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let lower = trimmed.to_ascii_lowercase();

        // Track [iscript]..[endscript] and [macro]..[endmacro] blocks
        if lower.starts_with("[iscript") || lower.starts_with("@iscript") {
            in_script_block = true;
            continue;
        }
        if lower.starts_with("[endscript") || lower.starts_with("@endscript") {
            in_script_block = false;
            continue;
        }
        if in_script_block {
            continue;
        }

        if lower.starts_with("[macro") || lower.starts_with("@macro") {
            in_macro_block = true;
            continue;
        }
        if lower.starts_with("[endmacro") || lower.starts_with("@endmacro") {
            in_macro_block = false;
            continue;
        }
        if in_macro_block {
            continue;
        }

        // Skip comments, labels, command lines, and Kirikiri speaker directives (#Name)
        if trimmed.starts_with(';')
            || trimmed.starts_with('*')
            || trimmed.starts_with('@')
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
        {
            continue;
        }

        // Strip inline [tag ...] directives while preserving ruby base text and [ch text="..."]
        let cleaned = strip_ks_tags(trimmed);
        if !cleaned.is_empty() {
            counter.push_line(&cleaned);
        }
    }
}

/// Strip Kirikiri `[tag ...]` inline tags while preserving `[ruby]` base text and `[ch text="..."]`.
pub fn strip_ks_tags(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if chars[i] == '[' {
            // Escaped literal `[[` -> `[`
            if i + 1 < chars.len() && chars[i + 1] == '[' {
                out.push('[');
                i += 2;
                continue;
            }
            // Find matching closing `]`, respecting quotes
            let start = i + 1;
            let mut j = start;
            let mut in_quote: Option<char> = None;
            while j < chars.len() {
                let c = chars[j];
                if let Some(q) = in_quote {
                    if c == q {
                        in_quote = None;
                    }
                } else if c == '"' || c == '\'' {
                    in_quote = Some(c);
                } else if c == ']' {
                    break;
                }
                j += 1;
            }
            if j < chars.len() && chars[j] == ']' {
                let tag_body: String = chars[start..j].iter().collect();
                let tag_trimmed = tag_body.trim();
                let tag_name = tag_trimmed
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if tag_name == "r" || tag_name == "br" {
                    if !out.is_empty() && !out.ends_with(' ') {
                        out.push(' ');
                    }
                } else if tag_name == "ruby" {
                    // Some macros encode `[ruby text="ふり" base="漢字"]` or `[ruby text="ふり" char="漢"]`
                    if let Some(base) = extract_tag_attr(tag_trimmed, "base")
                        .or_else(|| extract_tag_attr(tag_trimmed, "char"))
                    {
                        out.push_str(&base);
                    }
                } else if tag_name == "ch" {
                    if let Some(txt) = extract_tag_attr(tag_trimmed, "text") {
                        out.push_str(&txt);
                    }
                }
                i = j + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    out.trim().to_owned()
}

fn extract_tag_attr(tag_body: &str, attr_name: &str) -> Option<String> {
    let lower = tag_body.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let pos = lower.find(&needle)?;
    let rest = &tag_body[pos + needle.len()..];
    let rest = rest.trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].to_owned())
    } else if let Some(stripped) = rest.strip_prefix('\'') {
        let end = stripped.find('\'')?;
        Some(stripped[..end].to_owned())
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        Some(rest[..end].to_owned())
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust M2 PSB / MDF (.scn) string-table extractor for KirikiriZ scripts
// ---------------------------------------------------------------------------

fn extract_psb_scn_dialogue(raw: &[u8], counter: &mut TextCounter) -> bool {
    let owned: Vec<u8>;
    let psb = if raw.starts_with(b"mdf\0") {
        if raw.len() < 10 {
            return false;
        }
        let mut dec = ZlibDecoder::new(Cursor::new(&raw[8..]));
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_err() {
            return false;
        }
        owned = out;
        &owned[..]
    } else {
        raw
    };

    if !psb.starts_with(b"PSB\0") || psb.len() < 40 {
        return false;
    }

    let version = u16::from_le_bytes([psb[4], psb[5]]);
    let encrypt = u16::from_le_bytes([psb[6], psb[7]]);
    if encrypt != 0 || version < 2 || version > 4 {
        return false;
    }

    // Header layout for PSB v2/v3/v4:
    // 0x00: "PSB\0"
    // 0x04: version (u16), encrypt (u16)
    // 0x08: offset_encrypt (u32)
    // 0x0C: offset_names (u32)
    // 0x10: offset_strings (u32) -- integer array of string offsets
    // 0x14: offset_strings_data (u32) -- null-terminated UTF-8 strings blob
    // 0x18: offset_chunk_offsets (u32)
    // 0x1C: offset_chunk_lengths (u32)
    // 0x20: offset_chunk_data (u32)
    // 0x24: offset_entries (u32)
    let off_strings = u32::from_le_bytes(psb[0x10..0x14].try_into().unwrap()) as usize;
    let off_strings_data = u32::from_le_bytes(psb[0x14..0x18].try_into().unwrap()) as usize;

    if off_strings >= psb.len() || off_strings_data >= psb.len() {
        return false;
    }

    let Some(str_offsets) = read_psb_int_array(psb, off_strings) else {
        return false;
    };

    // Collect PSB string-table dialogue entries and deduplicate within this file ignoring
    // whitespace (KirikiriZ PSB tables often store both a `\u{3000}` line-wrapped textbox copy
    // and an unwrapped/bilingual backlog copy of the exact same sentence!).
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut bilingual_candidates: Vec<(String, String, String)> = Vec::new();
    let mut mono_candidates: Vec<String> = Vec::new();

    for rel_off in str_offsets {
        let start = off_strings_data.saturating_add(rel_off as usize);
        if start >= psb.len() {
            continue;
        }
        let end = memchr::memchr(0, &psb[start..])
            .map(|i| start + i)
            .unwrap_or(psb.len());
        let slice = &psb[start..end];
        if slice.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(slice) else {
            continue;
        };
        let cleaned = clean_psb_text(s);
        if cleaned.is_empty() || !is_psb_dialogue_string(&cleaned, &mut seen_names) {
            continue;
        }
        if let Some((cn_part, jp_part)) = crate::count::split_bilingual_line(&cleaned) {
            bilingual_candidates.push((cleaned, cn_part, jp_part));
        } else {
            mono_candidates.push(cleaned);
        }
    }

    let strip_ws = |s: &str| -> String { s.chars().filter(|c| !c.is_whitespace()).collect() };
    let mut seen_in_file: HashSet<String> = HashSet::new();

    // Process bilingual entries first so their JP half suppresses any `\u{3000}`-wrapped JP duplicate
    for (raw_bilingual, cn_part, jp_part) in bilingual_candidates {
        let jp_key = strip_ws(&jp_part);
        let cn_key = strip_ws(&cn_part);
        if jp_key.chars().count() > 6 && !seen_in_file.insert(jp_key) {
            continue;
        }
        if cn_key.chars().count() > 6 {
            seen_in_file.insert(cn_key);
        }
        counter.push_line(&raw_bilingual);
    }

    for mono in mono_candidates {
        let key = strip_ws(&mono);
        if key.chars().count() > 6 && !seen_in_file.insert(key) {
            continue;
        }
        counter.push_line(&mono);
    }

    true
}

fn read_psb_int_array(buf: &[u8], pos: usize) -> Option<Vec<u64>> {
    if pos >= buf.len() {
        return None;
    }
    let tag = buf[pos];
    // PSB integer array tags: 0x0D..=0x14 -> count width = (tag - 0x0C) bytes (1..8)
    if !(0x0D..=0x14).contains(&tag) {
        return None;
    }
    let count_width = (tag - 0x0C) as usize;
    let mut p = pos + 1;
    if p + count_width + 1 > buf.len() {
        return None;
    }
    let count = read_le_uint(&buf[p..p + count_width]) as usize;
    p += count_width;

    let elem_tag = buf[p];
    p += 1;
    if !(0x0D..=0x14).contains(&elem_tag) {
        return None;
    }
    let elem_width = (elem_tag - 0x0C) as usize;
    if count > 2_000_000 || p + count.saturating_mul(elem_width) > buf.len() {
        return None;
    }

    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_le_uint(&buf[p..p + elem_width]));
        p += elem_width;
    }
    Some(out)
}

fn read_le_uint(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        val |= (b as u64) << (i * 8);
    }
    val
}

pub fn clean_psb_text(s: &str) -> String {
    // Strip `%f...;`, `%r;`, `%138;`, `%+20;`, `\n`, and KirikiriZ `[base/ruby]` annotations (keeping base!)
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && (chars[i + 1] == 'n' || chars[i + 1] == 'r') {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            i += 2;
            continue;
        }
        if chars[i] == '%' && i + 1 < chars.len() {
            if let Some(semi) = chars[i + 1..].iter().position(|&c| c == ';') {
                if (1..=16).contains(&semi)
                    && chars[i + 1..i + 1 + semi].iter().all(|&c| {
                        c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_')
                    })
                {
                    i += 1 + semi + 1;
                    continue;
                }
            }
        }
        if chars[i] == '[' {
            if let Some(close) = chars[i + 1..].iter().position(|&c| c == ']') {
                let inner: String = chars[i + 1..i + 1 + close].iter().collect();
                if let Some(slash) = inner.find('/') {
                    // `[漢字/かんじ]` -> keep `漢字`
                    out.push_str(&inner[..slash]);
                    i += close + 2;
                    continue;
                }
                // Strip embedded KAG command tags like `[bgm stop time=2000]` or `[msgoff]`
                let trimmed_inner = inner.trim();
                let is_kag_tag = trimmed_inner
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '@' || c == '*')
                    || trimmed_inner.contains('=')
                    || trimmed_inner.contains(" delete")
                    || matches!(trimmed_inner, "黒" | "白");
                if is_kag_tag {
                    i += close + 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out.trim().to_owned()
}

pub fn is_psb_dialogue_string(s: &str, _seen: &mut HashSet<String>) -> bool {
    // PSB string tables contain many ASCII identifiers/commands; keep CJK sentences/interjections
    // or multi-word English dialogue, while skipping bare single-token speaker/tag identifiers.
    if !s.chars().any(crate::count::is_cjk) {
        return crate::count::is_likely_dialogue(s) && s.split_whitespace().count() >= 3;
    }
    // Reject obvious PSB metadata strings (like `声/キャラ名`, `se:...`, `bgm:...`)
    if s.starts_with("se:") || s.starts_with("bgm:") || s.starts_with("bg:") {
        return false;
    }
    // Reject short speaker-name-only entries (no punctuation/quotes and <= 4 chars) unless they look like interjections
    let has_sent_punct = s.chars().any(|c| {
        matches!(
            c,
            '「' | '」' | '『' | '』' | '（' | '）' | '。' | '、' | '，' | '！' | '？' | '…' | '―'
        )
    });
    if !has_sent_punct {
        let len = s.chars().count();
        if len <= 4 {
            // Keep short hiragana/interjections like `うん`, `はい`, `えっ`, `ああ`, `嗯`, `啊`
            let all_kana_or_interj = s.chars().all(|c| {
                matches!(c, '\u{3040}'..='\u{309F}' | '嗯' | '啊' | '哦' | '唔' | '喂' | '是' | '好' | '不')
            });
            return all_kana_or_interj;
        }
        // Reject bare Katakana speaker/UI labels (e.g. `ロゴクリック`, `アリアンナ`)
        if len <= 8
            && s.chars()
                .all(|c| matches!(c, '\u{30A0}'..='\u{30FF}' | '　' | ' '))
        {
            return false;
        }
        // Reject bare NPC speaker labels ending with fullwidth/ASCII speaker-index suffixes
        // (e.g. `男子学生Ｃ`, `女子生徒Ａ`, `男子クラスメイトＢ`, `店員１`, `客Ｂ`, `男の子2`).
        if len <= 12 && is_indexed_speaker_label(s) {
            return false;
        }
    }
    true
}

fn is_speaker_index_char(c: char) -> bool {
    matches!(
        c,
        '\u{FF21}'..='\u{FF3A}' | '\u{FF10}'..='\u{FF19}' | 'A'..='Z' | '0'..='9'
    )
}

fn is_indexed_speaker_label(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 2 || chars.len() > 12 {
        return false;
    }
    // Count trailing 1..=2 speaker-index chars (`Ａ`..`Ｚ`, `０`..`９`, `A`..`Z`, `0`..`9`)
    let mut suffix_len = 0usize;
    while suffix_len < chars.len() && is_speaker_index_char(chars[chars.len() - 1 - suffix_len]) {
        suffix_len += 1;
    }
    if suffix_len == 0 || suffix_len > 2 {
        return false;
    }
    let prefix_slice = &chars[..chars.len() - suffix_len];
    // Allow optional space/fullwidth-space right before the index suffix, then require a CJK char
    let prefix_end = prefix_slice
        .iter()
        .rposition(|&c| c != ' ' && c != '\u{3000}')
        .map(|idx| idx + 1)
        .unwrap_or(0);
    if prefix_end == 0 {
        return false;
    }
    let prefix = &prefix_slice[..prefix_end];
    let last_prefix = prefix[prefix.len() - 1];
    // Prefix must end with a CJK/name character and contain no internal whitespace
    let ends_cjk = crate::count::is_cjk(last_prefix) || matches!(last_prefix, 'ー' | '々');
    let has_internal_ws = prefix.iter().any(|c| c.is_whitespace());
    ends_cjk && !has_internal_ws && prefix.iter().any(|&c| crate::count::is_cjk(c))
}
