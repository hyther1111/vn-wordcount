//! Pure-Rust Debonosu Works (`.pak` + compiled Lua 5.1 `.scb`) scanner.
//!
//! Strictly read-only and in-memory:
//! - Parses Debonosu `PAK\0` archives (raw-deflate directory tree & file entries).
//! - Applies archive override priority (`loose script/*.scb` > `patch*.pak` > `*_ex.pak` > `game.pak`)
//!   so overlapping virtual script paths are overlaid rather than double-counted.
//! - Ignores backup files (`*.bak`) and backup/patch-staging directories (`patch_files`, `补丁`, `backup`, etc.).
//! - Parses Lua 5.1 bytecode (`.scb`) in memory and extracts dialogue, narration, and choices passed to
//!   Debonosu text/choice calls (`_text`, `text`, `Message`, `select`, etc.), stripping color/control tags
//!   and excluding speaker-only `name(...)` calls, labels, and asset identifiers.

use crate::count::{detect_legacy_encoding_for_corpus, TextCounter};
use crate::engines::EngineScanner;
use crate::{
    is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus,
};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const PAK_MAGIC: &[u8; 4] = b"PAK\0";
const LUA51_MAGIC: &[u8; 6] = b"\x1bLua\x51\x00";
const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 500_000;
const MAX_DIR_DEPTH: usize = 32;

pub struct DebonosuScanner;

/// Metadata for a single file entry inside a Debonosu Works `.pak` archive.
#[derive(Debug, Clone)]
pub struct DebonosuPakEntry {
    pub path: String,
    pub offset: u64,
    pub unpacked_size: u64,
    pub packed_size: u64,
    pub attrs: u32,
}

/// Parsed Debonosu Works `.pak` archive index.
#[derive(Debug, Clone)]
pub struct DebonosuPakArchive {
    pub version: u16,
    pub data_start: u64,
    pub entries: Vec<DebonosuPakEntry>,
}

impl EngineScanner for DebonosuScanner {
    fn id(&self) -> &'static str {
        "debonosu"
    }

    fn display_name(&self) -> &'static str {
        "Debonosu Works"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let Ok(rd) = std::fs::read_dir(game_dir) else {
            return None;
        };

        let mut valid_pak_count = 0usize;
        let mut has_game_pak = false;
        let mut has_companion_pak = false;
        let mut has_lua_dll = false;
        let mut has_scb_in_pak = false;

        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".bak") {
                continue;
            }
            if matches!(
                lower.as_str(),
                "lua5.1.dll" | "lua51.dll" | "lua5.2.dll" | "lua5.3.dll"
            ) {
                has_lua_dll = true;
                continue;
            }
            if !lower.ends_with(".pak") {
                continue;
            }
            if has_debonosu_pak_header(&path) {
                valid_pak_count += 1;
                if lower == "game.pak" || lower == "script.pak" {
                    has_game_pak = true;
                } else if matches!(
                    lower.as_str(),
                    "bmp.pak"
                        | "sprite.pak"
                        | "voice.pak"
                        | "sound.pak"
                        | "mesh.pak"
                        | "patch.pak"
                ) || lower.ends_with("_ex.pak")
                {
                    has_companion_pak = true;
                }
                if !has_scb_in_pak && !(has_game_pak && (has_companion_pak || has_lua_dll)) {
                    if let Ok(mut f) = File::open(&path) {
                        if let Ok(arc) = read_debonosu_pak_index(&mut f) {
                            if arc
                                .entries
                                .iter()
                                .any(|e| e.path.to_ascii_lowercase().ends_with(".scb"))
                            {
                                has_scb_in_pak = true;
                            }
                        }
                    }
                }
            }
        }

        if valid_pak_count == 0 {
            return None;
        }

        if (has_game_pak && (has_companion_pak || has_lua_dll || has_scb_in_pak))
            || (valid_pak_count >= 2 && (has_lua_dll || has_companion_pak))
            || has_scb_in_pak
        {
            Some(EngineConfidence::Exact)
        } else {
            Some(EngineConfidence::High)
        }
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        // Collect top-level .pak files only (ignoring *.bak and subdirectories like patch_files/, 补丁/, backup/)
        let mut pak_files: Vec<(i32, PathBuf)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(game_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".bak") || !lower.ends_with(".pak") {
                    continue;
                }
                if has_debonosu_pak_header(&p) {
                    pak_files.push((pak_priority(&lower), p));
                }
            }
        }
        // Higher priority first; deterministic tie-breaker by filename descending
        pak_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        enum ScbSource {
            Loose(PathBuf),
            Pak {
                archive_path: PathBuf,
                data_start: u64,
                entry: DebonosuPakEntry,
            },
        }

        // Virtual path -> highest-priority source (loose > patch*.pak > *_ex.pak > game.pak)
        let mut scripts: BTreeMap<String, ScbSource> = BTreeMap::new();
        let mut superseded_count = 0usize;
        let mut unreadable_archives = 0usize;
        let mut notes: Vec<String> = Vec::new();

        // 1. Loose .scb files in game_dir / script/ (highest priority, excluding backup & patch staging dirs)
        let mut loose_scbs: Vec<PathBuf> = Vec::new();
        for entry in WalkDir::new(game_dir)
            .max_depth(2)
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || (!is_ignored_dir_name(e.path()) && !is_debonosu_ignored_dir(e.path()))
            })
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.into_path();
            if p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("scb"))
            {
                loose_scbs.push(p);
            }
        }
        loose_scbs.sort();
        for p in loose_scbs {
            let rel = p
                .strip_prefix(game_dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned();
            let norm = normalize_vpath(&rel);
            if scripts.contains_key(&norm) {
                superseded_count += 1;
            } else {
                scripts.insert(norm, ScbSource::Loose(p));
            }
        }

        // 2. Top-level .pak archives in descending priority order
        for (_prio, pak_path) in &pak_files {
            let fname_lower = pak_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let archive = match File::open(pak_path)
                .map_err(ScanError::from)
                .and_then(|mut f| read_debonosu_pak_index(&mut f))
            {
                Ok(a) => a,
                Err(e) => {
                    unreadable_archives += 1;
                    notes.push(format!("{fname_lower}: unreadable PAK index ({e})"));
                    continue;
                }
            };

            let mut scb_hits = 0usize;
            for entry in archive.entries {
                let norm = normalize_vpath(&entry.path);
                if !norm.ends_with(".scb") {
                    continue;
                }
                scb_hits += 1;
                if scripts.contains_key(&norm) {
                    superseded_count += 1;
                    continue;
                }
                scripts.insert(
                    norm,
                    ScbSource::Pak {
                        archive_path: pak_path.clone(),
                        data_start: archive.data_start,
                        entry,
                    },
                );
            }
            if scb_hits > 0 {
                notes.push(format!("{fname_lower}: {scb_hits} .scb script entries"));
            }
        }

        if superseded_count > 0 {
            notes.push(format!(
                "Archive overlay deduplicated {superseded_count} superseded .scb entries"
            ));
        }

        // 3. Extract raw dialogue byte slices from every .scb first so we can detect corpus encoding accurately
        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut files_scanned = 0usize;
        let mut files_skipped = unreadable_archives;
        let mut raw_dialogue_lines: Vec<Vec<u8>> = Vec::new();

        for (_vpath, src) in scripts {
            let bytes = match src {
                ScbSource::Loose(p) => match std::fs::read(&p) {
                    Ok(b) => b,
                    Err(_) => {
                        files_skipped += 1;
                        continue;
                    }
                },
                ScbSource::Pak {
                    archive_path,
                    data_start,
                    entry,
                } => {
                    let f = match open_files.entry(archive_path.clone()) {
                        std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                        std::collections::btree_map::Entry::Vacant(v) => {
                            match File::open(&archive_path) {
                                Ok(file) => v.insert(file),
                                Err(_) => {
                                    files_skipped += 1;
                                    continue;
                                }
                            }
                        }
                    };
                    match read_debonosu_pak_entry_bytes(f, data_start, &entry) {
                        Ok(b) => b,
                        Err(_) => {
                            files_skipped += 1;
                            continue;
                        }
                    }
                }
            };

            if let Some(lines) = extract_scb_dialogue_bytes(&bytes) {
                files_scanned += 1;
                raw_dialogue_lines.extend(lines);
            } else {
                files_skipped += 1;
            }
        }

        // 4. Decode extracted dialogue lines using UTF-8 check or corpus-level CJK encoding detection
        let sample_refs: Vec<&[u8]> = raw_dialogue_lines
            .iter()
            .map(|v| v.as_slice())
            .collect();
        let is_corpus_utf8 = !raw_dialogue_lines.is_empty()
            && raw_dialogue_lines
                .iter()
                .filter(|b| b.iter().any(|&x| x >= 0x80))
                .take(200)
                .all(|b| std::str::from_utf8(b).is_ok());
        let legacy_enc = if is_corpus_utf8 {
            None
        } else {
            Some(detect_legacy_encoding_for_corpus(&sample_refs))
        };

        let mut counter = TextCounter::new();
        for raw in &raw_dialogue_lines {
            let decoded = if let Some(enc) = legacy_enc {
                enc.decode(raw).0.into_owned()
            } else {
                String::from_utf8_lossy(raw).into_owned()
            };
            let cleaned = clean_debonosu_text(&decoded);
            if !cleaned.is_empty() {
                counter.push_line(&cleaned);
            }
        }

        let status = if counter.total_chars_no_punct > 0 {
            if unreadable_archives > 0 {
                ScanStatus::PartialEncrypted
            } else {
                ScanStatus::Supported
            }
        } else if !pak_files.is_empty() {
            ScanStatus::EncryptedUnsupported
        } else {
            ScanStatus::Unknown
        };

        Ok(ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            status,
            files_scanned,
            files_skipped,
            &counter,
            opts,
            notes,
        ))
    }
}

fn is_debonosu_ignored_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower == "patch_files" || lower == "doc" || lower == "license" || lower == "movie" || lower == "music"
}

fn normalize_vpath(path: &str) -> String {
    path.replace('\\', "/")
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

fn pak_priority(name_lower: &str) -> i32 {
    if name_lower == "game.pak" || name_lower == "script.pak" || name_lower == "data.pak" {
        return 0;
    }
    if name_lower == "patch.pak" {
        return 100;
    }
    if let Some(rest) = name_lower.strip_prefix("patch") {
        if let Some(num) = rest.strip_suffix(".pak") {
            let digits = num.trim_start_matches('_');
            if let Ok(n) = digits.parse::<i32>() {
                return 100 + n;
            }
        }
    }
    if name_lower.contains("patch")
        || name_lower.contains("_chs")
        || name_lower.contains("_cht")
        || name_lower.contains("_cn")
        || name_lower.contains("_tc")
    {
        return 80;
    }
    if name_lower.ends_with("_ex.pak") {
        return 50;
    }
    20
}

/// Fast header check for Debonosu Works `PAK\0` archives (rejecting NW.js/Chrome/Unreal `.pak`).
pub fn has_debonosu_pak_header(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if file_len < 0x28 {
        return false;
    }
    let mut hdr = [0u8; 0x28];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    if &hdr[0..4] != PAK_MAGIC {
        return false;
    }
    let header_size = u16::from_le_bytes([hdr[4], hdr[5]]);
    let version = u16::from_le_bytes([hdr[6], hdr[7]]);
    if !(0x10..=0x40).contains(&header_size) || !(2..=10).contains(&version) {
        return false;
    }
    let info_offset = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let info_hdr_size = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let Some(idx_start) = (header_size as u64)
        .checked_add(info_offset)
        .and_then(|v| v.checked_add(info_hdr_size))
    else {
        return false;
    };
    idx_start < file_len
}

/// Parse a Debonosu Works `PAK\0` archive index in memory.
pub fn read_debonosu_pak_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<DebonosuPakArchive, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 0x28 {
        return Err(ScanError::Parse("Debonosu PAK file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 0x28];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..4] != PAK_MAGIC {
        return Err(ScanError::Parse("invalid Debonosu PAK magic".into()));
    }

    let header_size = u16::from_le_bytes([hdr[4], hdr[5]]) as u64;
    let version = u16::from_le_bytes([hdr[6], hdr[7]]);
    if header_size < 0x10 || !(2..=10).contains(&version) {
        return Err(ScanError::Parse(format!(
            "unsupported Debonosu PAK header_size={header_size:#x}, version={version}"
        )));
    }

    let info_offset = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let info_hdr_size = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let root_count = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;
    let unpacked_idx_size = u32::from_le_bytes(hdr[28..32].try_into().unwrap()) as usize;
    let packed_idx_size = u64::from_le_bytes(hdr[32..40].try_into().unwrap());

    let idx_start = header_size
        .checked_add(info_offset)
        .and_then(|v| v.checked_add(info_hdr_size))
        .ok_or_else(|| ScanError::Parse("PAK index offset overflow".into()))?;
    let data_start = idx_start
        .checked_add(packed_idx_size)
        .ok_or_else(|| ScanError::Parse("PAK data offset overflow".into()))?;

    if idx_start > file_len
        || data_start > file_len
        || packed_idx_size as usize > MAX_INDEX_BYTES
        || unpacked_idx_size > MAX_INDEX_BYTES
    {
        return Err(ScanError::Parse("PAK index bounds out of range".into()));
    }

    reader.seek(SeekFrom::Start(idx_start))?;
    let mut raw_idx = vec![0u8; packed_idx_size as usize];
    reader.read_exact(&mut raw_idx)?;

    let idx_bytes = inflate_debonosu_block(&raw_idx, unpacked_idx_size)?;
    let mut entries = Vec::new();
    let mut pos = 0usize;
    parse_pak_tree(&idx_bytes, &mut pos, root_count, "", 0, &mut entries)?;

    Ok(DebonosuPakArchive {
        version,
        data_start,
        entries,
    })
}

fn inflate_debonosu_block(raw: &[u8], expected_unpacked: usize) -> Result<Vec<u8>, ScanError> {
    if raw.is_empty() && expected_unpacked == 0 {
        return Ok(Vec::new());
    }
    // Primary: raw deflate (standard Debonosu PAK compression, even when packed slot == unpacked size)
    {
        let mut dec = DeflateDecoder::new(Cursor::new(raw));
        let mut out = Vec::with_capacity(expected_unpacked.min(4 * 1024 * 1024));
        if dec.read_to_end(&mut out).is_ok()
            && (expected_unpacked == 0 || out.len() == expected_unpacked)
        {
            return Ok(out);
        }
    }
    // Secondary: zlib-wrapped deflate
    {
        let mut dec = ZlibDecoder::new(Cursor::new(raw));
        let mut out = Vec::with_capacity(expected_unpacked.min(4 * 1024 * 1024));
        if dec.read_to_end(&mut out).is_ok()
            && (expected_unpacked == 0 || out.len() == expected_unpacked)
        {
            return Ok(out);
        }
    }
    // Fallback: uncompressed block
    if raw.len() == expected_unpacked {
        return Ok(raw.to_vec());
    }
    Err(ScanError::Parse(
        "failed to decompress Debonosu PAK block".into(),
    ))
}

fn parse_pak_tree(
    buf: &[u8],
    pos: &mut usize,
    count: usize,
    prefix: &str,
    depth: usize,
    out: &mut Vec<DebonosuPakEntry>,
) -> Result<(), ScanError> {
    if depth > MAX_DIR_DEPTH {
        return Err(ScanError::Parse("PAK directory nesting too deep".into()));
    }
    for _ in 0..count {
        if out.len() >= MAX_ENTRIES {
            return Err(ScanError::Parse("PAK entry count limit exceeded".into()));
        }
        if *pos + 52 > buf.len() {
            return Err(ScanError::Parse("truncated Debonosu PAK entry".into()));
        }
        let offset = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
        let unpacked_size = u64::from_le_bytes(buf[*pos + 8..*pos + 16].try_into().unwrap());
        let packed_size = u64::from_le_bytes(buf[*pos + 16..*pos + 24].try_into().unwrap());
        let attrs = u32::from_le_bytes(buf[*pos + 24..*pos + 28].try_into().unwrap());
        // Bytes +28..+52 are three Windows FILETIME timestamps (created, accessed, modified)
        *pos += 52;

        let nul_rel = memchr::memchr(0, &buf[*pos..])
            .ok_or_else(|| ScanError::Parse("unterminated filename in Debonosu PAK".into()))?;
        let name_bytes = &buf[*pos..*pos + nul_rel];
        *pos += nul_rel + 1;

        let name = if let Ok(s) = std::str::from_utf8(name_bytes) {
            s.to_owned()
        } else {
            encoding_rs::SHIFT_JIS.decode(name_bytes).0.into_owned()
        };
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };

        if (attrs & 0x10) != 0 {
            // Directory entry: `unpacked_size` holds child entry count
            let child_count = usize::try_from(unpacked_size)
                .map_err(|_| ScanError::Parse("invalid PAK directory child count".into()))?;
            parse_pak_tree(buf, pos, child_count, &full, depth + 1, out)?;
        } else {
            out.push(DebonosuPakEntry {
                path: full,
                offset,
                unpacked_size,
                packed_size,
                attrs,
            });
        }
    }
    Ok(())
}

/// Read and decompress a single file entry from a Debonosu Works `.pak` archive in memory.
pub fn read_debonosu_pak_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    data_start: u64,
    entry: &DebonosuPakEntry,
) -> Result<Vec<u8>, ScanError> {
    if entry.packed_size as usize > MAX_ENTRY_BYTES || entry.unpacked_size as usize > MAX_ENTRY_BYTES
    {
        return Err(ScanError::Parse("Debonosu PAK entry too large".into()));
    }
    let abs_off = data_start
        .checked_add(entry.offset)
        .ok_or_else(|| ScanError::Parse("Debonosu PAK entry offset overflow".into()))?;
    reader.seek(SeekFrom::Start(abs_off))?;
    let mut raw = vec![0u8; entry.packed_size as usize];
    reader.read_exact(&mut raw)?;

    if entry.packed_size == entry.unpacked_size && (entry.attrs & 0x02) == 0 {
        // Still try inflate if raw does not look uncompressed? Standard Debonosu stores raw when packed == unpacked,
        // unless compressed payload happened to equal unpacked length.
        if raw.starts_with(LUA51_MAGIC) {
            return Ok(raw);
        }
        if let Ok(dec) = inflate_debonosu_block(&raw, entry.unpacked_size as usize) {
            return Ok(dec);
        }
        return Ok(raw);
    }

    inflate_debonosu_block(&raw, entry.unpacked_size as usize)
}

// ---------------------------------------------------------------------------
// Lua 5.1 Bytecode (`.scb`) Dialogue & Choice Extractor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum LuaConst {
    Nil,
    Other,
    Str(Vec<u8>),
}

#[derive(Debug, Clone)]
struct LuaProto {
    code: Vec<u32>,
    consts: Vec<LuaConst>,
    protos: Vec<LuaProto>,
}

struct LuaReader<'a> {
    buf: &'a [u8],
    pos: usize,
    int_sz: usize,
    size_t_sz: usize,
    inst_sz: usize,
    num_sz: usize,
    little_endian: bool,
}

impl<'a> LuaReader<'a> {
    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_uint(&mut self, width: usize) -> Option<u64> {
        let slice = self.buf.get(self.pos..self.pos.checked_add(width)?)?;
        self.pos += width;
        let mut val = 0u64;
        if self.little_endian {
            for (i, &b) in slice.iter().enumerate() {
                if i < 8 {
                    val |= (b as u64) << (i * 8);
                }
            }
        } else {
            for &b in slice {
                val = (val << 8) | (b as u64);
            }
        }
        Some(val)
    }

    fn read_int(&mut self) -> Option<usize> {
        usize::try_from(self.read_uint(self.int_sz)?).ok()
    }

    fn read_size_t(&mut self) -> Option<usize> {
        usize::try_from(self.read_uint(self.size_t_sz)?).ok()
    }

    fn read_string(&mut self) -> Option<Vec<u8>> {
        let len = self.read_size_t()?;
        if len == 0 {
            return Some(Vec::new());
        }
        if len > MAX_ENTRY_BYTES {
            return None;
        }
        let slice = self.buf.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
        Some(trimmed.to_vec())
    }

    fn read_proto(&mut self, depth: usize) -> Option<LuaProto> {
        if depth > 64 {
            return None;
        }
        let _source = self.read_string()?;
        let _line_defined = self.read_int()?;
        let _last_line_defined = self.read_int()?;
        // nups, numparams, is_vararg, maxstacksize
        self.pos = self.pos.checked_add(4)?;
        if self.pos > self.buf.len() {
            return None;
        }

        let ncode = self.read_int()?;
        if ncode > 2_000_000 || self.inst_sz != 4 {
            return None;
        }
        let mut code = Vec::with_capacity(ncode);
        for _ in 0..ncode {
            code.push(self.read_uint(4)? as u32);
        }

        let nconsts = self.read_int()?;
        if nconsts > 2_000_000 {
            return None;
        }
        let mut consts = Vec::with_capacity(nconsts);
        for _ in 0..nconsts {
            let tag = self.read_u8()?;
            match tag {
                0 => consts.push(LuaConst::Nil),
                1 => {
                    let _ = self.read_u8()?;
                    consts.push(LuaConst::Other);
                }
                3 => {
                    let _ = self.buf.get(self.pos..self.pos.checked_add(self.num_sz)?)?;
                    self.pos += self.num_sz;
                    consts.push(LuaConst::Other);
                }
                4 => consts.push(LuaConst::Str(self.read_string()?)),
                _ => return None,
            }
        }

        let nprotos = self.read_int()?;
        if nprotos > 100_000 {
            return None;
        }
        let mut protos = Vec::with_capacity(nprotos);
        for _ in 0..nprotos {
            protos.push(self.read_proto(depth + 1)?);
        }

        // Skip debug info: lineinfo, locvars, upvalues
        let nlines = self.read_int()?;
        self.pos = self.pos.checked_add(nlines.checked_mul(self.int_sz)?)?;
        if self.pos > self.buf.len() {
            return None;
        }
        let nlocs = self.read_int()?;
        for _ in 0..nlocs {
            let _varname = self.read_string()?;
            let _startpc = self.read_int()?;
            let _endpc = self.read_int()?;
        }
        let nups = self.read_int()?;
        for _ in 0..nups {
            let _upname = self.read_string()?;
        }

        Some(LuaProto {
            code,
            consts,
            protos,
        })
    }
}

fn parse_lua51_chunk(bytes: &[u8]) -> Option<LuaProto> {
    if bytes.len() < 12 || &bytes[0..6] != LUA51_MAGIC {
        return None;
    }
    let little_endian = bytes[6] != 0;
    let int_sz = bytes[7] as usize;
    let size_t_sz = bytes[8] as usize;
    let inst_sz = bytes[9] as usize;
    let num_sz = bytes[10] as usize;
    if !(int_sz == 4 || int_sz == 8)
        || !(size_t_sz == 4 || size_t_sz == 8)
        || inst_sz != 4
        || !(num_sz == 4 || num_sz == 8)
    {
        return None;
    }
    let mut reader = LuaReader {
        buf: bytes,
        pos: 12,
        int_sz,
        size_t_sz,
        inst_sz,
        num_sz,
        little_endian,
    };
    reader.read_proto(0)
}

#[derive(Debug, Clone)]
enum RegVal {
    Empty,
    Global(String),
    Str(Vec<u8>),
    Other,
}

fn is_dialogue_call(fname: &str) -> bool {
    matches!(
        fname.to_ascii_lowercase().as_str(),
        "_text" | "text" | "message" | "msg" | "_msg" | "mes" | "_mes" | "select" | "sel" | "choice"
    )
}

/// Extract raw dialogue/narration/choice byte slices from a compiled Lua 5.1 `.scb` script.
/// Returns `None` if `bytes` is not valid Lua 5.1 bytecode.
pub fn extract_scb_dialogue_bytes(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let proto = parse_lua51_chunk(bytes)?;
    let mut out = Vec::new();
    collect_proto_dialogue(&proto, &mut out);
    Some(out)
}

fn collect_proto_dialogue(proto: &LuaProto, out: &mut Vec<Vec<u8>>) {
    let mut regs: Vec<RegVal> = vec![RegVal::Empty; 256];

    for &ins in &proto.code {
        let op = ins & 0x3F;
        let a = ((ins >> 6) & 0xFF) as usize;
        let c = ((ins >> 14) & 0x1FF) as usize;
        let b = ((ins >> 23) & 0x1FF) as usize;
        let bx = ((ins >> 14) & 0x3FFFF) as usize;

        match op {
            // OP_MOVE: R(A) := R(B)
            0 => {
                if b < regs.len() {
                    regs[a] = regs[b].clone();
                }
            }
            // OP_LOADK: R(A) := Kst(Bx)
            1 => {
                regs[a] = match proto.consts.get(bx) {
                    Some(LuaConst::Str(s)) => RegVal::Str(s.clone()),
                    Some(LuaConst::Nil) => RegVal::Empty,
                    Some(_) => RegVal::Other,
                    None => RegVal::Empty,
                };
            }
            // OP_LOADBOOL
            2 => {
                regs[a] = RegVal::Other;
            }
            // OP_LOADNIL: R(A) .. R(B) := nil
            3 => {
                for r in a..=b.min(regs.len() - 1) {
                    regs[r] = RegVal::Empty;
                }
            }
            // OP_GETGLOBAL: R(A) := Gbl[Kst(Bx)]
            5 => {
                regs[a] = match proto.consts.get(bx) {
                    Some(LuaConst::Str(s)) => {
                        RegVal::Global(String::from_utf8_lossy(s).into_owned())
                    }
                    _ => RegVal::Other,
                };
            }
            // OP_GETTABLE / OP_NEWTABLE / OP_SELF / arithmetic / etc. -> overwrite dest register
            4 | 6 | 10 | 11 | 12..=21 | 36 | 37 => {
                regs[a] = RegVal::Other;
            }
            // OP_CALL (28) / OP_TAILCALL (29)
            28 | 29 => {
                if let RegVal::Global(fname) = regs[a].clone() {
                    if is_dialogue_call(&fname) && b >= 2 {
                        let arg_count = b - 1;
                        for i in 0..arg_count {
                            let reg_idx = a + 1 + i;
                            if reg_idx >= regs.len() {
                                break;
                            }
                            if let RegVal::Str(ref raw) = regs[reg_idx] {
                                if !raw.is_empty() {
                                    out.push(raw.clone());
                                }
                            }
                        }
                    }
                }
                // Clear call register & return slots to prevent stale register leaks
                let clear_end = if c == 0 {
                    (a + b).min(regs.len())
                } else {
                    (a + c.max(1)).min(regs.len())
                };
                for r in a..clear_end {
                    regs[r] = RegVal::Empty;
                }
            }
            _ => {}
        }
    }

    for sub in &proto.protos {
        collect_proto_dialogue(sub, out);
    }
}

/// Strip Debonosu Works inline formatting tags (`[#rrggbb]`, `[rrggbb]`, `[]`, `#0`,
/// `[base/ruby]` or `[base|ruby]`, format specifiers like `%s`/`%d`, and line-break slashes).
pub fn clean_debonosu_text(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;

    while i < chars.len() {
        // Escaped newline `\n` / `\r`
        if chars[i] == '\\' && i + 1 < chars.len() && (chars[i + 1] == 'n' || chars[i + 1] == 'r') {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            i += 2;
            continue;
        }

        // Bracket tags: `[]`, `[#rrggbb]`, `[rrggbb]`, `[r]`, `[n]`, `[base/ruby]`, `[base|ruby]`
        if chars[i] == '[' {
            if let Some(rel_close) = chars[i + 1..].iter().position(|&c| c == ']') {
                let inner: String = chars[i + 1..i + 1 + rel_close].iter().collect();
                let trimmed = inner.trim();
                let is_color = trimmed.is_empty()
                    || (trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()))
                    || (trimmed.len() == 7
                        && trimmed.starts_with('#')
                        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit()));
                let is_ctrl = matches!(trimmed.to_ascii_lowercase().as_str(), "r" | "n" | "w" | "p");

                if is_color || is_ctrl {
                    if matches!(trimmed.to_ascii_lowercase().as_str(), "r" | "n")
                        && !out.is_empty()
                        && !out.ends_with(' ')
                    {
                        out.push(' ');
                    }
                    i += rel_close + 2;
                    continue;
                }
                if let Some(sep) = trimmed.find('/').or_else(|| trimmed.find('|')) {
                    out.push_str(&trimmed[..sep]);
                    i += rel_close + 2;
                    continue;
                }
            }
        }

        // Variable placeholders `#0`..`#9`
        if chars[i] == '#' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            i += 2;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }

        // Printf format specifiers `%s`, `%d`, `%05d`
        if chars[i] == '%' && i + 1 < chars.len() {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_digit() || matches!(chars[j], '.' | '-' | '+')) {
                j += 1;
            }
            if j < chars.len() && matches!(chars[j], 's' | 'd' | 'u' | 'f' | 'x' | 'X') {
                i = j + 1;
                continue;
            }
        }

        // Line-break `/` inside CJK text (e.g. `通關主篇之後　/才能玩追加劇情`, `火焰[ff6080]魔法[]/發動了！`)
        if chars[i] == '/' {
            let prev_cjk_or_ws = out.chars().last().is_none_or(|prev| {
                prev.is_whitespace()
                    || crate::count::is_cjk(prev)
                    || matches!(prev, '。' | '、' | '，' | '！' | '？' | '…')
            });
            let next_cjk_or_end = i + 1 >= chars.len()
                || chars[i + 1].is_whitespace()
                || crate::count::is_cjk(chars[i + 1]);
            if prev_cjk_or_ws && next_cjk_or_end {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
                i += 1;
                continue;
            }
        }

        out.push(chars[i]);
        i += 1;
    }

    out.trim().to_owned()
}
