//! Pure-Rust Ren'Py (`.rpa` RPA-2.0 / RPA-3.0 / RPA-3.2 + loose `.rpy` script) scanner.
//!
//! Includes a self-contained pure-Rust Python pickle (protocols 0–5) index reader for `.rpa`
//! archives with zero external dependencies beyond `flate2`.

use crate::count::{clean_dialogue_line, decode_bytes, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use flate2::read::ZlibDecoder;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct RenpyScanner;

#[derive(Debug, Clone)]
pub struct RpaEntry {
    pub name: String,
    pub offset: u64,
    pub length: u64,
    pub prefix: Vec<u8>,
}

/// Ren'Py keywords that begin non-dialogue statements (not character speakers).
const RENPY_NON_SPEAKER_KEYWORDS: &[&str] = &[
    "audio",
    "call",
    "camera",
    "default",
    "define",
    "elif",
    "else",
    "for",
    "hide",
    "if",
    "image",
    "init",
    "jump",
    "label",
    "layeredimage",
    "menu",
    "music",
    "nvl",
    "onlayer",
    "pass",
    "pause",
    "play",
    "python",
    "queue",
    "return",
    "scene",
    "screen",
    "show",
    "sound",
    "stop",
    "style",
    "transform",
    "translate",
    "voice",
    "while",
    "window",
    "with",
];

impl EngineScanner for RenpyScanner {
    fn id(&self) -> &'static str {
        "renpy"
    }

    fn display_name(&self) -> &'static str {
        "Ren'Py"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let rpas = find_rpa_archives(game_dir);
        if rpas.iter().any(|p| has_rpa_magic(p)) {
            return Some(EngineConfidence::Exact);
        }
        if !find_loose_rpy_files(game_dir).is_empty() {
            return Some(EngineConfidence::High);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let rpa_files = find_rpa_archives(game_dir);
        let loose_rpys = find_loose_rpy_files(game_dir);

        #[derive(Clone)]
        enum RpySource {
            Rpa {
                archive_path: PathBuf,
                entry: RpaEntry,
            },
            Loose(PathBuf),
        }

        // Virtual normalized path -> RpySource (loose `.rpy` overrides `.rpa`)
        let mut scripts: BTreeMap<String, RpySource> = BTreeMap::new();
        let mut rpa_read_errors = 0usize;

        for rpa_path in &rpa_files {
            let Ok(mut f) = File::open(rpa_path) else {
                continue;
            };
            match read_rpa_index(&mut f) {
                Ok(entries) => {
                    let mut rpy_hits = 0usize;
                    for entry in entries {
                        let norm = normalize_rpy_vpath(&entry.name);
                        if !is_candidate_rpy_script(&norm) {
                            continue;
                        }
                        scripts.insert(
                            norm,
                            RpySource::Rpa {
                                archive_path: rpa_path.clone(),
                                entry,
                            },
                        );
                        rpy_hits += 1;
                    }
                    if rpy_hits > 0 {
                        let rel = rpa_path
                            .strip_prefix(game_dir)
                            .unwrap_or(rpa_path)
                            .to_string_lossy()
                            .into_owned();
                        notes.push(format!("{rel}: {rpy_hits} .rpy scripts"));
                    }
                }
                Err(e) => {
                    rpa_read_errors += 1;
                    if let Some(fname) = rpa_path.file_name().and_then(|s| s.to_str()) {
                        notes.push(format!("{fname}: unreadable RPA index ({e})"));
                    }
                }
            }
        }

        let game_sub = game_dir.join("game");
        let loose_base = if game_sub.is_dir() {
            game_sub.as_path()
        } else {
            game_dir
        };

        for p in &loose_rpys {
            let rel = p
                .strip_prefix(loose_base)
                .or_else(|_| p.strip_prefix(game_dir))
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned();
            let norm = normalize_rpy_vpath(&rel);
            if !is_candidate_rpy_script(&norm) {
                continue;
            }
            scripts.insert(norm, RpySource::Loose(p.clone()));
        }

        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();

        for src in scripts.values() {
            let bytes = match src {
                RpySource::Loose(p) => match std::fs::read(p) {
                    Ok(b) => b,
                    Err(_) => continue,
                },
                RpySource::Rpa {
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
                    match read_rpa_entry_bytes(f, entry) {
                        Ok(b) => b,
                        Err(_) => continue,
                    }
                }
            };
            let text = decode_bytes(&bytes, EncodingHint::Auto);
            parse_rpy_script(&text, &mut counter);
            files_scanned += 1;
        }

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else if !rpa_files.is_empty() {
            if files_scanned == 0 {
                notes.push("RPA archives contain compiled .rpyc only (no plaintext .rpy scripts)".into());
            }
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
            rpa_read_errors,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_rpa_archives(game_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || (!is_ignored_dir_name(e.path()) && !is_renpy_engine_dir(e.path()))
        })
        .flatten()
    {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("rpa"))
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

fn find_loose_rpy_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let search_root = if game_dir.join("game").is_dir() {
        game_dir.join("game")
    } else {
        game_dir.to_path_buf()
    };

    for entry in WalkDir::new(&search_root)
        .max_depth(4)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || (!is_ignored_dir_name(e.path()) && !is_renpy_engine_dir(e.path()))
        })
        .flatten()
    {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("rpy"))
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

fn is_renpy_engine_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| {
            s.eq_ignore_ascii_case("renpy")
                || s.eq_ignore_ascii_case("lib")
                || s.eq_ignore_ascii_case("cache")
        })
}

fn has_rpa_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut m = [0u8; 8];
    f.read_exact(&mut m).is_ok()
        && (&m == b"RPA-3.0 " || &m == b"RPA-2.0 " || &m == b"RPA-3.2 ")
}

fn normalize_rpy_vpath(name: &str) -> String {
    name.replace('\\', "/")
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

fn is_candidate_rpy_script(norm: &str) -> bool {
    if !norm.ends_with(".rpy") {
        return false;
    }
    // Skip engine / translation / UI definition scripts
    if norm.starts_with("renpy/")
        || norm.contains("/renpy/")
        || norm.starts_with("tl/")
        || norm.contains("/tl/")
    {
        return false;
    }
    let base = norm.rsplit('/').next().unwrap_or(norm);
    let stem = base.strip_suffix(".rpy").unwrap_or(base);
    if stem.starts_with("00") {
        return false;
    }
    !matches!(
        stem,
        "options"
            | "gui"
            | "screens"
            | "styles"
            | "character"
            | "characters"
            | "define"
            | "definitions"
            | "images"
            | "audio"
            | "bgm"
            | "music"
            | "sound"
            | "gallery"
            | "replay"
            | "credits"
            | "splash"
            | "init"
    )
}

/// Read an `.rpa` (`RPA-2.0` / `RPA-3.0` / `RPA-3.2`) archive index in memory.
pub fn read_rpa_index<R: Read + Seek>(reader: &mut R) -> Result<Vec<RpaEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 16 {
        return Err(ScanError::Parse("RPA file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut header_line = String::new();
    {
        let mut br = BufReader::new(reader.by_ref());
        let mut raw_line = Vec::new();
        let n = br.read_until(b'\n', &mut raw_line)?;
        if n == 0 || n > 256 {
            return Err(ScanError::Parse("invalid RPA header line".into()));
        }
        header_line.push_str(&String::from_utf8_lossy(&raw_line));
    }

    let parts: Vec<&str> = header_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Err(ScanError::Parse("malformed RPA header".into()));
    }

    let (index_offset, key): (u64, u64) = match parts[0] {
        "RPA-2.0" => {
            let off = u64::from_str_radix(parts[1], 16)
                .map_err(|_| ScanError::Parse("invalid RPA-2.0 offset".into()))?;
            (off, 0)
        }
        "RPA-3.0" => {
            if parts.len() < 3 {
                return Err(ScanError::Parse("missing RPA-3.0 key".into()));
            }
            let off = u64::from_str_radix(parts[1], 16)
                .map_err(|_| ScanError::Parse("invalid RPA-3.0 offset".into()))?;
            let mut k = 0u64;
            for p in &parts[2..] {
                k ^= u64::from_str_radix(p, 16)
                    .map_err(|_| ScanError::Parse("invalid RPA-3.0 key".into()))?;
            }
            (off, k)
        }
        "RPA-3.2" => {
            if parts.len() < 3 {
                return Err(ScanError::Parse("missing RPA-3.2 key".into()));
            }
            let off = u64::from_str_radix(parts[1], 16)
                .map_err(|_| ScanError::Parse("invalid RPA-3.2 offset".into()))?;
            let key_parts = if parts.len() >= 4 {
                &parts[3..]
            } else {
                &parts[2..]
            };
            let mut k = 0u64;
            for p in key_parts {
                k ^= u64::from_str_radix(p, 16)
                    .map_err(|_| ScanError::Parse("invalid RPA-3.2 key".into()))?;
            }
            (off, k)
        }
        other => {
            return Err(ScanError::Parse(format!("unsupported RPA version: {other}")));
        }
    };

    if index_offset >= file_len || file_len - index_offset > 64 * 1024 * 1024 {
        return Err(ScanError::Parse("RPA index offset out of range".into()));
    }

    reader.seek(SeekFrom::Start(index_offset))?;
    let comp_len = (file_len - index_offset) as usize;
    let mut comp = vec![0u8; comp_len];
    reader.read_exact(&mut comp)?;

    let mut dec = ZlibDecoder::new(Cursor::new(&comp));
    let mut pickle_bytes = Vec::new();
    dec.read_to_end(&mut pickle_bytes)
        .map_err(|e| ScanError::Parse(format!("RPA zlib index error: {e}")))?;

    let val = parse_pickle(&pickle_bytes)?;
    let PickleVal::Dict(map) = val else {
        return Err(ScanError::Parse("RPA pickle root is not a dict".into()));
    };

    let mut entries = Vec::with_capacity(map.len());
    for (k, v) in map {
        let name = match k {
            PickleVal::Str(s) => s,
            PickleVal::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
            _ => continue,
        };
        let PickleVal::List(items) = v else {
            continue;
        };
        let Some(first) = items.into_iter().next() else {
            continue;
        };
        let tuple_elems = match first {
            PickleVal::Tuple(t) | PickleVal::List(t) => t,
            _ => continue,
        };
        if tuple_elems.len() < 2 {
            continue;
        }
        let Some(raw_off) = tuple_elems[0].as_u64() else {
            continue;
        };
        let Some(raw_len) = tuple_elems[1].as_u64() else {
            continue;
        };
        let prefix = if tuple_elems.len() >= 3 {
            match &tuple_elems[2] {
                PickleVal::Bytes(b) => b.clone(),
                PickleVal::Str(s) => s.as_bytes().to_vec(),
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let real_off = raw_off ^ key;
        let real_len = raw_len ^ key;
        if real_off <= file_len {
            entries.push(RpaEntry {
                name,
                offset: real_off,
                length: real_len,
                prefix,
            });
        }
    }

    Ok(entries)
}

/// Read an `.rpa` entry completely in memory (combining optional prefix + file slice).
pub fn read_rpa_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &RpaEntry,
) -> Result<Vec<u8>, ScanError> {
    if entry.length > 32 * 1024 * 1024 {
        return Err(ScanError::Parse("RPA entry too large".into()));
    }
    let total_len = entry.length as usize;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&entry.prefix);
    let remaining = total_len.saturating_sub(entry.prefix.len());
    if remaining > 0 {
        reader.seek(SeekFrom::Start(entry.offset))?;
        let start = out.len();
        out.resize(start + remaining, 0);
        reader.read_exact(&mut out[start..])?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust Python Pickle VM (Protocols 0..=5) for RPA Archive Indexes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum PickleVal {
    Mark,
    None,
    Bool,
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<PickleVal>),
    Tuple(Vec<PickleVal>),
    Dict(Vec<(PickleVal, PickleVal)>),
}

impl PickleVal {
    fn as_u64(&self) -> Option<u64> {
        match *self {
            PickleVal::Int(n) if n >= 0 => Some(n as u64),
            _ => None,
        }
    }
}

fn parse_pickle(data: &[u8]) -> Result<PickleVal, ScanError> {
    let mut pos = 0usize;
    let mut stack: Vec<PickleVal> = Vec::with_capacity(64);
    let mut memo: HashMap<u32, PickleVal> = HashMap::new();
    let mut next_memo_id = 0u32;

    while pos < data.len() {
        let op = data[pos];
        pos += 1;
        match op {
            0x80 => {
                // PROTO u8
                if pos >= data.len() {
                    break;
                }
                pos += 1;
            }
            0x95 => {
                // FRAME u64
                if pos + 8 > data.len() {
                    break;
                }
                pos += 8;
            }
            b'.' => {
                // STOP
                return stack
                    .pop()
                    .ok_or_else(|| ScanError::Parse("empty pickle stack at STOP".into()));
            }
            b'(' => stack.push(PickleVal::Mark),
            b'}' => stack.push(PickleVal::Dict(Vec::new())),
            b']' => stack.push(PickleVal::List(Vec::new())),
            b')' => stack.push(PickleVal::Tuple(Vec::new())),
            b'N' => stack.push(PickleVal::None),
            0x88 | 0x89 => stack.push(PickleVal::Bool),
            b'0' => {
                stack.pop();
            }
            b'1' => {
                let _ = pop_to_mark(&mut stack);
            }
            b'2' => {
                if let Some(top) = stack.last().cloned() {
                    stack.push(top);
                }
            }
            b'd' => {
                // DICT
                let items = pop_to_mark(&mut stack);
                let mut pairs = Vec::with_capacity(items.len() / 2);
                let mut it = items.into_iter();
                while let (Some(k), Some(v)) = (it.next(), it.next()) {
                    pairs.push((k, v));
                }
                stack.push(PickleVal::Dict(pairs));
            }
            b'l' => {
                // LIST
                let items = pop_to_mark(&mut stack);
                stack.push(PickleVal::List(items));
            }
            b't' => {
                // TUPLE
                let items = pop_to_mark(&mut stack);
                stack.push(PickleVal::Tuple(items));
            }
            0x85 => {
                // TUPLE1
                let a = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                stack.push(PickleVal::Tuple(vec![a]));
            }
            0x86 => {
                // TUPLE2
                let b = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                let a = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                stack.push(PickleVal::Tuple(vec![a, b]));
            }
            0x87 => {
                // TUPLE3
                let c = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                let b = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                let a = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                stack.push(PickleVal::Tuple(vec![a, b, c]));
            }
            b'a' => {
                // APPEND
                let val = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                if let Some(PickleVal::List(list)) = stack.last_mut() {
                    list.push(val);
                }
            }
            b'e' => {
                // APPENDS
                let items = pop_to_mark(&mut stack);
                if let Some(PickleVal::List(list)) = stack.last_mut() {
                    list.extend(items);
                }
            }
            b's' => {
                // SETITEM
                let val = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                let key = stack.pop().ok_or_else(|| ScanError::Parse("pickle underflow".into()))?;
                if let Some(PickleVal::Dict(pairs)) = stack.last_mut() {
                    pairs.push((key, val));
                }
            }
            b'u' => {
                // SETITEMS
                let items = pop_to_mark(&mut stack);
                if let Some(PickleVal::Dict(pairs)) = stack.last_mut() {
                    let mut it = items.into_iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        pairs.push((k, v));
                    }
                }
            }
            b'K' => {
                // BININT1
                if pos >= data.len() {
                    break;
                }
                stack.push(PickleVal::Int(data[pos] as i64));
                pos += 1;
            }
            b'M' => {
                // BININT2
                if pos + 2 > data.len() {
                    break;
                }
                let n = u16::from_le_bytes([data[pos], data[pos + 1]]) as i64;
                pos += 2;
                stack.push(PickleVal::Int(n));
            }
            b'J' => {
                // BININT (i32 LE)
                if pos + 4 > data.len() {
                    break;
                }
                let n = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as i64;
                pos += 4;
                stack.push(PickleVal::Int(n));
            }
            b'I' | b'L' => {
                // INT / LONG (ASCII decimal line)
                let line = read_pickle_line(data, &mut pos);
                let s = line.trim().trim_end_matches('L');
                let n = s.parse::<i64>().unwrap_or(0);
                stack.push(PickleVal::Int(n));
            }
            0x8A => {
                // LONG1
                if pos >= data.len() {
                    break;
                }
                let nbytes = data[pos] as usize;
                pos += 1;
                if pos + nbytes > data.len() {
                    break;
                }
                let val = decode_signed_le_int(&data[pos..pos + nbytes]);
                pos += nbytes;
                stack.push(PickleVal::Int(val));
            }
            0x8B => {
                // LONG4
                if pos + 4 > data.len() {
                    break;
                }
                let nbytes = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()).max(0) as usize;
                pos += 4;
                if pos + nbytes > data.len() {
                    break;
                }
                let val = decode_signed_le_int(&data[pos..pos + nbytes]);
                pos += nbytes;
                stack.push(PickleVal::Int(val));
            }
            b'S' => {
                // STRING (quoted ASCII line)
                let line = read_pickle_line(data, &mut pos);
                let s = line.trim();
                let unquoted = if s.len() >= 2
                    && ((s.starts_with('\'') && s.ends_with('\''))
                        || (s.starts_with('"') && s.ends_with('"')))
                {
                    &s[1..s.len() - 1]
                } else {
                    s
                };
                stack.push(PickleVal::Str(unquoted.to_owned()));
            }
            b'V' => {
                // UNICODE (raw-unicode-escape line)
                let line = read_pickle_line(data, &mut pos);
                stack.push(PickleVal::Str(line.trim_end_matches('\r').to_owned()));
            }
            b'U' => {
                // SHORT_BINSTRING (u8 len)
                if pos >= data.len() {
                    break;
                }
                let n = data[pos] as usize;
                pos += 1;
                if pos + n > data.len() {
                    break;
                }
                stack.push(PickleVal::Bytes(data[pos..pos + n].to_vec()));
                pos += n;
            }
            b'T' => {
                // BINSTRING (i32 len)
                if pos + 4 > data.len() {
                    break;
                }
                let n = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()).max(0) as usize;
                pos += 4;
                if pos + n > data.len() {
                    break;
                }
                stack.push(PickleVal::Bytes(data[pos..pos + n].to_vec()));
                pos += n;
            }
            0x8C => {
                // SHORT_BINUNICODE (u8 len)
                if pos >= data.len() {
                    break;
                }
                let n = data[pos] as usize;
                pos += 1;
                if pos + n > data.len() {
                    break;
                }
                let s = String::from_utf8_lossy(&data[pos..pos + n]).into_owned();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            b'X' => {
                // BINUNICODE (u32 len)
                if pos + 4 > data.len() {
                    break;
                }
                let n = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + n > data.len() {
                    break;
                }
                let s = String::from_utf8_lossy(&data[pos..pos + n]).into_owned();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            0x8D => {
                // BINUNICODE8 (u64 len)
                if pos + 8 > data.len() {
                    break;
                }
                let n = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if pos + n > data.len() {
                    break;
                }
                let s = String::from_utf8_lossy(&data[pos..pos + n]).into_owned();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            b'C' => {
                // SHORT_BINBYTES (u8 len)
                if pos >= data.len() {
                    break;
                }
                let n = data[pos] as usize;
                pos += 1;
                if pos + n > data.len() {
                    break;
                }
                stack.push(PickleVal::Bytes(data[pos..pos + n].to_vec()));
                pos += n;
            }
            b'B' => {
                // BINBYTES (u32 len)
                if pos + 4 > data.len() {
                    break;
                }
                let n = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + n > data.len() {
                    break;
                }
                stack.push(PickleVal::Bytes(data[pos..pos + n].to_vec()));
                pos += n;
            }
            0x8E | 0x96 => {
                // BINBYTES8 / BYTEARRAY8 (u64 len)
                if pos + 8 > data.len() {
                    break;
                }
                let n = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if pos + n > data.len() {
                    break;
                }
                stack.push(PickleVal::Bytes(data[pos..pos + n].to_vec()));
                pos += n;
            }
            b'p' => {
                // PUT (ASCII id)
                let line = read_pickle_line(data, &mut pos);
                if let (Ok(id), Some(top)) = (line.trim().parse::<u32>(), stack.last().cloned()) {
                    memo.insert(id, top);
                }
            }
            b'q' => {
                // BINPUT (u8 id)
                if pos >= data.len() {
                    break;
                }
                let id = data[pos] as u32;
                pos += 1;
                if let Some(top) = stack.last().cloned() {
                    memo.insert(id, top);
                }
            }
            b'r' => {
                // LONG_BINPUT (u32 id)
                if pos + 4 > data.len() {
                    break;
                }
                let id = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
                if let Some(top) = stack.last().cloned() {
                    memo.insert(id, top);
                }
            }
            0x94 => {
                // MEMOIZE
                if let Some(top) = stack.last().cloned() {
                    memo.insert(next_memo_id, top);
                    next_memo_id += 1;
                }
            }
            b'g' => {
                // GET
                let line = read_pickle_line(data, &mut pos);
                if let Ok(id) = line.trim().parse::<u32>() {
                    if let Some(v) = memo.get(&id).cloned() {
                        stack.push(v);
                    }
                }
            }
            b'h' => {
                // BINGET
                if pos >= data.len() {
                    break;
                }
                let id = data[pos] as u32;
                pos += 1;
                if let Some(v) = memo.get(&id).cloned() {
                    stack.push(v);
                }
            }
            b'j' => {
                // LONG_BINGET
                if pos + 4 > data.len() {
                    break;
                }
                let id = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
                if let Some(v) = memo.get(&id).cloned() {
                    stack.push(v);
                }
            }
            other => {
                return Err(ScanError::Parse(format!(
                    "unsupported pickle opcode 0x{other:02X} at offset {}",
                    pos - 1
                )));
            }
        }
    }

    stack
        .pop()
        .ok_or_else(|| ScanError::Parse("unexpected EOF in RPA pickle".into()))
}

fn pop_to_mark(stack: &mut Vec<PickleVal>) -> Vec<PickleVal> {
    let mut out = Vec::new();
    while let Some(v) = stack.pop() {
        if matches!(v, PickleVal::Mark) {
            break;
        }
        out.push(v);
    }
    out.reverse();
    out
}

fn read_pickle_line(data: &[u8], pos: &mut usize) -> String {
    let start = *pos;
    let end = memchr::memchr(b'\n', &data[start..])
        .map(|k| start + k)
        .unwrap_or(data.len());
    *pos = (end + 1).min(data.len());
    String::from_utf8_lossy(&data[start..end]).into_owned()
}

fn decode_signed_le_int(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let negative = (bytes[bytes.len() - 1] & 0x80) != 0;
    let mut val: u64 = if negative { u64::MAX } else { 0 };
    for (i, &b) in bytes.iter().take(8).enumerate() {
        val &= !(0xFFu64 << (i * 8));
        val |= (b as u64) << (i * 8);
    }
    val as i64
}

// ---------------------------------------------------------------------------
// Ren'Py `.rpy` Dialogue & Narration Extractor
// ---------------------------------------------------------------------------

/// Parse a Ren'Py `.rpy` script, extracting dialogue and narration strings cleanly while skipping
/// Python blocks, `screen`/`style`/`transform`/`init`/`define`/`image`/`label` blocks and commands.
pub fn parse_rpy_script(text: &str, counter: &mut TextCounter) {
    let mut skip_block_indent: Option<usize> = None;

    for raw_line in text.lines() {
        let indent = leading_indent(raw_line);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Exit skipped indentation block once we dedent back to or past its header indent
        if let Some(skip_ind) = skip_block_indent {
            if indent > skip_ind {
                continue;
            }
            skip_block_indent = None;
        }

        // Detect non-dialogue block headers
        if starts_non_dialogue_block(trimmed) {
            skip_block_indent = Some(indent);
            continue;
        }

        // Skip single-line Python statements (`$ ...`) and block headers ending in `:`
        if trimmed.starts_with('$') || trimmed.ends_with(':') {
            continue;
        }

        if let Some(raw_dialogue) = extract_renpy_dialogue_string(trimmed) {
            let cleaned = clean_renpy_text(&raw_dialogue);
            if !cleaned.is_empty() {
                counter.push_line(&cleaned);
            }
        }
    }
}

fn leading_indent(line: &str) -> usize {
    let mut n = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => n += 1,
            b'\t' => n += 4,
            _ => break,
        }
    }
    n
}

fn starts_non_dialogue_block(trimmed: &str) -> bool {
    if !trimmed.ends_with(':') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("python")
        || lower.starts_with("init ")
        || lower.starts_with("init:")
        || lower.starts_with("screen ")
        || lower.starts_with("style ")
        || lower.starts_with("transform ")
        || lower.starts_with("layeredimage ")
        || lower.starts_with("image ")
        || lower.starts_with("atl ")
        || (lower.starts_with("translate ")
            && (lower.ends_with(" strings:")
                || lower.ends_with(" python:")
                || lower.contains(" style ")))
}

/// Extract the spoken/narration quoted string from a single Ren'Py dialogue statement:
/// - `"Narration text"`
/// - `speaker "Dialogue text"`
/// - `speaker attr1 attr2 "Dialogue text" with dissolve`
/// - `"Speaker Name" "Dialogue text"`
/// - `centered "Centered narration"` / `extend " continued"`
fn extract_renpy_dialogue_string(trimmed: &str) -> Option<String> {
    let bytes = trimmed.as_bytes();
    let first = *bytes.first()?;

    // Case 1: Starts with a quoted string -> either narration `"text"` or `"Speaker" "text"`
    if first == b'"' || first == b'\'' {
        let (first_str, next_pos) = parse_py_quoted_string(trimmed, 0)?;
        let rest = trimmed[next_pos..].trim_start();
        if let Some(first_rest) = rest.bytes().next() {
            if first_rest == b'"' || first_rest == b'\'' {
                let (second_str, _) = parse_py_quoted_string(rest, 0)?;
                return Some(second_str);
            }
        }
        return Some(first_str);
    }

    // Case 2: Starts with speaker identifier (plus optional attributes, including CJK attrs!)
    // followed by a quoted string. Reject Ren'Py statements (`play`, `voice`, `show`, `define`, etc.).
    let first_word_end = trimmed
        .find(|c: char| c.is_whitespace() || c == '(' || c == '=' || c == ':')
        .unwrap_or(trimmed.len());
    let first_word = &trimmed[..first_word_end];
    if first_word.is_empty() {
        return None;
    }
    let first_lower = first_word.to_ascii_lowercase();
    if RENPY_NON_SPEAKER_KEYWORDS.binary_search(&first_lower.as_str()).is_ok() {
        return None;
    }

    // Walk space-separated identifier/attribute tokens until we hit the opening quote
    let mut i = 0usize;
    let chars_with_idx: Vec<(usize, char)> = trimmed.char_indices().collect();
    while i < chars_with_idx.len() {
        let (byte_pos, ch) = chars_with_idx[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            let (s, _) = parse_py_quoted_string(trimmed, byte_pos)?;
            return Some(s);
        }
        // Reject assignments, function calls, operators before the dialogue string
        if matches!(ch, '=' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | '.' | ':') {
            return None;
        }
        // Valid speaker or image attribute token (ASCII or Unicode alnum / `_` / `-` / `@`)
        if ch.is_alphanumeric() || matches!(ch, '_' | '-' | '@') {
            i += 1;
            continue;
        }
        return None;
    }

    None
}

fn parse_py_quoted_string(src: &str, start_idx: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let quote = *bytes.get(start_idx)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }

    // Handle triple-quoted strings (`"""..."""` or `'''...'''`) on a single line
    let triple = bytes.get(start_idx..start_idx + 3) == Some(&[quote, quote, quote]);
    let mut i = if triple { start_idx + 3 } else { start_idx + 1 };
    let mut out = Vec::new();

    while i < bytes.len() {
        if triple && bytes.get(i..i + 3) == Some(&[quote, quote, quote]) {
            return Some((String::from_utf8_lossy(&out).into_owned(), i + 3));
        }
        if !triple && bytes[i] == quote {
            return Some((String::from_utf8_lossy(&out).into_owned(), i + 1));
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                b'n' | b'r' | b't' => out.push(b' '),
                b'"' => out.push(b'"'),
                b'\'' => out.push(b'\''),
                b'\\' => out.push(b'\\'),
                b'%' => out.push(b'%'),
                _ => out.push(next),
            }
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    None
}

/// Clean Ren'Py inline text tags (`{color=...}`, `{w=0.5}`, `{rt}...{/rt}`, `{rb}`, `[var]`).
pub fn clean_renpy_text(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut in_rt = false;

    while i < chars.len() {
        if chars[i] == '{' {
            // Escaped `{{` -> `{`
            if i + 1 < chars.len() && chars[i + 1] == '{' {
                if !in_rt {
                    out.push('{');
                }
                i += 2;
                continue;
            }
            if let Some(rel_close) = chars[i + 1..].iter().position(|&c| c == '}') {
                let tag: String = chars[i + 1..i + 1 + rel_close].iter().collect();
                let lower = tag.trim().to_ascii_lowercase();
                if lower == "rt" || lower.starts_with("rt=") {
                    in_rt = true;
                } else if lower == "/rt" {
                    in_rt = false;
                } else if matches!(lower.as_str(), "p" | "w" | "nw")
                    || lower.starts_with("p=")
                    || lower.starts_with("w=")
                {
                    if !in_rt && !out.is_empty() && !out.ends_with(' ') {
                        out.push(' ');
                    }
                }
                i += rel_close + 2;
                continue;
            }
        }

        if in_rt {
            i += 1;
            continue;
        }

        // Strip Ren'Py variable interpolations `[player_name]` (respecting escaped `[[`)
        if chars[i] == '[' {
            if i + 1 < chars.len() && chars[i + 1] == '[' {
                out.push('[');
                i += 2;
                continue;
            }
            if let Some(rel_close) = chars[i + 1..].iter().position(|&c| c == ']') {
                let inner: String = chars[i + 1..i + 1 + rel_close].iter().collect();
                if !inner.is_empty()
                    && inner
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'!' | b':'))
                {
                    i += rel_close + 2;
                    continue;
                }
            }
        }

        out.push(chars[i]);
        i += 1;
    }

    clean_dialogue_line(&out)
}
