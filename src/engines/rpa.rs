//! Ren'Py archive discovery, RPA indexes, and plaintext script parsing.

use super::renpy::{
    compiled_header, path_language,
    pickle::{self, Value},
    Dialogue, ScriptText,
};
use crate::count::{clean_dialogue_line, decode_bytes, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{
    is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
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
        (!rpas.is_empty()).then_some(EngineConfidence::Low)
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let rpa_files = find_rpa_archives(game_dir);
        let loose_rpys = find_loose_rpy_files(game_dir);

        enum RpySource {
            Rpa {
                archive_path: PathBuf,
                entry: RpaEntry,
            },
            Loose(PathBuf),
        }

        let mut scripts: BTreeMap<String, (bool, RpySource)> = BTreeMap::new();
        // Key by source path, so a loose or archived source always wins over
        // the matching compiled script. At equal priority loose files win.
        let mut register = |mut path: String, source| {
            let compiled = path.ends_with(".rpyc");
            if compiled {
                path.pop();
            }
            if !is_candidate_rpy_script(&path) {
                return;
            }
            if compiled && matches!(scripts.get(&path), Some((false, _))) {
                return;
            }
            scripts.insert(path, (compiled, source));
        };
        let mut errors = 0;
        for archive_path in &rpa_files {
            match File::open(archive_path)
                .map_err(ScanError::from)
                .and_then(|mut f| read_rpa_index(&mut f))
            {
                Ok(entries) => {
                    for entry in entries {
                        register(
                            normalize_rpy_vpath(&entry.name),
                            RpySource::Rpa {
                                archive_path: archive_path.clone(),
                                entry,
                            },
                        );
                    }
                }
                Err(e) => {
                    errors += 1;
                    if let Some(name) = archive_path.file_name().and_then(|s| s.to_str()) {
                        notes.push(format!("{name}: unreadable RPA index ({e})"));
                    }
                }
            }
        }
        let game_sub = game_dir.join("game");
        for p in loose_rpys {
            let rel = p
                .strip_prefix(&game_sub)
                .or_else(|_| p.strip_prefix(game_dir))
                .unwrap_or(&p);
            register(
                normalize_rpy_vpath(&rel.to_string_lossy()),
                RpySource::Loose(p),
            );
        }

        let mut dialogue = Dialogue::default();
        let mut files_scanned = 0;
        let mut open_files = BTreeMap::new();
        for (path, (compiled, src)) in scripts {
            let bytes = match src {
                RpySource::Loose(p) => File::open(p)
                    .and_then(|f| {
                        let mut bytes = Vec::new();
                        f.take((64 << 20) + 1).read_to_end(&mut bytes)?;
                        Ok(bytes)
                    })
                    .ok()
                    .filter(|b| b.len() <= 64 << 20),
                RpySource::Rpa {
                    archive_path,
                    entry,
                } => open_files
                    .entry(archive_path.clone())
                    .or_insert_with(|| File::open(archive_path).ok())
                    .as_mut()
                    .and_then(|f| read_rpa_entry_bytes(f, &entry).ok()),
            };
            let Some(bytes) = bytes else {
                errors += 1;
                continue;
            };
            if compiled {
                if !dialogue.compiled(&path, &bytes) {
                    errors += 1;
                    continue;
                }
            } else {
                let text = decode_bytes(&bytes, EncodingHint::Auto);
                parse_source(&text, path_language(&path), |lang, event| {
                    dialogue.record(lang, event)
                });
            }
            files_scanned += 1;
        }
        let languages = dialogue.finish();
        let status = if languages.counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else if errors > 0 && files_scanned == 0 {
            ScanStatus::EncryptedUnsupported
        } else {
            ScanStatus::Unknown
        };
        if errors > 0 {
            notes.push(format!(
                "Skipped {errors} unreadable Ren'Py archives or scripts"
            ));
        }
        let mut result = ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            status,
            files_scanned,
            errors,
            &languages.counter,
            opts,
            notes,
        );
        languages.report(&mut result);
        Ok(result)
    }
}

fn find_rpa_archives(game_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0 || (!is_ignored_dir_name(e.path()) && !is_renpy_engine_dir(e.path()))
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
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0 || (!is_ignored_dir_name(e.path()) && !is_renpy_engine_dir(e.path()))
        })
        .flatten()
    {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("rpy") || s.eq_ignore_ascii_case("rpyc"))
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

fn is_renpy_engine_dir(path: &Path) -> bool {
    path.file_name().and_then(|s| s.to_str()).is_some_and(|s| {
        s.eq_ignore_ascii_case("renpy")
            || s.eq_ignore_ascii_case("lib")
            || s.eq_ignore_ascii_case("cache")
            || s.eq_ignore_ascii_case("saves")
    })
}

fn has_rpa_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut m = [0u8; 8];
    f.read_exact(&mut m).is_ok() && (&m == b"RPA-3.0 " || &m == b"RPA-2.0 " || &m == b"RPA-3.2 ")
}

fn normalize_rpy_vpath(name: &str) -> String {
    name.replace('\\', "/")
        .trim_start_matches("./")
        .to_ascii_lowercase()
        .trim_start_matches("game/")
        .to_owned()
}

fn is_candidate_rpy_script(norm: &str) -> bool {
    if !norm.ends_with(".rpy") {
        return false;
    }
    if norm.split('/').any(|part| part == "renpy") {
        return false;
    }
    let base = norm.rsplit('/').next().unwrap_or(norm);
    let stem = base.strip_suffix(".rpy").unwrap_or(base);
    !matches!(
        stem,
        "options"
            | "system"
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
        let mut br = BufReader::new(reader.by_ref()).take(257);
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
            return Err(ScanError::Parse(format!(
                "unsupported RPA version: {other}"
            )));
        }
    };

    if index_offset >= file_len || file_len - index_offset > 64 * 1024 * 1024 {
        return Err(ScanError::Parse("RPA index offset out of range".into()));
    }

    reader.seek(SeekFrom::Start(index_offset))?;
    let comp_len = (file_len - index_offset) as usize;
    let mut comp = vec![0u8; comp_len];
    reader.read_exact(&mut comp)?;

    let pickle_bytes = pickle::inflate(&comp)
        .ok_or_else(|| ScanError::Parse("invalid or oversized RPA zlib index".into()))?;
    let p = pickle::parse(&pickle_bytes)
        .ok_or_else(|| ScanError::Parse("invalid RPA pickle".into()))?;
    let Value::Dict(map) = &p.values[p.root] else {
        return Err(ScanError::Parse("RPA pickle root is not a dict".into()));
    };

    let mut entries = Vec::with_capacity(map.len() / 2);
    let mut swapped = None;
    let mut budget = 64usize << 20;
    for pair in map.chunks_exact(2) {
        let Some(name) = p.text(pair[0]) else {
            continue;
        };
        let Some(&first) = p.seq(pair[1]).first() else {
            continue;
        };
        let [off, len, tail @ ..] = p.seq(first) else {
            continue;
        };
        let (Value::Int(raw_off), Value::Int(raw_len)) = (&p.values[*off], &p.values[*len]) else {
            continue;
        };
        let prefix = tail.first().and_then(|&id| p.bytes(id)).unwrap_or_default();
        budget = budget
            .checked_sub(name.len() + prefix.len())
            .ok_or_else(|| ScanError::Parse("expanded RPA index too large".into()))?;
        let offset = raw_off ^ key;
        let length = raw_len ^ key;
        // Some packers reverse the two index columns. Require positive
        // script magic at one position before changing the archive layout.
        if swapped.is_none() && prefix.is_empty() && name.to_ascii_lowercase().ends_with(".rpyc") {
            let mut probe = |at| {
                let mut header = [0; 10];
                reader.seek(SeekFrom::Start(at)).is_ok()
                    && reader.read_exact(&mut header).is_ok()
                    && compiled_header(&header)
            };
            if probe(offset) {
                swapped = Some(false);
            } else if probe(length) {
                swapped = Some(true);
            }
        }
        entries.push(RpaEntry {
            name: name.to_owned(),
            offset,
            length,
            prefix: prefix.to_vec(),
        });
    }
    if swapped == Some(true) {
        for entry in &mut entries {
            std::mem::swap(&mut entry.offset, &mut entry.length);
        }
    }
    entries.retain(|e| e.offset <= file_len);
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
// Ren'Py `.rpy` Dialogue & Narration Extractor
// ---------------------------------------------------------------------------

/// Parse a Ren'Py `.rpy` script, extracting dialogue and narration strings cleanly while skipping
/// Python blocks, `screen`/`style`/`transform`/`init`/`define`/`image` blocks and commands.
pub fn parse_rpy_script(text: &str, counter: &mut TextCounter) {
    parse_source(text, "", |lang, event| {
        if let ScriptText::Line(raw, _) = event {
            if lang.is_empty() {
                counter.push_line(&clean_renpy_text(raw));
            }
        }
    });
}

fn parse_source(text: &str, default_lang: &str, mut emit: impl FnMut(&str, ScriptText<'_>)) {
    let mut skip_block_indent = None;
    let mut translation = None;
    let mut old = None;
    let mut menu = None;
    for raw_line in text.lines() {
        let indent = leading_indent(raw_line);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if skip_block_indent.is_some_and(|i| indent > i) {
            continue;
        }
        skip_block_indent = None;
        if menu.is_some_and(|i| indent <= i) {
            menu = None;
        }
        if translation.is_some_and(|(i, _, _)| indent <= i) {
            translation = None;
            old = None;
        }
        if let Some(header) = trimmed
            .strip_prefix("translate ")
            .and_then(|s| s.strip_suffix(':'))
        {
            let mut words = header.split_whitespace();
            if let Some(name) = words.next() {
                if !header.ends_with(" python") && !header.contains(" style ") {
                    translation = Some((
                        indent,
                        if name == "None" { default_lang } else { name },
                        words.next() == Some("strings"),
                    ));
                    continue;
                }
            }
        }
        if starts_non_dialogue_block(trimmed) {
            skip_block_indent = Some(indent);
            continue;
        }
        let (_, lang, strings) = translation.unwrap_or((0, default_lang, false));
        if strings {
            if let Some(s) = trimmed.strip_prefix("old ") {
                old = parse_py_quoted_string(s.trim_start(), 0).map(|(s, _)| s);
            } else if let Some(s) = trimmed.strip_prefix("new ") {
                if let (Some(old), Some((new, _))) =
                    (old.take(), parse_py_quoted_string(s.trim_start(), 0))
                {
                    emit(lang, ScriptText::Translation(&old, &new));
                }
            }
            continue;
        }
        if trimmed.ends_with(':') {
            if trimmed == "menu:" || trimmed.starts_with("menu ") {
                menu = Some(indent);
            } else if menu.is_some() {
                if let Some((caption, _)) = parse_py_quoted_string(trimmed, 0) {
                    emit(lang, ScriptText::Line(&caption, true));
                }
            }
            continue;
        }
        if !trimmed.starts_with('$') {
            if let Some(raw) = extract_renpy_dialogue_string(trimmed) {
                emit(lang, ScriptText::Line(&raw, false));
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
    if RENPY_NON_SPEAKER_KEYWORDS
        .binary_search(&first_lower.as_str())
        .is_ok()
    {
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
        if matches!(
            ch,
            '=' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | '.' | ':'
        ) {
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
                    && inner.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'!' | b':')
                    })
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
