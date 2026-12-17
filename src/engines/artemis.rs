//! Pure-Rust Artemis Engine (`.pfs` `pf6`/`pf8` with standard SHA-1 XOR key + `.ast` Lua
//! dialogue table extractor) scanner.

use crate::count::{clean_dialogue_line, decode_bytes, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct ArtemisScanner;

#[derive(Debug, Clone)]
pub struct PfsEntry {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct PfsArchiveIndex {
    pub version: u8,
    pub xor_key: Option<[u8; 20]>,
    pub entries: Vec<PfsEntry>,
}

impl EngineScanner for ArtemisScanner {
    fn id(&self) -> &'static str {
        "artemis"
    }

    fn display_name(&self) -> &'static str {
        "Artemis Engine"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if !find_pfs_archives(game_dir).is_empty() {
            return Some(EngineConfidence::Exact);
        }
        // Loose .ast scripts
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
                    .is_some_and(|s| s.eq_ignore_ascii_case("ast"))
            {
                return Some(EngineConfidence::High);
            }
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let pfs_files = find_pfs_archives(game_dir);
        let mut notes = Vec::new();

        #[derive(Clone)]
        enum AstSource {
            Pfs {
                archive_path: PathBuf,
                xor_key: Option<[u8; 20]>,
                entry: PfsEntry,
            },
            Loose(PathBuf),
        }

        // Virtual path -> (source_id, AstSource); later patch archives (.pfs.001) and loose files
        // override earlier base archives by exact path OR basename across distinct sources.
        let mut scripts: BTreeMap<String, (usize, AstSource)> = BTreeMap::new();
        let mut basename_to_vpath: HashMap<String, (usize, String)> = HashMap::new();
        let mut superseded = 0usize;

        for (idx, pfs_path) in pfs_files.iter().enumerate() {
            let source_id = idx + 1;
            let Ok(mut f) = File::open(pfs_path) else {
                continue;
            };
            match read_pfs_index(&mut f) {
                Ok(idx) => {
                    let mut script_count = 0usize;
                    for entry in idx.entries {
                        let norm = entry.name.replace('\\', "/").to_ascii_lowercase();
                        if is_artemis_script_entry(&norm) {
                            let base = norm.rsplit('/').next().unwrap_or(&norm).to_owned();
                            if let Some((old_src, old_vpath)) = basename_to_vpath.get(&base) {
                                if *old_src != source_id && *old_vpath != norm {
                                    scripts.remove(old_vpath);
                                    superseded += 1;
                                }
                            }
                            basename_to_vpath.insert(base, (source_id, norm.clone()));
                            scripts.insert(
                                norm,
                                (
                                    source_id,
                                    AstSource::Pfs {
                                        archive_path: pfs_path.clone(),
                                        xor_key: idx.xor_key,
                                        entry,
                                    },
                                ),
                            );
                            script_count += 1;
                        }
                    }
                    if let Some(fname) = pfs_path.file_name().and_then(|s| s.to_str()) {
                        notes.push(format!(
                            "{fname} (pf{}): {script_count} scenario scripts",
                            idx.version as char
                        ));
                    }
                }
                Err(e) => {
                    if let Some(fname) = pfs_path.file_name().and_then(|s| s.to_str()) {
                        notes.push(format!("{fname}: skipped ({e})"));
                    }
                }
            }
        }

        // Also check loose `.ast` files (highest priority)
        let loose_source_id = pfs_files.len() + 100;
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
                    .is_some_and(|s| s.eq_ignore_ascii_case("ast"))
            {
                let p = entry.into_path();
                let rel = p
                    .strip_prefix(game_dir)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase();
                let base = rel.rsplit('/').next().unwrap_or(&rel).to_owned();
                if let Some((old_src, old_vpath)) = basename_to_vpath.get(&base) {
                    if *old_src != loose_source_id && *old_vpath != rel {
                        scripts.remove(old_vpath);
                        superseded += 1;
                    }
                }
                basename_to_vpath.insert(base, (loose_source_id, rel.clone()));
                scripts.insert(rel, (loose_source_id, AstSource::Loose(p)));
            }
        }
        if superseded > 0 {
            notes.push(format!(
                "Patch overlay deduplicated {superseded} superseded Artemis scripts"
            ));
        }

        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();

        for (vpath, (_, src)) in &scripts {
            let bytes = match src {
                AstSource::Loose(p) => match std::fs::read(p) {
                    Ok(b) => b,
                    Err(_) => continue,
                },
                AstSource::Pfs {
                    archive_path,
                    xor_key,
                    entry,
                } => {
                    let f = match open_files.entry(archive_path.clone()) {
                        std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                        std::collections::btree_map::Entry::Vacant(v) => match File::open(archive_path)
                        {
                            Ok(file) => v.insert(file),
                            Err(_) => continue,
                        },
                    };
                    match read_pfs_entry_bytes(f, entry, *xor_key) {
                        Ok(b) => b,
                        Err(_) => continue,
                    }
                }
            };

            let text = decode_bytes(&bytes, EncodingHint::Auto);
            if vpath.ends_with(".ast") {
                extract_ast_dialogue(&text, &mut counter);
            } else {
                extract_artemis_txt_dialogue(&text, &mut counter);
            }
            files_scanned += 1;
        }

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else if !pfs_files.is_empty() {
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
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

fn is_artemis_script_entry(norm: &str) -> bool {
    if norm.ends_with(".ast") {
        return true;
    }
    if norm.ends_with(".txt")
        && (norm.starts_with("scenario/")
            || norm.contains("/scenario/")
            || norm.starts_with("script/")
            || norm.contains("/script/"))
    {
        let base = norm.rsplit('/').next().unwrap_or(norm);
        return !base.starts_with("sys_")
            && !base.starts_with("macro")
            && !base.contains("readme")
            && !base.contains("config");
    }
    false
}

/// Parse Artemis KAG-style `scenario/*.txt` scripts (stripping `//` comments, `*labels`,
/// `#speaker` lines, and `[tag ...]` commands while keeping `[ruby]` base text).
pub fn extract_artemis_txt_dialogue(src: &str, counter: &mut TextCounter) {
    let mut cleaned_script = String::with_capacity(src.len());
    for line in src.lines() {
        // Strip trailing `// ...` comments
        let no_comment = match line.find("//") {
            Some(pos) => &line[..pos],
            None => line,
        };
        let t = no_comment.trim();
        if t.is_empty() {
            continue;
        }
        cleaned_script.push_str(t);
        cleaned_script.push('\n');
    }
    crate::engines::kirikiri::parse_ks_script(&cleaned_script, counter);
}

/// Find top-level `.pfs`, `.pfs.000`, `.pfs.001`, ... archives sorted in overlay order
/// (`foo.pfs` first, then `foo.pfs.000`, `foo.pfs.001`, ...).
fn find_pfs_archives(game_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return Vec::new();
    };
    let mut found: Vec<(i32, PathBuf)> = Vec::new();

    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(name.ends_with(".pfs") || name.contains(".pfs.")) {
            continue;
        }
        if !has_pfs_magic(&p) {
            continue;
        }
        let prio = if name.ends_with(".pfs") {
            0
        } else if let Some((_, ext)) = name.rsplit_once('.') {
            ext.parse::<i32>().unwrap_or(10) + 1
        } else {
            1
        };
        found.push((prio, p));
    }

    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    found.into_iter().map(|(_, p)| p).collect()
}

fn has_pfs_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut m = [0u8; 3];
    f.read_exact(&mut m).is_ok() && (m == *b"pf6" || m == *b"pf8")
}

/// Read an Artemis `.pfs` (`pf6` or `pf8`) archive index from any `Read + Seek`.
pub fn read_pfs_index<R: Read + Seek>(reader: &mut R) -> Result<PfsArchiveIndex, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 11 {
        return Err(ScanError::Parse("PFS archive too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 7];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..2] != b"pf" || (hdr[2] != b'6' && hdr[2] != b'8') {
        return Err(ScanError::Parse("unsupported PFS version".into()));
    }
    let version = hdr[2];
    let index_size = u32::from_le_bytes(hdr[3..7].try_into().unwrap()) as usize;
    if index_size < 4 || 7 + index_size as u64 > file_len || index_size > 128 * 1024 * 1024 {
        return Err(ScanError::Parse("invalid PFS index size".into()));
    }

    let mut index_bytes = vec![0u8; index_size];
    reader.read_exact(&mut index_bytes)?;

    let xor_key = if version == b'8' {
        let mut hasher = Sha1::new();
        hasher.update(&index_bytes);
        let digest = hasher.finalize();
        let mut key = [0u8; 20];
        key.copy_from_slice(&digest);
        Some(key)
    } else {
        None
    };

    let count = u32::from_le_bytes(index_bytes[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut entries = Vec::with_capacity(count.min(65536));

    for _ in 0..count {
        if pos + 4 > index_bytes.len() {
            break;
        }
        let name_len = u32::from_le_bytes(index_bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + name_len + 12 > index_bytes.len() {
            break;
        }
        let name = decode_bytes(&index_bytes[pos..pos + name_len], EncodingHint::Auto);
        pos += name_len;
        let _unk = u32::from_le_bytes(index_bytes[pos..pos + 4].try_into().unwrap());
        let offset = u32::from_le_bytes(index_bytes[pos + 4..pos + 8].try_into().unwrap()) as u64;
        let size = u32::from_le_bytes(index_bytes[pos + 8..pos + 12].try_into().unwrap()) as u64;
        pos += 12;

        if offset.saturating_add(size) <= file_len {
            entries.push(PfsEntry { name, offset, size });
        }
    }

    Ok(PfsArchiveIndex {
        version,
        xor_key,
        entries,
    })
}

/// Read an entry from a PFS archive completely in memory, applying `pf8` SHA-1 XOR if needed.
pub fn read_pfs_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &PfsEntry,
    xor_key: Option<[u8; 20]>,
) -> Result<Vec<u8>, ScanError> {
    if entry.size > 32 * 1024 * 1024 {
        return Err(ScanError::Parse("PFS entry too large".into()));
    }
    reader.seek(SeekFrom::Start(entry.offset))?;
    let mut buf = vec![0u8; entry.size as usize];
    reader.read_exact(&mut buf)?;
    if let Some(key) = xor_key {
        for (i, b) in buf.iter_mut().enumerate() {
            *b ^= key[i % 20];
        }
    }
    Ok(buf)
}

/// Extract dialogue/narration lines from an Artemis `.ast` Lua script table.
///
/// Handles both single-language (`text = { { "line1", {"rt2"}, "line2" } }`)
/// and multi-language (`text = { ja = { ... }, cn = { ... } }`) blocks without double-counting.
pub fn extract_ast_dialogue(ast_src: &str, counter: &mut TextCounter) {
    let bytes = ast_src.as_bytes();
    let mut pos = 0usize;

    while let Some(rel) = find_text_table_start(&ast_src[pos..]) {
        let brace_pos = pos + rel;
        let Some(end_brace) = find_matching_brace(bytes, brace_pos) else {
            break;
        };
        let block = &ast_src[brace_pos + 1..end_brace];
        extract_from_text_block(block, counter);
        pos = end_brace + 1;
    }
}

/// Find the opening `{` of a `text = {` table assignment (not inside a quoted string).
fn find_text_table_start(src: &str) -> Option<usize> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;

    while i < b.len() {
        if b[i] == b'"' {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if in_str {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        // Check for word `text` followed by optional whitespace, `=`, optional whitespace, `{`
        if b[i..].starts_with(b"text") {
            let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            let next_ok = i + 4 < b.len()
                && !(b[i + 4].is_ascii_alphanumeric() || b[i + 4] == b'_');
            if prev_ok && next_ok {
                let mut j = i + 4;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < b.len() && b[j] == b'=' {
                    j += 1;
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'{' {
                        return Some(j);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn find_matching_brace(b: &[u8], open_pos: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_pos;
    let mut in_str = false;

    while i < b.len() {
        let ch = b[i];
        if in_str {
            if ch == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_from_text_block(block: &str, counter: &mut TextCounter) {
    // Check if the block has language sub-keys (e.g. `cn = { ... }`, `zh = { ... }`, `ja = { ... }`).
    // If multiple language keys exist, prefer Chinese patch (`cn`/`zh`/`chs`/`cht`) > `ja` > `en`
    // so we never double-count the same line in two languages!
    let lang_keys = ["cn", "zh", "chs", "cht", "ja", "jp", "en"];
    for key in lang_keys {
        if let Some(sub) = find_named_subtable(block, key) {
            extract_dialogue_lines_from_list(sub, counter);
            return;
        }
    }

    // Otherwise single-language `text = { { "line", {"rt2"}, "line2" }, ... }`
    extract_dialogue_lines_from_list(block, counter);
}

fn find_named_subtable<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let b = src.as_bytes();
    let kb = key.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;

    while i < b.len() {
        let ch = b[i];
        if in_str {
            if ch == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b[i..].starts_with(kb) => {
                let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
                let next_ok = i + kb.len() < b.len()
                    && !(b[i + kb.len()].is_ascii_alphanumeric() || b[i + kb.len()] == b'_');
                if prev_ok && next_ok {
                    let mut j = i + kb.len();
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'=' {
                        j += 1;
                        while j < b.len() && b[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < b.len() && b[j] == b'{' {
                            if let Some(end) = find_matching_brace(b, j) {
                                return Some(&src[j + 1..end]);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Parse an Artemis dialogue list `{ { "hello", {"rt2"}, "world" }, { ... } }`
/// where top-level `{ ... }` items represent one displayed dialogue line and nested `{ "rt2" }` /
/// `{ "ruby", text="..." }` are inline formatting tags.
fn extract_dialogue_lines_from_list(list_src: &str, counter: &mut TextCounter) {
    let b = list_src.as_bytes();
    let mut i = 0usize;
    let mut current_line = String::new();
    let mut depth = 0usize;
    let mut found_subtables = false;

    while i < b.len() {
        match b[i] {
            b'{' => {
                if depth == 0 {
                    // Start of a dialogue item `{ ... }`
                    found_subtables = true;
                    current_line.clear();
                    depth = 1;
                    i += 1;
                } else {
                    // Nested inline tag table inside a dialogue item, e.g. `{"rt2"}` or `{"ruby", text="..."}`
                    if let Some(end) = find_matching_brace(b, i) {
                        let tag_inner = &list_src[i + 1..end];
                        if tag_inner.contains("\"rt2\"") || tag_inner.contains("\"br\"") {
                            if !current_line.is_empty() && !current_line.ends_with(' ') {
                                current_line.push(' ');
                            }
                        }
                        i = end + 1;
                    } else {
                        i += 1;
                    }
                }
            }
            b'}' => {
                if depth == 1 {
                    let cleaned = clean_dialogue_line(&current_line);
                    if !cleaned.is_empty() {
                        counter.push_line(&cleaned);
                    }
                    current_line.clear();
                    depth = 0;
                }
                i += 1;
            }
            b'"' => {
                let (s, next_i) = parse_lua_quoted_string(list_src, i);
                // Ignore key assignments like `name = "..."` or `vo = "..."`
                let is_attr_val = is_preceded_by_equals(b, i);
                if !is_attr_val && !is_ast_tag_keyword(&s) {
                    if depth == 1 {
                        current_line.push_str(&s);
                    } else if depth == 0 && !found_subtables {
                        let cleaned = clean_dialogue_line(&s);
                        if !cleaned.is_empty() {
                            counter.push_line(&cleaned);
                        }
                    }
                }
                i = next_i;
            }
            _ => i += 1,
        }
    }
}

fn is_preceded_by_equals(b: &[u8], quote_pos: usize) -> bool {
    let mut j = quote_pos;
    while j > 0 {
        j -= 1;
        if b[j].is_ascii_whitespace() {
            continue;
        }
        return b[j] == b'=';
    }
    false
}

fn is_ast_tag_keyword(s: &str) -> bool {
    matches!(
        s,
        "rt2" | "br" | "ruby" | "exfont" | "font" | "vo" | "name" | "txkey" | "fg" | "bg" | "bgm"
            | "se" | "wait" | "quake"
    )
}

fn parse_lua_quoted_string(src: &str, start_quote: usize) -> (String, usize) {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = start_quote + 1;

    while i < b.len() {
        let ch = b[i];
        if ch == b'"' {
            return (String::from_utf8_lossy(&out).into_owned(), i + 1);
        }
        if ch == b'\\' && i + 1 < b.len() {
            let next = b[i + 1];
            match next {
                b'n' | b'r' => out.push(b' '),
                b't' => out.push(b' '),
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                _ => out.push(next),
            }
            i += 2;
            continue;
        }
        out.push(ch);
        i += 1;
    }

    (String::from_utf8_lossy(&out).into_owned(), b.len())
}
