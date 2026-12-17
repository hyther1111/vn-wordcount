//! Pure-Rust AliceSoft System 4 (`.ain`) in-memory scanner.
//!
//! Supports both `AI2\0` zlib-compressed `.ain` files and raw uncompressed `VERS` `.ain`
//! binaries, extracting story dialogue from `MSG1` (AIN v6+ obfuscated `byte - 0x60 - i`)
//! and `MSG0` (AIN v4/v5 null-terminated plaintext), with automatic corpus-level CJK encoding
//! detection (handling Japanese Shift-JIS, Shift-JIS-encoded Chinese fan patches, GBK, and UTF-8).

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, is_likely_dialogue, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use flate2::read::ZlibDecoder;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct AliceSoftScanner;

const MAX_AIN_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_AIN_UNCOMP_BYTES: usize = 256 * 1024 * 1024;

impl EngineScanner for AliceSoftScanner {
    fn id(&self) -> &'static str {
        "alicesoft"
    }

    fn display_name(&self) -> &'static str {
        "AliceSoft System 4"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let ains = discover_ain_files(game_dir);
        if ains.iter().any(|p| is_valid_ain_file(p)) {
            return Some(EngineConfidence::Exact);
        }
        if game_dir.join("AliceStart.ini").is_file() {
            return Some(EngineConfidence::High);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let ains: Vec<PathBuf> = discover_ain_files(game_dir)
            .into_iter()
            .filter(|p| is_valid_ain_file(p))
            .collect();

        if ains.is_empty() {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes
                .push("AliceSoft System 4 detected, but no readable .ain file was found".into());
            return Ok(res);
        }

        // Prefer the primary `.ain` file (typically there is 1 at top level; if multiple exist,
        // pick the top-level / largest valid `.ain` so backup or auxiliary copies aren't doubled).
        let primary = &ains[0];
        let rel = primary
            .strip_prefix(game_dir)
            .unwrap_or(primary)
            .to_string_lossy()
            .into_owned();

        let raw = std::fs::read(primary)?;
        let Some(parsed) = parse_ain_bytes(&raw) else {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes
                .push(format!("Failed to decompress or parse {rel}"));
            return Ok(res);
        };

        if parsed.filtered_by_bytecode {
            notes.push(format!(
                "Parsed {rel} (AIN VERS={}, section={}, {}/{} bytecode-referenced messages, encoding={})",
                parsed.version,
                parsed.section_tag,
                parsed.raw_messages.len(),
                parsed.total_table_messages,
                parsed.encoding_label
            ));
        } else {
            notes.push(format!(
                "Parsed {rel} (AIN VERS={}, section={}, {} raw messages, encoding={})",
                parsed.version,
                parsed.section_tag,
                parsed.raw_messages.len(),
                parsed.encoding_label
            ));
        }

        let mut counter = TextCounter::new();
        for msg in &parsed.decoded_messages {
            let cleaned = clean_alicesoft_line(msg);
            if !cleaned.is_empty() {
                counter.push_line(&cleaned);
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
            1,
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

#[derive(Debug)]
pub struct ParsedAin {
    pub version: u32,
    pub section_tag: &'static str,
    pub raw_messages: Vec<Vec<u8>>,
    pub decoded_messages: Vec<String>,
    pub encoding_label: &'static str,
    pub total_table_messages: usize,
    pub filtered_by_bytecode: bool,
}

fn discover_ain_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<(usize, u64, PathBuf)> = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(2)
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
            .is_some_and(|e| e.eq_ignore_ascii_case("ain"))
        {
            let len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            if len >= 16 && len <= MAX_AIN_FILE_BYTES {
                found.push((entry.depth(), len, p.to_path_buf()));
            }
        }
    }
    // Prefer shallowest depth (top-level), then largest `.ain`
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.cmp(&b.2)));
    found.into_iter().map(|(_, _, p)| p).collect()
}

fn is_valid_ain_file(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    &magic == b"AI2\0" || &magic == b"VERS"
}

/// Decompress (if `AI2\0` zlib-wrapped) and parse an AliceSoft `.ain` binary strictly in RAM.
pub fn parse_ain_bytes(raw: &[u8]) -> Option<ParsedAin> {
    let data_cow: std::borrow::Cow<'_, [u8]> = if raw.starts_with(b"AI2\0") {
        if raw.len() < 18 {
            return None;
        }
        let uncomp_hint = u32::from_le_bytes(raw[8..12].try_into().ok()?) as usize;
        if uncomp_hint == 0 || uncomp_hint > MAX_AIN_UNCOMP_BYTES {
            return None;
        }
        let mut decoder = ZlibDecoder::new(&raw[16..]);
        let mut out = Vec::with_capacity(uncomp_hint.min(32 * 1024 * 1024));
        decoder.read_to_end(&mut out).ok()?;
        std::borrow::Cow::Owned(out)
    } else if raw.starts_with(b"VERS") {
        std::borrow::Cow::Borrowed(raw)
    } else {
        return None;
    };

    let data = data_cow.as_ref();
    if data.len() < 8 || &data[0..4] != b"VERS" {
        return None;
    }
    let version = u32::from_le_bytes(data[4..8].try_into().ok()?);

    // Try MSG1 first (AIN v6+ obfuscated length-prefixed messages), then MSG0 (AIN v4/v5),
    // then STR0 only if neither MSG section yielded messages.
    let (section_tag, mut raw_messages) = if let Some(msgs) = extract_msg1_section(data) {
        ("MSG1", msgs)
    } else if let Some(msgs) = extract_null_terminated_section(data, b"MSG0") {
        ("MSG0", msgs)
    } else if let Some(msgs) = extract_null_terminated_section(data, b"STR0") {
        ("STR0", msgs)
    } else {
        return None;
    };

    let total_table_messages = raw_messages.len();
    let mut filtered_by_bytecode = false;

    // Patched AliceSoft `.ain` files frequently append a duplicate or translated message table
    // and rewrite bytecode `MSG` (0x0059) instructions to point exclusively to the appended range,
    // leaving the original half completely unreferenced in `MSG1`/`MSG0`. Filter to messages
    // referenced by `CODE` when a valid `CODE` section is present; otherwise fall back to
    // collapsing an exact duplicated table.
    if section_tag == "MSG1" || section_tag == "MSG0" {
        if let Some(code) = extract_code_section(data) {
            if let Some(referenced) = extract_referenced_msg_indices(code, raw_messages.len()) {
                raw_messages = raw_messages
                    .into_iter()
                    .enumerate()
                    .filter_map(|(idx, msg)| referenced[idx].then_some(msg))
                    .collect();
                filtered_by_bytecode = true;
            }
        }
        if !filtered_by_bytecode {
            collapse_exact_duplicate_halves(&mut raw_messages);
        }
    }

    // Detect corpus-level encoding (UTF-8 vs Shift-JIS vs GBK vs Big5)
    let sample_refs: Vec<&[u8]> = raw_messages
        .iter()
        .filter(|m| m.iter().any(|&b| b >= 0x80))
        .take(512)
        .map(Vec::as_slice)
        .collect();

    let utf8_valid = !sample_refs.is_empty()
        && sample_refs
            .iter()
            .filter(|s| std::str::from_utf8(s).is_ok())
            .count()
            * 10
            >= sample_refs.len() * 9;

    let (encoding_label, decoded_messages) = if utf8_valid {
        let dec = raw_messages
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        ("UTF-8", dec)
    } else {
        let enc = detect_legacy_encoding_for_corpus(&sample_refs);
        let label = if std::ptr::eq(enc, encoding_rs::SHIFT_JIS) {
            "Shift-JIS"
        } else if std::ptr::eq(enc, encoding_rs::GB18030) {
            "GB18030"
        } else {
            "Big5"
        };
        let dec = raw_messages
            .iter()
            .map(|b| {
                if let Ok(s) = std::str::from_utf8(b) {
                    s.to_owned()
                } else {
                    enc.decode(b).0.into_owned()
                }
            })
            .collect();
        (label, dec)
    };

    Some(ParsedAin {
        version,
        section_tag,
        raw_messages,
        decoded_messages,
        encoding_label,
        total_table_messages,
        filtered_by_bytecode,
    })
}

/// Locate the `CODE` bytecode section (`"CODE"`, `byte_len: u32`, `code[byte_len]`)
/// validated by checking that the section ends cleanly on EOF or a subsequent 4-byte AIN tag.
fn extract_code_section(data: &[u8]) -> Option<&[u8]> {
    let mut search = 8usize;
    while let Some(rel) = find_tag(&data[search..], b"CODE") {
        let pos = search + rel;
        search = pos + 4;
        if pos + 8 > data.len() {
            break;
        }
        let code_len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        let start = pos + 8;
        let end = start.checked_add(code_len)?;
        if code_len >= 6 && end <= data.len() && (end == data.len() || looks_like_ain_tag(&data[end..]))
        {
            return Some(&data[start..end]);
        }
    }
    None
}

/// Scan 2-byte-aligned System 4 bytecode for `MSG` (`0x0059`, followed by `u32 msg_index`)
/// and return a bitmask of referenced message indices.
///
/// Returns `None` if too few valid `MSG` references are found (< 5% on tables with > 20 entries),
/// protecting against hypothetical AIN variants with different `MSG` opcodes.
fn extract_referenced_msg_indices(code: &[u8], msg_count: usize) -> Option<Vec<bool>> {
    if msg_count == 0 || code.len() < 6 {
        return None;
    }
    const OP_MSG: u16 = 0x0059;
    let mut referenced = vec![false; msg_count];
    let mut ref_count = 0usize;
    let mut off = 0usize;
    while off + 6 <= code.len() {
        let op = u16::from_le_bytes([code[off], code[off + 1]]);
        if op == OP_MSG {
            let mid = u32::from_le_bytes([
                code[off + 2],
                code[off + 3],
                code[off + 4],
                code[off + 5],
            ]) as usize;
            if mid < msg_count && !referenced[mid] {
                referenced[mid] = true;
                ref_count += 1;
            }
        }
        off += 2;
    }
    if ref_count == 0 {
        return None;
    }
    if msg_count > 20 && ref_count.saturating_mul(20) < msg_count {
        return None;
    }
    Some(referenced)
}

/// Fallback when no `CODE` section is present: if the message table (after an optional leading
/// empty sentinel at index 0) consists of two byte-for-byte identical halves, keep only one half.
fn collapse_exact_duplicate_halves(msgs: &mut Vec<Vec<u8>>) {
    if msgs.len() >= 3 && msgs[0].is_empty() && (msgs.len() - 1) % 2 == 0 {
        let half = (msgs.len() - 1) / 2;
        if msgs[1..=half] == msgs[half + 1..] {
            msgs.truncate(half + 1);
            return;
        }
    }
    if msgs.len() >= 2 && msgs.len() % 2 == 0 {
        let half = msgs.len() / 2;
        if msgs[..half] == msgs[half..] {
            msgs.truncate(half);
        }
    }
}

/// Locate and decrypt the `MSG1` section (`"MSG1"`, `count: u32`, `unknown: u32`, followed by
/// `count` entries of `(len: u32, obfuscated_bytes[len])` decrypted via `b - 0x60 - i`).
fn extract_msg1_section(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut search = 8usize;
    while let Some(rel) = find_tag(&data[search..], b"MSG1") {
        let pos = search + rel;
        search = pos + 4;
        if pos + 12 > data.len() {
            break;
        }
        let count = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        if count == 0 || count > 2_000_000 {
            continue;
        }
        // Validate by walking all `count` entries and verifying the stream lands cleanly on a
        // subsequent 4-byte ASCII section tag (or EOF).
        let mut p = pos + 12;
        let mut msgs = Vec::with_capacity(count.min(65_536));
        let mut ok = true;
        for _ in 0..count {
            if p + 4 > data.len() {
                ok = false;
                break;
            }
            let len = u32::from_le_bytes(data[p..p + 4].try_into().ok()?) as usize;
            p += 4;
            if len > 65_536 || p + len > data.len() {
                ok = false;
                break;
            }
            let mut dec = Vec::with_capacity(len);
            for (i, &b) in data[p..p + len].iter().enumerate() {
                let d = b.wrapping_sub(0x60).wrapping_sub(i as u8);
                if d != 0 {
                    dec.push(d);
                }
            }
            p += len;
            msgs.push(dec);
        }
        if ok && (p == data.len() || looks_like_ain_tag(&data[p..])) {
            return Some(msgs);
        }
    }
    None
}

/// Locate and read a null-terminated string section (`MSG0` or `STR0`: `tag`, `count: u32`,
/// followed by `count` NUL-terminated byte strings).
fn extract_null_terminated_section(data: &[u8], tag: &[u8; 4]) -> Option<Vec<Vec<u8>>> {
    let mut search = 8usize;
    while let Some(rel) = find_tag(&data[search..], tag) {
        let pos = search + rel;
        search = pos + 4;
        if pos + 8 > data.len() {
            break;
        }
        let count = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        if count == 0 || count > 2_000_000 {
            continue;
        }
        let mut p = pos + 8;
        let mut msgs = Vec::with_capacity(count.min(65_536));
        let mut ok = true;
        for _ in 0..count {
            if p >= data.len() {
                ok = false;
                break;
            }
            let Some(nul_rel) = memchr::memchr(0, &data[p..]) else {
                ok = false;
                break;
            };
            if nul_rel > 65_536 {
                ok = false;
                break;
            }
            msgs.push(data[p..p + nul_rel].to_vec());
            p += nul_rel + 1;
        }
        if ok && (p == data.len() || looks_like_ain_tag(&data[p..])) {
            return Some(msgs);
        }
    }
    None
}

fn looks_like_ain_tag(slice: &[u8]) -> bool {
    if slice.len() < 4 {
        return false;
    }
    slice[..4]
        .iter()
        .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn find_tag(haystack: &[u8], tag: &[u8; 4]) -> Option<usize> {
    let mut start = 0usize;
    while start + 4 <= haystack.len() {
        let rel = memchr::memchr(tag[0], &haystack[start..=haystack.len() - 4])?;
        let pos = start + rel;
        if &haystack[pos..pos + 4] == tag {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn clean_alicesoft_line(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Filter AliceSoft debug/dev labels and key=value menu lines (e.g. `◆メイン ＝`, `あどぶテスト`)
    if trimmed == "あどぶテスト"
        || trimmed.starts_with('◆')
        || trimmed.starts_with('■')
        || trimmed.contains("進行フラグ確認")
        || trimmed.contains("AsraFramework")
        || trimmed.starts_with('%')
    {
        return String::new();
    }

    // Strip System 4 ruby/inline formatting codes if present
    let cleaned = clean_dialogue_line(trimmed);
    if cleaned.is_empty() {
        return String::new();
    }

    // Reject printf-style system templates like `読み込みに失敗しました【%s】`
    if (cleaned.contains("%s") || cleaned.contains("%d") || cleaned.contains("%f"))
        && !cleaned.contains('「')
        && !cleaned.contains('『')
    {
        return String::new();
    }

    // Reject bare speaker nameplates or single unpunctuated short labels (`【ランス】` or `ランス`)
    let unwrapped = cleaned
        .strip_prefix('【')
        .and_then(|s| s.strip_suffix('】'))
        .unwrap_or(&cleaned);
    if unwrapped != cleaned && unwrapped.chars().count() <= 12 {
        return String::new();
    }

    if cleaned.chars().any(is_cjk) {
        if is_likely_dialogue(&cleaned) {
            cleaned
        } else {
            String::new()
        }
    } else if cleaned.split_whitespace().count() >= 3 && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}
