//! Pure-Rust Majiro (`MajiroArcV1/V2/V3` `.arc` + `MajiroObjV1`/`MajiroObjX1` `.mjo`) scanner.
//!
//! Decrypts `MajiroObjX1.000` bytecode strictly in memory using the standard 1024-byte IEEE 802.3
//! CRC32 XOR table and walks Majiro bytecode opcodes (`0x0840` text, `0x0841` control, `0x0801`
//! ldstr) to extract clean dialogue while excluding asset tokens and speaker-only labels.

use crate::count::{
    clean_dialogue_line, decode_bytes, detect_legacy_encoding_for_corpus, is_cjk,
    is_likely_dialogue, EncodingHint, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct MajiroScanner;

const MAX_MJO_BYTES: usize = 32 * 1024 * 1024;
const MAX_INDEX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct MajiroEntry {
    pub name: String,
    pub offset: u64,
    pub size: u32,
}

impl EngineScanner for MajiroScanner {
    fn id(&self) -> &'static str {
        "majiro"
    }

    fn display_name(&self) -> &'static str {
        "Majiro"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        for p in find_arc_files(game_dir) {
            if is_majiro_arc(&p) {
                return Some(EngineConfidence::Exact);
            }
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut archives_used = 0usize;

        // First check Enigma Virtual Box (`EVB\0`) containers (e.g. `*_cn.exe`) for localized
        // `#txt/*.txt` translation tables (UTF-16LE / UTF-8). If present with substantial dialogue,
        // prefer them cleanly over the base Japanese `.mjo` archives.
        let mut evb_txt_counter = TextCounter::new();
        let mut evb_txt_files = 0usize;
        let mut evb_txt_containers = 0usize;
        let mut seen_txt_fps: HashSet<(String, usize, u64)> = HashSet::new();
        for evb_path in crate::engines::evb::find_evb_containers(game_dir, 2) {
            let Ok(mut ef) = File::open(&evb_path) else {
                continue;
            };
            let Some(entries) = crate::engines::evb::read_evb_entries(&mut ef) else {
                continue;
            };
            let mut this_hits = 0usize;
            for entry in entries {
                let path_lower = entry.path.to_ascii_lowercase();
                let fname = entry.file_name().to_ascii_lowercase();
                if !fname.ends_with(".txt")
                    || (!path_lower.contains("#txt/") && !path_lower.contains("/txt/"))
                {
                    continue;
                }
                let pseudo_mjo = format!("{}.mjo", fname.trim_end_matches(".txt"));
                if !is_story_mjo_name(&pseudo_mjo) {
                    continue;
                }
                let Some(raw) = crate::engines::evb::read_evb_entry_bytes(&mut ef, &entry) else {
                    continue;
                };
                if raw.is_empty() {
                    continue;
                }
                let fp = (fname, raw.len(), fnv1a_bytes(&raw));
                if !seen_txt_fps.insert(fp) {
                    continue;
                }
                let text = decode_bytes(&raw, EncodingHint::Auto);
                let before = evb_txt_counter.line_count;
                emit_majiro_evb_txt_dialogue(&text, &mut evb_txt_counter);
                if evb_txt_counter.line_count > before {
                    evb_txt_files += 1;
                    this_hits += 1;
                }
            }
            if this_hits > 0 {
                evb_txt_containers += 1;
                let rel = evb_path
                    .strip_prefix(game_dir)
                    .unwrap_or(&evb_path)
                    .to_string_lossy()
                    .into_owned();
                notes.push(format!("{rel} (EVB): scanned {this_hits} localized #txt scripts"));
            }
        }

        let has_evb_txt = evb_txt_counter.total_chars_no_punct >= 500;
        let evb_notes = if has_evb_txt {
            let mut n = std::mem::take(&mut notes);
            n.push(format!(
                "Used localized EVB #txt scripts from {evb_txt_containers} container(s) (overrides base .mjo)"
            ));
            n
        } else {
            notes.clear();
            Vec::new()
        };

        // Deduplicate byte-identical and near-identical `.mjo` scripts shared across
        // multi-episode anthologies or base + update archives.
        let mut seen_mjo_fingerprints: HashSet<(String, usize, u64)> = HashSet::new();
        let mut per_script_entries: Vec<(Vec<MjoEvent>, HashSet<u64>)> = Vec::new();
        let mut scripts_by_name: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::new();
        let mut near_dup_skipped = 0usize;
        let mut sample_slices: Vec<Vec<u8>> = Vec::new();

        for arc_path in find_arc_files(game_dir) {
            if !is_majiro_arc(&arc_path) {
                continue;
            }
            let Ok(mut f) = File::open(&arc_path) else {
                continue;
            };
            let Ok(entries) = read_majiro_arc_index(&mut f) else {
                continue;
            };

            let mjo_entries: Vec<MajiroEntry> = entries
                .into_iter()
                .filter(|e| is_story_mjo_name(&e.name))
                .collect();
            if mjo_entries.is_empty() {
                continue;
            }

            archives_used += 1;
            let mut arc_hits = 0usize;

            for entry in mjo_entries {
                if entry.size == 0 || (entry.size as usize) > MAX_MJO_BYTES {
                    continue;
                }
                if f.seek(SeekFrom::Start(entry.offset)).is_err() {
                    continue;
                }
                let mut raw = vec![0u8; entry.size as usize];
                if f.read_exact(&mut raw).is_err() {
                    continue;
                }

                let name_lower = entry.name.to_ascii_lowercase();
                let fp = (name_lower.clone(), raw.len(), fnv1a_bytes(&raw));
                if !seen_mjo_fingerprints.insert(fp) {
                    continue;
                }

                let Ok(bytecode) = decrypt_mjo_bytecode(&raw) else {
                    continue;
                };
                let events = extract_mjo_events(&bytecode);
                if !events.is_empty() {
                    let mut text_hashes: HashSet<u64> = HashSet::new();
                    for ev in &events {
                        if let MjoEvent::Text(bytes) = ev {
                            if !bytes.is_empty() {
                                text_hashes.insert(fnv1a_bytes(bytes));
                            }
                            if sample_slices.len() < 512 && bytes.iter().any(|&b| b >= 0x80) {
                                sample_slices.push(bytes.clone());
                            }
                        }
                    }

                    // If another archive already supplied a `.mjo` with the same filename whose
                    // extracted text segments overlap >= 50% (e.g., recompiled anthology copy or
                    // stub), keep the richer version rather than counting the script twice.
                    let mut merged_near_dup = false;
                    if let Some(existing_indices) = scripts_by_name.get(&name_lower) {
                        for &idx in existing_indices {
                            let existing_hashes = &per_script_entries[idx].1;
                            let min_len = text_hashes.len().min(existing_hashes.len());
                            if min_len > 0 {
                                let shared = text_hashes.intersection(existing_hashes).count();
                                if shared * 2 >= min_len {
                                    if text_hashes.len() > existing_hashes.len() {
                                        per_script_entries[idx] = (events.clone(), text_hashes.clone());
                                    }
                                    near_dup_skipped += 1;
                                    merged_near_dup = true;
                                    break;
                                }
                            }
                        }
                    }

                    if merged_near_dup {
                        continue;
                    }

                    let new_idx = per_script_entries.len();
                    per_script_entries.push((events, text_hashes));
                    scripts_by_name.entry(name_lower).or_default().push(new_idx);
                }
                files_scanned += 1;
                arc_hits += 1;
            }

            if arc_hits > 0 {
                let rel = arc_path
                    .strip_prefix(game_dir)
                    .unwrap_or(&arc_path)
                    .to_string_lossy()
                    .into_owned();
                notes.push(format!("{rel}: scanned {arc_hits} unique .mjo scripts in memory"));
            }
        }

        if near_dup_skipped > 0 {
            notes.push(format!(
                "Deduplicated {near_dup_skipped} near-identical cross-archive .mjo script(s)"
            ));
        }

        if !per_script_entries.is_empty() {
            let refs: Vec<&[u8]> = sample_slices.iter().map(|v| v.as_slice()).collect();
            let enc = detect_legacy_encoding_for_corpus(&refs);
            notes.push(format!(
                "Majiro corpus encoding: {} ({archives_used} archive(s))",
                enc.name()
            ));

            for (events, _) in per_script_entries {
                emit_mjo_dialogue(&events, enc, &mut counter);
            }
        }

        if has_evb_txt {
            let mut res = ScanResult::from_counter(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Supported,
                evb_txt_files,
                0,
                &evb_txt_counter,
                opts,
                evb_notes,
            );
            crate::apply_base_jp_companion(&mut res, &counter, "base .mjo archives");
            return Ok(res);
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

fn find_arc_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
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
                .is_some_and(|s| s.eq_ignore_ascii_case("arc"))
        {
            out.push(entry.into_path());
        }
    }
    out.sort();
    out
}

fn is_majiro_arc(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 16];
    f.read_exact(&mut magic).is_ok()
        && (&magic == b"MajiroArcV1.000\0"
            || &magic == b"MajiroArcV2.000\0"
            || &magic == b"MajiroArcV3.000\0")
}

/// Parse `MajiroArcV1.000`, `MajiroArcV2.000`, or `MajiroArcV3.000` archive index in memory.
pub fn read_majiro_arc_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<Vec<MajiroEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 28 {
        return Err(ScanError::Parse("Majiro .arc too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 28];
    reader.read_exact(&mut hdr)?;

    let version: u8 = if &hdr[0..16] == b"MajiroArcV1.000\0" {
        1
    } else if &hdr[0..16] == b"MajiroArcV2.000\0" {
        2
    } else if &hdr[0..16] == b"MajiroArcV3.000\0" {
        3
    } else {
        return Err(ScanError::Parse("unsupported Majiro archive magic".into()));
    };

    let count = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let names_offset = u32::from_le_bytes(hdr[20..24].try_into().unwrap()) as u64;
    let data_offset = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as u64;

    if count == 0 {
        return Ok(Vec::new());
    }
    if count > 200_000
        || names_offset < 28
        || data_offset < names_offset
        || data_offset > file_len
        || (data_offset as usize) > MAX_INDEX_BYTES
    {
        return Err(ScanError::Parse("invalid Majiro archive header bounds".into()));
    }

    let entry_size: usize = match version {
        1 => 8,
        2 => 12,
        3 => 16,
        _ => unreachable!(),
    };

    let required_table = 28u64 + (count as u64) * (entry_size as u64);
    if required_table > names_offset {
        return Err(ScanError::Parse("Majiro entry table overlaps name table".into()));
    }

    reader.seek(SeekFrom::Start(0))?;
    let mut index_buf = vec![0u8; data_offset as usize];
    reader.read_exact(&mut index_buf)?;

    // Parse filenames (count NUL-terminated Shift-JIS strings)
    let mut names = Vec::with_capacity(count);
    let mut np = names_offset as usize;
    for _ in 0..count {
        if np >= index_buf.len() {
            break;
        }
        let start = np;
        while np < index_buf.len() && index_buf[np] != 0 {
            np += 1;
        }
        let raw_name = &index_buf[start..np];
        let name = if let Ok(s) = std::str::from_utf8(raw_name) {
            s.to_owned()
        } else {
            encoding_rs::SHIFT_JIS.decode(raw_name).0.into_owned()
        };
        names.push(name);
        if np < index_buf.len() {
            np += 1;
        }
    }

    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let off_pos = 28 + i * entry_size;
        let (offset, size) = match version {
            1 => {
                let offset =
                    u32::from_le_bytes(index_buf[off_pos + 4..off_pos + 8].try_into().unwrap())
                        as u64;
                let next_offset = if i + 1 < count {
                    u32::from_le_bytes(
                        index_buf[off_pos + entry_size + 4..off_pos + entry_size + 8]
                            .try_into()
                            .unwrap(),
                    ) as u64
                } else if off_pos + entry_size + 8 <= names_offset as usize {
                    let sentinel = u32::from_le_bytes(
                        index_buf[off_pos + entry_size + 4..off_pos + entry_size + 8]
                            .try_into()
                            .unwrap(),
                    ) as u64;
                    if sentinel >= offset && sentinel <= file_len {
                        sentinel
                    } else {
                        file_len
                    }
                } else {
                    file_len
                };
                let size = next_offset.saturating_sub(offset) as u32;
                (offset, size)
            }
            2 => {
                let offset =
                    u32::from_le_bytes(index_buf[off_pos + 4..off_pos + 8].try_into().unwrap())
                        as u64;
                let size =
                    u32::from_le_bytes(index_buf[off_pos + 8..off_pos + 12].try_into().unwrap());
                (offset, size)
            }
            3 => {
                let offset =
                    u32::from_le_bytes(index_buf[off_pos + 8..off_pos + 12].try_into().unwrap())
                        as u64;
                let size =
                    u32::from_le_bytes(index_buf[off_pos + 12..off_pos + 16].try_into().unwrap());
                (offset, size)
            }
            _ => unreachable!(),
        };

        if offset.saturating_add(size as u64) > file_len {
            continue;
        }
        let name = names.get(i).cloned().unwrap_or_default();
        entries.push(MajiroEntry { name, offset, size });
    }

    Ok(entries)
}

/// Generate the standard 1024-byte IEEE 802.3 CRC32 XOR key table used by `MajiroObjX1.000`.
pub fn majiro_crc32_xor_key() -> [u8; 1024] {
    let mut key = [0u8; 1024];
    for i in 0u32..256 {
        let mut c = i;
        for _ in 0..8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
        }
        let base = (i as usize) * 4;
        key[base..base + 4].copy_from_slice(&c.to_le_bytes());
    }
    key
}

/// Extract (and decrypt if `MajiroObjX1.000`) bytecode from a `.mjo` script strictly in RAM.
pub fn decrypt_mjo_bytecode(mjo: &[u8]) -> Result<Vec<u8>, ScanError> {
    if mjo.len() < 32 {
        return Err(ScanError::Parse(".mjo too small".into()));
    }
    let encrypted = if &mjo[0..16] == b"MajiroObjX1.000\0" {
        true
    } else if &mjo[0..16] == b"MajiroObjV1.000\0" {
        false
    } else {
        return Err(ScanError::Parse("invalid .mjo magic".into()));
    };

    let entry_count = u32::from_le_bytes(mjo[24..28].try_into().unwrap()) as usize;
    let code_size_off = 28usize
        .checked_add(entry_count.saturating_mul(8))
        .ok_or_else(|| ScanError::Parse(".mjo entry table overflow".into()))?;
    if code_size_off + 4 > mjo.len() {
        return Err(ScanError::Parse(".mjo header truncated".into()));
    }

    let code_size = u32::from_le_bytes(mjo[code_size_off..code_size_off + 4].try_into().unwrap())
        as usize;
    let code_start = code_size_off + 4;
    let avail = mjo.len().saturating_sub(code_start);
    let actual_len = code_size.min(avail);

    let mut code = mjo[code_start..code_start + actual_len].to_vec();
    if encrypted {
        let key = majiro_crc32_xor_key();
        for (idx, b) in code.iter_mut().enumerate() {
            *b ^= key[idx & 1023];
        }
    }
    Ok(code)
}

#[derive(Debug, Clone)]
pub enum MjoEvent {
    Text(Vec<u8>),
    Break,
}

/// Walk Majiro `.mjo` bytecode to extract `0x0840` text ops and `0x0841` paragraph breaks
/// while skipping `0x0801` string literals (asset filenames, voice IDs, flags).
pub fn extract_mjo_events(code: &[u8]) -> Vec<MjoEvent> {
    let mut events = Vec::new();
    let mut i = 0usize;

    while i + 2 <= code.len() {
        let op = u16::from_le_bytes([code[i], code[i + 1]]);
        match op {
            // `0x0801`: ldstr (u16 byte_len including NUL, followed by bytes) — skip asset/flag string
            0x0801 if i + 4 <= code.len() => {
                let slen = u16::from_le_bytes([code[i + 2], code[i + 3]]) as usize;
                if slen >= 1 && slen <= 4096 && i + 4 + slen <= code.len() && code[i + 4 + slen - 1] == 0 {
                    i += 4 + slen;
                    continue;
                }
            }
            // `0x0840`: text display (u16 byte_len including NUL, followed by dialogue bytes)
            0x0840 if i + 4 <= code.len() => {
                let slen = u16::from_le_bytes([code[i + 2], code[i + 3]]) as usize;
                if slen >= 2
                    && slen <= 4096
                    && i + 4 + slen <= code.len()
                    && code[i + 4 + slen - 1] == 0
                {
                    let payload = &code[i + 4..i + 4 + slen - 1];
                    if is_valid_mjo_text_payload(payload) {
                        events.push(MjoEvent::Text(payload.to_vec()));
                        i += 4 + slen;
                        continue;
                    }
                }
            }
            // `0x0841`: text control (u16 byte_len including NUL, e.g. `"n\0"`, `"p\0"`, `"w\0"`)
            0x0841 if i + 4 <= code.len() => {
                let slen = u16::from_le_bytes([code[i + 2], code[i + 3]]) as usize;
                if slen >= 2
                    && slen <= 32
                    && i + 4 + slen <= code.len()
                    && code[i + 4 + slen - 1] == 0
                {
                    let ctrl = &code[i + 4..i + 4 + slen - 1];
                    if ctrl.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b' ') {
                        if ctrl == b"p" || ctrl == b"k" || ctrl == b"c" || ctrl == b"n" {
                            events.push(MjoEvent::Break);
                        }
                        i += 4 + slen;
                        continue;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    events
}

fn is_valid_mjo_text_payload(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    // Reject embedded binary control bytes (allow \t, \r, \n)
    !payload
        .iter()
        .any(|&b| b < 0x20 && b != b'\t' && b != b'\r' && b != b'\n')
}

fn emit_mjo_dialogue(
    events: &[MjoEvent],
    enc: &'static encoding_rs::Encoding,
    counter: &mut TextCounter,
) {
    // Each `0x0840` text op in Majiro is an individual line/speaker/dialogue segment.
    // Decode all segments first so we can cleanly drop bare speaker lines (e.g. `＠優二`,
    // `郎女`, `侍女Ｂ`, `子供イリス`) immediately preceding quoted dialogue (`「...」`).
    let mut lines: Vec<String> = Vec::new();

    for ev in events {
        if let MjoEvent::Text(raw) = ev {
            let decoded = enc.decode(raw).0;
            let cleaned = clean_mjo_segment(&decoded);
            if cleaned.is_empty() {
                continue;
            }
            // Speaker tag line starting with `＠` (e.g. `＠優二`, `＠沙也香`) -> skip speaker tag
            if let Some(rest) = cleaned.strip_prefix('＠') {
                if let Some(qpos) = rest.find(['「', '『', '（']) {
                    lines.push(rest[qpos..].to_owned());
                }
                continue;
            }
            lines.push(cleaned);
        }
    }

    for idx in 0..lines.len() {
        let line = &lines[idx];
        // Drop bare speaker-name lines right before a quoted dialogue line
        if is_bare_speaker_candidate(line)
            && lines
                .get(idx + 1)
                .is_some_and(|next| starts_with_dialogue_quote(next))
        {
            continue;
        }
        counter.push_line(line);
    }
}

fn clean_mjo_segment(raw: &str) -> String {
    // Strip Majiro inline formatting escapes like `\n`, `\r`, `\p`, `\w`, `\{ruby}` if present
    let mut s = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            if matches!(chars[i + 1], 'n' | 'r' | 'p' | 'w' | 'k' | 'c' | 'd') {
                i += 2;
                continue;
            }
        }
        s.push(chars[i]);
        i += 1;
    }
    clean_dialogue_line(&s)
}

fn starts_with_dialogue_quote(s: &str) -> bool {
    s.starts_with('「') || s.starts_with('『') || s.starts_with('（') || s.starts_with('“')
}

fn is_bare_speaker_candidate(s: &str) -> bool {
    let char_count = s.chars().count();
    if char_count == 0 || char_count > 10 {
        return false;
    }
    let has_punct = s.chars().any(|c| {
        matches!(
            c,
            '「' | '」' | '『' | '』' | '（' | '）' | '。' | '、' | '，' | '！' | '？' | '…' | '―'
                | '—' | '“' | '”' | '!' | '?' | '.' | ','
        )
    });
    if has_punct {
        return false;
    }
    // Don't discard short hiragana interjections like `うん`, `はい`, `ああ`, `えっ`
    if char_count <= 4
        && s.chars().all(|c| {
            matches!(c, '\u{3040}'..='\u{309F}' | '嗯' | '啊' | '哦' | '唔' | '喂' | '是' | '好')
        })
    {
        return false;
    }
    s.chars().any(is_cjk) || s.chars().all(|c| c.is_ascii_alphabetic() || c == ' ')
}

fn is_story_mjo_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".mjo") {
        return false;
    }
    let stem = lower.trim_end_matches(".mjo");
    if matches!(
        stem,
        "menu"
            | "start"
            | "console"
            | "loadsave"
            | "pausemenu"
            | "gaizi"
            | "usertrans"
            | "config"
            | "title"
            | "sys"
            | "system"
            | "init"
            | "macro"
            | "backlog"
            | "save"
            | "load"
            | "cgmode"
            | "musicmode"
            | "scene"
            | "staff"
    ) || stem.starts_with("sys_")
        || stem.starts_with("subutitle")
        || stem.starts_with("subtitle")
        || stem.starts_with("button")
    {
        return false;
    }
    true
}

fn emit_majiro_evb_txt_dialogue(text: &str, counter: &mut TextCounter) {
    let lines: Vec<&str> = text.lines().collect();
    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with("//") {
            continue;
        }
        // Replace Majiro literal `\n` linebreaks with space before standard dialogue cleanup
        let normalized = trimmed.replace("\\n", " ");
        let cleaned = clean_dialogue_line(&normalized);
        if cleaned.is_empty() || !cleaned.chars().any(is_cjk) || !is_likely_dialogue(&cleaned) {
            continue;
        }
        // Skip bare short unpunctuated speaker labels immediately preceding a quoted line (`「...」`)
        let char_cnt = cleaned.chars().count();
        let has_punct = cleaned.chars().any(|c| {
            matches!(
                c,
                '。' | '、' | '，' | '！' | '？' | '…' | '「' | '」' | '『' | '』' | '“' | '”'
                    | '—' | '―' | '－'
            )
        });
        if !has_punct && char_cnt <= 6 {
            let next_is_quote = lines.get(idx + 1).is_some_and(|n| {
                let t = n.trim_start();
                t.starts_with('「') || t.starts_with('『') || t.starts_with('“')
            });
            if next_is_quote {
                continue;
            }
        }
        counter.push_line(&cleaned);
    }
}

fn fnv1a_bytes(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}
