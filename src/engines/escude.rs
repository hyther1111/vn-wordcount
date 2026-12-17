//! Pure-Rust Escude (`ESC-ARC1` / `ESC-ARC2` `.bin` + `acp` LZW + `ESCR1_00`) scanner.
//!
//! Decrypts `ESC-ARC1`/`ESC-ARC2` archive indices strictly in memory using the header-embedded
//! PRNG seed, decompresses big-endian `acp` LZW script payloads, parses `ESCR1_00` string tables,
//! expands Escude's Shift-JIS single-byte halfwidth-hiragana compression when present, and counts
//! clean dialogue lines in RAM.

use crate::count::{clean_dialogue_line, is_cjk, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct EscudeScanner;

const MAX_SCRIPT_BYTES: usize = 16 * 1024 * 1024;
const MAX_UNCOMP_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct EscudeEntry {
    pub name: String,
    pub offset: u64,
    pub size: u32,
}

impl EngineScanner for EscudeScanner {
    fn id(&self) -> &'static str {
        "escude"
    }

    fn display_name(&self) -> &'static str {
        "Escude (ESC-ARC2)"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        for p in find_bin_files(game_dir) {
            if is_escude_arc(&p) {
                return Some(EngineConfidence::Exact);
            }
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;

        let mut all_script_strings: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut sample_slices: Vec<Vec<u8>> = Vec::new();
        let mut used_v1 = false;
        let mut used_v2 = false;

        for bin_path in find_bin_files(game_dir) {
            let Some(ver) = escude_arc_version(&bin_path) else {
                continue;
            };
            let Ok(mut f) = File::open(&bin_path) else {
                continue;
            };
            let Ok(entries) = read_escude_arc_index(&mut f) else {
                continue;
            };

            // Only inspect archives whose entries include `.bin` scripts (skips huge ev/bg/gfx/voc/snd archives)
            let bin_entries: Vec<EscudeEntry> = entries
                .into_iter()
                .filter(|e| e.name.to_ascii_lowercase().ends_with(".bin"))
                .collect();
            if bin_entries.is_empty() {
                continue;
            }

            // Probe the first `.bin` entry to verify this archive holds `ESCR1_00` scripts
            // (skips engine/data archives like `data.bin` -> `db_game.bin` or `panicon.bin` -> `enum_gfx.bin`).
            let mut archive_script_hits = 0usize;
            let mut checked_first = false;

            for entry in bin_entries {
                if entry.size == 0 || (entry.size as usize) > MAX_SCRIPT_BYTES {
                    continue;
                }
                if f.seek(SeekFrom::Start(entry.offset)).is_err() {
                    continue;
                }
                let mut raw = vec![0u8; entry.size as usize];
                if f.read_exact(&mut raw).is_err() {
                    continue;
                }
                let decompressed = if raw.starts_with(b"acp\0") {
                    match acp_lzw_decompress(&raw) {
                        Ok(d) => d,
                        Err(_) => continue,
                    }
                } else {
                    raw
                };

                if !decompressed.starts_with(b"ESCR1_00") {
                    if !checked_first {
                        // Quick exit if archive's first `.bin` is not a compiled `ESCR1_00` script
                        // unless the archive itself is named `script*.bin`
                        let fname = bin_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if !fname.contains("script") {
                            break;
                        }
                    }
                    checked_first = true;
                    continue;
                }
                checked_first = true;

                let strings = parse_escr1_string_table(&decompressed);
                if !strings.is_empty() {
                    for s in &strings {
                        if sample_slices.len() < 512 && s.iter().any(|&b| b >= 0x80) {
                            sample_slices.push(s.clone());
                        }
                    }
                    all_script_strings.push(strings);
                    archive_script_hits += 1;
                    files_scanned += 1;
                }
            }

            if archive_script_hits > 0 {
                if ver == 1 {
                    used_v1 = true;
                } else {
                    used_v2 = true;
                }
                let rel = bin_path
                    .strip_prefix(game_dir)
                    .unwrap_or(&bin_path)
                    .to_string_lossy()
                    .into_owned();
                notes.push(format!(
                    "{rel}: scanned {archive_script_hits} ESCR1_00 scripts in memory"
                ));
            }
        }

        if !all_script_strings.is_empty() {
            let mode = detect_escude_text_mode(&sample_slices);
            notes.push(format!("Escude text decoding mode: {}", mode.label()));

            for script_strings in all_script_strings {
                for raw in script_strings {
                    let decoded = decode_escude_string(&raw, mode);
                    let cleaned = clean_escude_dialogue(&decoded);
                    if !cleaned.is_empty() {
                        counter.push_line(&cleaned);
                    }
                }
            }
        }

        let display_name = if used_v1 && !used_v2 {
            "Escude (ESC-ARC1)"
        } else {
            self.display_name()
        };

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else {
            ScanStatus::EncryptedUnsupported
        };

        Ok(ScanResult::from_counter(
            game_dir,
            self.id(),
            display_name,
            status,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_bin_files(game_dir: &Path) -> Vec<PathBuf> {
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
                .is_some_and(|s| s.eq_ignore_ascii_case("bin"))
        {
            out.push(entry.into_path());
        }
    }
    out.sort();
    out
}

fn escude_arc_version(path: &Path) -> Option<u8> {
    let Ok(mut f) = File::open(path) else {
        return None;
    };
    let mut magic = [0u8; 8];
    if f.read_exact(&mut magic).is_err() {
        return None;
    }
    if &magic == b"ESC-ARC2" {
        Some(2)
    } else if &magic == b"ESC-ARC1" {
        Some(1)
    } else {
        None
    }
}

fn is_escude_arc(path: &Path) -> bool {
    escude_arc_version(path).is_some()
}

/// Escude `ESC-ARC1` / `ESC-ARC2` index PRNG step.
#[inline]
pub fn escude_next_key(seed: &mut u32) -> u32 {
    *seed ^= 0x65AC_9365;
    *seed ^= (((*seed >> 1) ^ *seed) >> 3) ^ (((*seed << 1) ^ *seed) << 3);
    *seed
}

/// Parse an `ESC-ARC1` or `ESC-ARC2` `.bin` archive directory strictly in memory.
pub fn read_escude_arc_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<Vec<EscudeEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 20 {
        return Err(ScanError::Parse("Escude archive too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 16];
    reader.read_exact(&mut hdr)?;

    let version: u8 = if &hdr[0..8] == b"ESC-ARC2" {
        2
    } else if &hdr[0..8] == b"ESC-ARC1" {
        1
    } else {
        return Err(ScanError::Parse("not an ESC-ARC1/ESC-ARC2 archive".into()));
    };

    let mut seed = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let count = (u32::from_le_bytes(hdr[12..16].try_into().unwrap()) ^ escude_next_key(&mut seed))
        as usize;

    if count == 0 {
        return Ok(Vec::new());
    }
    if count > 200_000 {
        return Err(ScanError::Parse("invalid Escude entry count".into()));
    }

    if version == 2 {
        let mut ns_buf = [0u8; 4];
        reader.read_exact(&mut ns_buf)?;
        let names_size = (u32::from_le_bytes(ns_buf) ^ escude_next_key(&mut seed)) as usize;
        let table_bytes = count
            .checked_mul(12)
            .ok_or_else(|| ScanError::Parse("ESC-ARC2 index overflow".into()))?;
        let total_index = 20u64
            .saturating_add(table_bytes as u64)
            .saturating_add(names_size as u64);
        if names_size > 32 * 1024 * 1024 || total_index > file_len {
            return Err(ScanError::Parse("ESC-ARC2 index exceeds file size".into()));
        }

        let mut raw_table = vec![0u8; table_bytes];
        reader.read_exact(&mut raw_table)?;
        let mut raw_names = vec![0u8; names_size];
        reader.read_exact(&mut raw_names)?;

        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let base = i * 12;
            let name_off = (u32::from_le_bytes(raw_table[base..base + 4].try_into().unwrap())
                ^ escude_next_key(&mut seed)) as usize;
            let offset = (u32::from_le_bytes(raw_table[base + 4..base + 8].try_into().unwrap())
                ^ escude_next_key(&mut seed)) as u64;
            let size = u32::from_le_bytes(raw_table[base + 8..base + 12].try_into().unwrap())
                ^ escude_next_key(&mut seed);

            if name_off >= raw_names.len() || offset.saturating_add(size as u64) > file_len {
                continue;
            }
            let end = raw_names[name_off..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| name_off + p)
                .unwrap_or(raw_names.len());
            let name = encoding_rs::SHIFT_JIS
                .decode(&raw_names[name_off..end])
                .0
                .into_owned();
            entries.push(EscudeEntry { name, offset, size });
        }

        Ok(entries)
    } else {
        // ESC-ARC1: `count` records of 136 bytes (128-byte filename + u32 offset + u32 size),
        // decrypted in 32-bit little-endian words via `escude_next_key`.
        let table_bytes = count
            .checked_mul(136)
            .ok_or_else(|| ScanError::Parse("ESC-ARC1 index overflow".into()))?;
        if 16u64.saturating_add(table_bytes as u64) > file_len {
            return Err(ScanError::Parse("ESC-ARC1 index exceeds file size".into()));
        }
        let mut raw_table = vec![0u8; table_bytes];
        reader.read_exact(&mut raw_table)?;

        for chunk in raw_table.chunks_exact_mut(4) {
            let v = u32::from_le_bytes(chunk.try_into().unwrap()) ^ escude_next_key(&mut seed);
            chunk.copy_from_slice(&v.to_le_bytes());
        }

        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let rec = &raw_table[i * 136..(i + 1) * 136];
            let nend = rec[..128].iter().position(|&b| b == 0).unwrap_or(128);
            let name = encoding_rs::SHIFT_JIS
                .decode(&rec[..nend])
                .0
                .into_owned();
            let offset = u32::from_le_bytes(rec[128..132].try_into().unwrap()) as u64;
            let size = u32::from_le_bytes(rec[132..136].try_into().unwrap());
            if offset.saturating_add(size as u64) <= file_len {
                entries.push(EscudeEntry { name, offset, size });
            }
        }
        Ok(entries)
    }
}

/// Decompress Escude `acp\0` big-endian LZW stream strictly in RAM.
///
/// Format: `b"acp\0"` + `u32_be uncompressed_size` + MSB-first LZW bitstream starting at 9-bit
/// codes (`0..=255` literals, `256` = EOF, `257` = increase bit width, `258` = reset dictionary,
/// `259..` = dictionary entries).
pub fn acp_lzw_decompress(src: &[u8]) -> Result<Vec<u8>, ScanError> {
    if src.len() < 8 || &src[0..4] != b"acp\0" {
        return Err(ScanError::Parse("invalid Escude acp header".into()));
    }
    let uncomp_len = u32::from_be_bytes(src[4..8].try_into().unwrap()) as usize;
    if uncomp_len > MAX_UNCOMP_BYTES {
        return Err(ScanError::Parse("Escude acp uncompressed size too large".into()));
    }

    let mut out = Vec::with_capacity(uncomp_len);
    let mut bit_pos: usize = 64; // starts at byte 8
    let total_bits = src.len() * 8;
    let mut bit_width: usize = 9;

    // Prefix-table LZW dictionary (zero heap allocations per dictionary entry!)
    const NO_PARENT: u32 = u32::MAX;
    let mut parents: Vec<u32> = Vec::with_capacity(4096);
    let mut chars: Vec<u8> = Vec::with_capacity(4096);
    let mut first_bytes: Vec<u8> = Vec::with_capacity(4096);

    let reset_dict = |parents: &mut Vec<u32>,
                      chars: &mut Vec<u8>,
                      first_bytes: &mut Vec<u8>,
                      bit_width: &mut usize| {
        parents.clear();
        chars.clear();
        first_bytes.clear();
        for b in 0u16..256 {
            parents.push(NO_PARENT);
            chars.push(b as u8);
            first_bytes.push(b as u8);
        }
        // Control slots: 256 = EOF, 257 = bit_width++, 258 = reset
        for _ in 0..3 {
            parents.push(NO_PARENT);
            chars.push(0);
            first_bytes.push(0);
        }
        *bit_width = 9;
    };

    reset_dict(&mut parents, &mut chars, &mut first_bytes, &mut bit_width);

    let mut prev_code: Option<usize> = None;
    let mut stack: Vec<u8> = Vec::with_capacity(256);

    while out.len() < uncomp_len {
        if bit_pos + bit_width > total_bits {
            break;
        }
        let mut code: usize = 0;
        for _ in 0..bit_width {
            let bit = (src[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1;
            code = (code << 1) | (bit as usize);
            bit_pos += 1;
        }

        if code == 256 {
            break;
        }
        if code == 257 {
            if bit_width < 24 {
                bit_width += 1;
            }
            continue;
        }
        if code == 258 {
            reset_dict(&mut parents, &mut chars, &mut first_bytes, &mut bit_width);
            prev_code = None;
            continue;
        }

        let dict_len = parents.len();
        stack.clear();

        let entry_first_byte: u8;
        if code < dict_len {
            entry_first_byte = first_bytes[code];
            let mut cur = code;
            while cur != NO_PARENT as usize {
                stack.push(chars[cur]);
                let p = parents[cur];
                if p == NO_PARENT {
                    break;
                }
                cur = p as usize;
                if stack.len() > uncomp_len {
                    return Err(ScanError::Parse("Escude LZW cycle detected".into()));
                }
            }
            for &b in stack.iter().rev() {
                if out.len() < uncomp_len {
                    out.push(b);
                }
            }
        } else if code == dict_len {
            let Some(prev) = prev_code else {
                return Err(ScanError::Parse("invalid initial Escude LZW code".into()));
            };
            entry_first_byte = first_bytes[prev];
            let mut cur = prev;
            while cur != NO_PARENT as usize {
                stack.push(chars[cur]);
                let p = parents[cur];
                if p == NO_PARENT {
                    break;
                }
                cur = p as usize;
                if stack.len() > uncomp_len {
                    return Err(ScanError::Parse("Escude LZW cycle detected".into()));
                }
            }
            for &b in stack.iter().rev() {
                if out.len() < uncomp_len {
                    out.push(b);
                }
            }
            if out.len() < uncomp_len {
                out.push(entry_first_byte);
            }
        } else {
            return Err(ScanError::Parse(format!(
                "out-of-range Escude LZW code {code} (dict={dict_len})"
            )));
        }

        if let Some(prev) = prev_code {
            parents.push(prev as u32);
            chars.push(entry_first_byte);
            first_bytes.push(first_bytes[prev]);
        }
        prev_code = Some(code);
    }

    Ok(out)
}

/// Extract raw NUL-terminated string entries from a decompressed `ESCR1_00` script.
pub fn parse_escr1_string_table(data: &[u8]) -> Vec<Vec<u8>> {
    if data.len() < 20 || &data[0..8] != b"ESCR1_00" {
        return Vec::new();
    }
    let str_count = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let Some(after_offsets) = 12usize.checked_add(str_count.saturating_mul(4)) else {
        return Vec::new();
    };
    if after_offsets + 4 > data.len() {
        return Vec::new();
    }

    let code_size = u32::from_le_bytes(data[after_offsets..after_offsets + 4].try_into().unwrap())
        as usize;
    let Some(pool_len_off) = after_offsets.checked_add(4).and_then(|v| v.checked_add(code_size)) else {
        return Vec::new();
    };
    if pool_len_off + 4 > data.len() {
        return Vec::new();
    }

    let pool_size =
        u32::from_le_bytes(data[pool_len_off..pool_len_off + 4].try_into().unwrap()) as usize;
    let pool_start = pool_len_off + 4;
    let pool_end = pool_start.saturating_add(pool_size).min(data.len());
    let pool = &data[pool_start..pool_end];

    let mut out = Vec::with_capacity(str_count);
    for i in 0..str_count {
        let off = u32::from_le_bytes(data[12 + i * 4..16 + i * 4].try_into().unwrap()) as usize;
        if off >= pool.len() {
            continue;
        }
        let end = pool[off..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| off + p)
            .unwrap_or(pool.len());
        if end > off {
            out.push(pool[off..end].to_vec());
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscudeTextMode {
    ShiftJisExpanded,
    ShiftJisRaw,
    Gbk,
    Big5,
}

impl EscudeTextMode {
    fn label(self) -> &'static str {
        match self {
            EscudeTextMode::ShiftJisExpanded => "Shift-JIS (Escude Hiragana-expanded)",
            EscudeTextMode::ShiftJisRaw => "Shift-JIS",
            EscudeTextMode::Gbk => "GB18030",
            EscudeTextMode::Big5 => "Big5",
        }
    }
}

/// Detect whether an Escude `ESCR1_00` corpus uses Shift-JIS with single-byte halfwidth-hiragana
/// compression (`Panical Confusion`), plain Shift-JIS, GBK, or Big5 (`HimeYoku`).
pub fn detect_escude_text_mode(samples: &[Vec<u8>]) -> EscudeTextMode {
    let mut joined = Vec::new();
    for s in samples {
        if joined.len() >= 32 * 1024 {
            break;
        }
        joined.extend_from_slice(s);
        joined.push(b'\n');
    }
    if joined.is_empty() {
        return EscudeTextMode::ShiftJisRaw;
    }

    // Check Shift-JIS with Escude single-byte 0xA1..=0xDF expansion
    let expanded_sjis = decode_escude_sjis_expanded(&joined);
    let (raw_sjis, _, sjis_err) = encoding_rs::SHIFT_JIS.decode(&joined);
    let (gbk_dec, _, gbk_err) = encoding_rs::GB18030.decode(&joined);
    let (big5_dec, _, big5_err) = encoding_rs::BIG5.decode(&joined);

    let hw_in_raw_sjis = raw_sjis
        .chars()
        .filter(|c| matches!(c, '\u{FF61}'..='\u{FF9F}'))
        .count();

    let mut best_mode = EscudeTextMode::ShiftJisRaw;
    let mut best_score = i64::MIN;

    let candidates = [
        (
            EscudeTextMode::ShiftJisExpanded,
            score_escude_text(&expanded_sjis, sjis_err)
                + if !sjis_err && hw_in_raw_sjis >= 10 { 30 } else { -20 },
        ),
        (
            EscudeTextMode::ShiftJisRaw,
            score_escude_text(&raw_sjis, sjis_err),
        ),
        (
            EscudeTextMode::Gbk,
            score_escude_text(&gbk_dec, gbk_err),
        ),
        (
            EscudeTextMode::Big5,
            score_escude_text(&big5_dec, big5_err),
        ),
    ];

    for (mode, sc) in candidates {
        if sc > best_score {
            best_score = sc;
            best_mode = mode;
        }
    }

    best_mode
}

fn score_escude_text(s: &str, had_errors: bool) -> i64 {
    let mut score = if had_errors { -500i64 } else { 0i64 };
    let mut kana = 0i64;
    let mut han = 0i64;
    let mut hw_kana = 0i64;
    let mut repl = 0i64;
    let mut stray_ascii = 0i64;

    let chars: Vec<char> = s.chars().collect();
    for (idx, &c) in chars.iter().enumerate() {
        match c {
            '\u{FFFD}' => repl += 1,
            '\u{3041}'..='\u{3096}' | '\u{30A1}'..='\u{30FA}' => kana += 1,
            '\u{4E00}'..='\u{9FFF}' => han += 1,
            '\u{FF61}'..='\u{FF9F}' => hw_kana += 1,
            '「' | '」' | '『' | '』' | '、' | '。' | '，' | '！' | '？' | '…' | '―' => {
                score += 10;
            }
            '\u{3400}'..='\u{4DBF}' | '\u{F900}'..='\u{FAFF}' => score -= 4,
            '\u{E000}'..='\u{F8FF}' => score -= 35,
            c if c.is_control() && c != '\n' && c != '\r' && c != '\t' => score -= 25,
            // Single isolated ASCII characters sandwiched between non-ASCII chars are a classic
            // mojibake signature (e.g. Big5 `A1 41`/`A1 43`/`A1 75` misdecoded as Shift-JIS -> `。A`/`。C`/`。u`).
            c if c.is_ascii_graphic() && !matches!(c, '<' | '>' | '/' | '=' | '\'' | '"' | '-') => {
                let prev_non_ascii = idx > 0 && !chars[idx - 1].is_ascii();
                let next_non_ascii = idx + 1 < chars.len() && !chars[idx + 1].is_ascii();
                if prev_non_ascii && next_non_ascii {
                    stray_ascii += 1;
                }
            }
            _ => {}
        }
    }

    score + kana * 8 + han * 8 - hw_kana * 20 - stray_ascii * 40 - repl * 200
}

pub fn decode_escude_string(raw: &[u8], mode: EscudeTextMode) -> String {
    match mode {
        EscudeTextMode::ShiftJisExpanded => decode_escude_sjis_expanded(raw),
        EscudeTextMode::ShiftJisRaw => encoding_rs::SHIFT_JIS.decode(raw).0.into_owned(),
        EscudeTextMode::Gbk => encoding_rs::GB18030.decode(raw).0.into_owned(),
        EscudeTextMode::Big5 => encoding_rs::BIG5.decode(raw).0.into_owned(),
    }
}

/// Decode Shift-JIS bytes while expanding Escude's single-byte halfwidth katakana (`0xA1..=0xDF`)
/// into fullwidth Japanese Hiragana and punctuation (`。「」、・をぁ..ん`).
pub fn decode_escude_sjis_expanded(raw: &[u8]) -> String {
    let sjis = encoding_rs::SHIFT_JIS.decode(raw).0;
    let mut out = String::with_capacity(sjis.len());
    let chars: Vec<char> = sjis.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if let Some(mapped) = map_escude_hw_kana(c, chars.get(i + 1).copied()) {
            out.push(mapped.0);
            i += if mapped.1 { 2 } else { 1 };
            continue;
        }
        out.push(c);
        i += 1;
    }

    out
}

/// Map halfwidth katakana character (plus optional dakuten `ﾞ` / handakuten `ﾟ`) to Hiragana/punct.
/// Returns `Some((char, consumed_next))`.
fn map_escude_hw_kana(c: char, next: Option<char>) -> Option<(char, bool)> {
    let voiced = next == Some('ﾞ');
    let semi = next == Some('ﾟ');

    if voiced {
        let v = match c {
            'ｶ' => Some('が'),
            'ｷ' => Some('ぎ'),
            'ｸ' => Some('ぐ'),
            'ｹ' => Some('げ'),
            'ｺ' => Some('ご'),
            'ｻ' => Some('ざ'),
            'ｼ' => Some('じ'),
            'ｽ' => Some('ず'),
            'ｾ' => Some('ぜ'),
            'ｿ' => Some('ぞ'),
            'ﾀ' => Some('だ'),
            'ﾁ' => Some('ぢ'),
            'ﾂ' => Some('づ'),
            'ﾃ' => Some('で'),
            'ﾄ' => Some('ど'),
            'ﾊ' => Some('ば'),
            'ﾋ' => Some('び'),
            'ﾌ' => Some('ぶ'),
            'ﾍ' => Some('べ'),
            'ﾎ' => Some('ぼ'),
            'ｳ' => Some('ゔ'),
            _ => None,
        };
        if let Some(ch) = v {
            return Some((ch, true));
        }
    }

    if semi {
        let p = match c {
            'ﾊ' => Some('ぱ'),
            'ﾋ' => Some('ぴ'),
            'ﾌ' => Some('ぷ'),
            'ﾍ' => Some('ぺ'),
            'ﾎ' => Some('ぽ'),
            _ => None,
        };
        if let Some(ch) = p {
            return Some((ch, true));
        }
    }

    let plain = match c {
        '｡' => '。',
        '｢' => '「',
        '｣' => '」',
        '､' => '、',
        '･' => '…',
        'ｦ' => 'を',
        'ｧ' => 'ぁ',
        'ｨ' => 'ぃ',
        'ｩ' => 'ぅ',
        'ｪ' => 'ぇ',
        'ｫ' => 'ぉ',
        'ｬ' => 'ゃ',
        'ｭ' => 'ゅ',
        'ｮ' => 'ょ',
        'ｯ' => 'っ',
        'ｰ' => 'ー',
        'ｱ' => 'あ',
        'ｲ' => 'い',
        'ｳ' => 'う',
        'ｴ' => 'え',
        'ｵ' => 'お',
        'ｶ' => 'か',
        'ｷ' => 'き',
        'ｸ' => 'く',
        'ｹ' => 'け',
        'ｺ' => 'こ',
        'ｻ' => 'さ',
        'ｼ' => 'し',
        'ｽ' => 'す',
        'ｾ' => 'せ',
        'ｿ' => 'そ',
        'ﾀ' => 'た',
        'ﾁ' => 'ち',
        'ﾂ' => 'つ',
        'ﾃ' => 'て',
        'ﾄ' => 'と',
        'ﾅ' => 'な',
        'ﾆ' => 'に',
        'ﾇ' => 'ぬ',
        'ﾈ' => 'ね',
        'ﾉ' => 'の',
        'ﾊ' => 'は',
        'ﾋ' => 'ひ',
        'ﾌ' => 'ふ',
        'ﾍ' => 'へ',
        'ﾎ' => 'ほ',
        'ﾏ' => 'ま',
        'ﾐ' => 'み',
        'ﾑ' => 'む',
        'ﾒ' => 'め',
        'ﾓ' => 'も',
        'ﾔ' => 'や',
        'ﾕ' => 'ゆ',
        'ﾖ' => 'よ',
        'ﾗ' => 'ら',
        'ﾘ' => 'り',
        'ﾙ' => 'る',
        'ﾚ' => 'れ',
        'ﾛ' => 'ろ',
        'ﾜ' => 'わ',
        'ﾝ' => 'ん',
        _ => return None,
    };

    Some((plain, false))
}

/// Strip Escude inline markup tags (`<r>`, `<ruby text='...'>`, `</ruby>`, `<...>`) and clean text.
pub fn clean_escude_dialogue(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if chars[i] == '<' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '>') {
                if rel_end <= 64 {
                    i += rel_end + 2;
                    continue;
                }
            }
        }
        s.push(chars[i]);
        i += 1;
    }

    let cleaned = clean_dialogue_line(&s);
    // Reject bare single-token speaker/tag strings that occasionally appear in Escude string tables
    if !cleaned.is_empty() && !cleaned.chars().any(is_cjk) {
        return cleaned;
    }
    cleaned
}
