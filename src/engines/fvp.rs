//! Pure-Rust FAVORITE / FVP (`.hcb` bytecode) scanner.
//!
//! Parses FVP `.hcb` bytecode linearly in memory using the exact FVP VM opcode length table,
//! extracts `0x0E` PushString dialogue/narration operands, and filters out system/asset names.

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct FvpScanner;

impl EngineScanner for FvpScanner {
    fn id(&self) -> &'static str {
        "fvp"
    }

    fn display_name(&self) -> &'static str {
        "FAVORITE / FVP"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if find_primary_hcb(game_dir).is_some() {
            Some(EngineConfidence::Exact)
        } else {
            None
        }
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let Some((hcb_path, companion_jp_path)) = find_primary_and_companion_hcb(game_dir) else {
            return Ok(ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        };

        let bytes = std::fs::read(&hcb_path)?;
        let mut notes = Vec::new();
        if let Some(fname) = hcb_path.file_name().and_then(|s| s.to_str()) {
            notes.push(format!("Scanning FVP bytecode: {fname}"));
        }

        let (counter, syscalls_len, enc_name) = scan_fvp_hcb_bytes(&bytes)?;
        if syscalls_len > 0 {
            notes.push(format!("Parsed {syscalls_len} FVP syscalls"));
        }
        notes.push(format!("Detected FVP string encoding: {enc_name}"));

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else {
            ScanStatus::EncryptedUnsupported
        };

        let mut res = ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            status,
            1,
            0,
            &counter,
            opts,
            notes,
        );

        if let Some(jp_path) = companion_jp_path {
            if let Ok(jp_bytes) = std::fs::read(&jp_path) {
                if let Ok((jp_counter, _, _)) = scan_fvp_hcb_bytes(&jp_bytes) {
                    let label = jp_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("base.hcb");
                    crate::apply_base_jp_companion(&mut res, &jp_counter, label);
                }
            }
        }

        Ok(res)
    }
}

fn scan_fvp_hcb_bytes(bytes: &[u8]) -> Result<(TextCounter, usize, &'static str), ScanError> {
    let (raw_strings, syscalls) = parse_fvp_hcb_strings(bytes)?;
    let sample_refs: Vec<&[u8]> = raw_strings
        .iter()
        .filter(|s| s.iter().any(|&b| b >= 0x80))
        .take(400)
        .map(|v| v.as_slice())
        .collect();
    let enc = detect_legacy_encoding_for_corpus(&sample_refs);

    let mut counter = TextCounter::new();
    let is_gbk = std::ptr::eq(enc, encoding_rs::GB18030);
    for raw in &raw_strings {
        if !raw.iter().any(|&b| b >= 0x80) {
            continue;
        }
        if is_gbk && is_untranslated_sjis_in_gbk(raw) {
            continue;
        }
        let (decoded, _, _) = enc.decode(raw);
        let cleaned = clean_fvp_text(&decoded);
        if !cleaned.is_empty() && is_fvp_dialogue(&cleaned) {
            counter.push_line(&cleaned);
        }
    }
    Ok((counter, syscalls.len(), enc.name()))
}

/// Detect untranslated Shift-JIS scene labels / sprite names / debug strings left inside a
/// GBK/GB18030-patched FVP `.hcb` script. In GBK, lead bytes `0x81..=0x9F` hold only rare
/// Extension-A glyphs (zero standard GB2312 Simplified Chinese Hanzi live there), whereas Shift-JIS
/// punctuation (`0x81`), kana (`0x82`/`0x83`), and all JIS Level-1 Kanji (`0x88..=0x9F`) fall
/// inside `0x81..=0x9F`.
pub fn is_untranslated_sjis_in_gbk(raw: &[u8]) -> bool {
    let mut i = 0usize;
    let mut sjis_kana = 0usize;
    let mut sjis_ext = 0usize;
    let mut sjis_2b = 0usize;

    while i < raw.len() {
        let b = raw[i];
        if b < 0x80 {
            i += 1;
        } else if (0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b) {
            if i + 1 >= raw.len() {
                return false;
            }
            let b2 = raw[i + 1];
            if !((0x40..=0x7E).contains(&b2) || (0x80..=0xFC).contains(&b2)) {
                return false;
            }
            sjis_2b += 1;
            if (0x81..=0x9F).contains(&b) {
                sjis_ext += 1;
            }
            if (b == 0x82 && (0x9F..=0xF1).contains(&b2))
                || (b == 0x83 && (0x40..=0x96).contains(&b2))
            {
                sjis_kana += 1;
            }
            i += 2;
        } else {
            return false;
        }
    }

    if sjis_2b < 2 {
        return false;
    }

    let looks_sjis = (sjis_kana >= 2 && sjis_kana * 3 >= sjis_2b)
        || (sjis_ext >= 3 && sjis_ext * 4 >= sjis_2b * 3);
    if !looks_sjis {
        return false;
    }

    // Confirm zero standard GB2312 Hanzi (`0xB0..=0xF7`, `0xA1..=0xFE`) when parsed as GBK.
    let mut j = 0usize;
    while j < raw.len() {
        let b = raw[j];
        if b < 0x80 {
            j += 1;
        } else if (0x81..=0xFE).contains(&b) && j + 1 < raw.len() {
            let b2 = raw[j + 1];
            if (0xB0..=0xF7).contains(&b) && (0xA1..=0xFE).contains(&b2) {
                return false;
            }
            j += 2;
        } else {
            j += 1;
        }
    }

    true
}

fn find_primary_hcb(game_dir: &Path) -> Option<PathBuf> {
    find_primary_and_companion_hcb(game_dir).map(|(p, _)| p)
}

/// Find the canonical `.hcb` file in `game_dir`, plus an optional companion original JP `.hcb`
/// when a hidden dotfile `.foo.hcb` Chinese translation patch overrides `foo.hcb`.
fn find_primary_and_companion_hcb(game_dir: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return None;
    };
    let mut normal: Vec<PathBuf> = Vec::new();
    let mut hidden: Vec<PathBuf> = Vec::new();

    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        if p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("hcb"))
        {
            if !is_valid_hcb_header(&p) {
                continue;
            }
            let is_dot = p
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with('.'));
            if is_dot {
                hidden.push(p);
            } else {
                normal.push(p);
            }
        }
    }

    normal.sort();
    hidden.sort();

    if let (Some(norm_p), Some(hid_p)) = (normal.first(), hidden.first()) {
        if hcb_looks_chinese(hid_p) && !hcb_looks_chinese(norm_p) {
            return Some((hid_p.clone(), Some(norm_p.clone())));
        }
    }

    normal
        .into_iter()
        .next()
        .or_else(|| hidden.into_iter().next())
        .map(|p| (p, None))
}

fn hcb_looks_chinese(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok((raw_strings, _)) = parse_fvp_hcb_strings(&bytes) else {
        return false;
    };
    let sample_refs: Vec<&[u8]> = raw_strings
        .iter()
        .filter(|s| s.iter().any(|&b| b >= 0x80))
        .take(400)
        .map(|v| v.as_slice())
        .collect();
    if sample_refs.is_empty() {
        return false;
    }
    let enc = detect_legacy_encoding_for_corpus(&sample_refs);
    enc == encoding_rs::GB18030 || enc == encoding_rs::BIG5
}

fn is_valid_hcb_header(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let len = meta.len();
    if len < 32 {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 4];
    if std::io::Read::read_exact(&mut f, &mut hdr).is_err() {
        return false;
    }
    let sys_off = u32::from_le_bytes(hdr) as u64;
    sys_off >= 16 && sys_off < len
}

/// Parse an FVP `.hcb` bytecode buffer and return all `0x0E` PushString payloads + syscall names.
pub fn parse_fvp_hcb_strings(data: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<String>), ScanError> {
    if data.len() < 32 {
        return Err(ScanError::Parse("FVP .hcb file too small".into()));
    }

    let sys_off = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    if sys_off < 16 || sys_off >= data.len() {
        return Err(ScanError::Parse("invalid FVP .hcb sys_offset".into()));
    }

    // Parse syscall metadata table at sys_off:
    // +0: entry_point (u32)
    // +4: non_volatile_globals (u16)
    // +6: volatile_globals (u16)
    // +8: screen_mode (u16)
    // +10: title_len (u8), title[title_len]
    // then syscall_count (u16), syscall_count * (args: u8, name_len: u8, name[name_len])
    let mut syscalls = Vec::new();
    let mut sp = sys_off + 10;
    if sp < data.len() {
        let title_len = data[sp] as usize;
        sp += 1 + title_len;
        if sp + 2 <= data.len() {
            let sc_count = u16::from_le_bytes([data[sp], data[sp + 1]]) as usize;
            sp += 2;
            for _ in 0..sc_count {
                if sp + 2 > data.len() {
                    break;
                }
                let _args = data[sp];
                let nlen = data[sp + 1] as usize;
                sp += 2;
                if sp + nlen > data.len() {
                    break;
                }
                let nul = memchr::memchr(0, &data[sp..sp + nlen]).unwrap_or(nlen);
                syscalls.push(String::from_utf8_lossy(&data[sp..sp + nul]).into_owned());
                sp += nlen;
            }
        }
    }

    // Identify non-dialogue syscall IDs so we don't accidentally count strings pushed for
    // AudioLoad / GraphLoad / Movie / Font / WindowTitle / etc.
    let mut non_dialogue_syscalls: HashSet<u16> = HashSet::new();
    for (idx, name) in syscalls.iter().enumerate() {
        let lower = name.to_ascii_lowercase();
        if lower.contains("audio")
            || lower.contains("sound")
            || lower.contains("voice")
            || lower.contains("graph")
            || lower.contains("image")
            || lower.contains("movie")
            || lower.contains("video")
            || lower.contains("file")
            || lower.contains("font")
            || lower.contains("cursor")
            || lower.contains("window")
            || lower.contains("title")
            || lower.contains("save")
            || lower.contains("load")
            || lower.contains("debug")
            || lower.contains("log")
            || lower.contains("inttotext")
        {
            non_dialogue_syscalls.insert(idx as u16);
        }
    }

    // Linearly walk FVP VM bytecode from offset 4 to sys_off
    let mut strings: Vec<Vec<u8>> = Vec::new();
    let mut pending_str: Option<Vec<u8>> = None;
    let mut ip = 4usize;

    while ip < sys_off {
        let op = data[ip];
        match op {
            0x01 => ip += 3, // init_stack(u8, u8)
            0x02 => {
                // call(u32) — in FVP scripts, dialogue display is normally a script helper call (`0x02`)!
                if let Some(s) = pending_str.take() {
                    strings.push(s);
                }
                ip += 5;
            }
            0x03 => {
                // call_sys(u16)
                if ip + 3 <= sys_off {
                    let sc_id = u16::from_le_bytes([data[ip + 1], data[ip + 2]]);
                    if let Some(s) = pending_str.take() {
                        if !non_dialogue_syscalls.contains(&sc_id) {
                            strings.push(s);
                        }
                    }
                }
                ip += 3;
            }
            0x04 | 0x05 | 0x08 | 0x09 | 0x13 | 0x14 | 0x19..=0x27 => {
                ip += 1;
            }
            0x06 | 0x07 | 0x0A | 0x0D => ip += 5,
            0x0B | 0x0F | 0x11 | 0x15 | 0x17 => ip += 3,
            0x0C | 0x10 | 0x12 | 0x16 | 0x18 => ip += 2,
            0x0E => {
                // Flush any previous pending string (e.g. speaker + dialogue pushed in sequence)
                if let Some(prev) = pending_str.take() {
                    strings.push(prev);
                }
                if ip + 2 > sys_off {
                    break;
                }
                let slen = data[ip + 1] as usize;
                let s_start = ip + 2;
                let s_end = s_start + slen;
                if s_end > sys_off {
                    break;
                }
                let payload = &data[s_start..s_end];
                let trimmed = payload.strip_suffix(&[0]).unwrap_or(payload);
                if !trimmed.is_empty() {
                    pending_str = Some(trimmed.to_vec());
                }
                ip = s_end;
            }
            _ => {
                // Unknown opcode (e.g. dead bytes in a JMP-patched .hcb): advance 1 byte
                ip += 1;
            }
        }
    }

    if let Some(s) = pending_str.take() {
        strings.push(s);
    }

    Ok((strings, syscalls))
}

fn clean_fvp_text(decoded: &str) -> String {
    // Strip FVP inline control sequences (`\n`, `\r`) and FVP ruby annotations `[ruby|base]` -> `base`
    let mut out = String::with_capacity(decoded.len());
    let chars: Vec<char> = decoded.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && (chars[i + 1] == 'n' || chars[i + 1] == 'r') {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            i += 2;
            continue;
        }
        if chars[i] == '[' {
            if let Some(close) = chars[i + 1..].iter().position(|&c| c == ']') {
                let inner: String = chars[i + 1..i + 1 + close].iter().collect();
                if let Some((_, base)) = inner.split_once('|') {
                    // FVP ruby syntax `[・|不]` or `[ふりがな|漢字]` -> keep base text
                    out.push_str(base);
                    i += close + 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    clean_dialogue_line(&out)
}

fn is_fvp_dialogue(cleaned: &str) -> bool {
    if !cleaned.chars().any(is_cjk) {
        return false;
    }
    // Reject font names / window titles / system strings
    if cleaned.contains("ゴシック")
        || cleaned.contains("明朝")
        || cleaned.contains("メイリオ")
        || cleaned.contains("Re:GENERATION")
        || cleaned.contains("Reincarnation")
        || cleaned.starts_with("★")
        || cleaned.starts_with("■")
    {
        return false;
    }
    // FVP pushes speaker names right before dialogue lines via `0x0E`.
    // Exclude bare 1-4 char speaker names without sentence punctuation unless they are
    // natural short interjections (`うん`, `はい`, `えっ`, `嗯`, `啊`, etc.).
    let has_punct = cleaned.chars().any(|c| {
        matches!(
            c,
            '「' | '」' | '『' | '』' | '（' | '）' | '。' | '、' | '，' | '！' | '？' | '…' | '―'
                | '～'
        )
    });
    if !has_punct {
        // Reject asset/sprite/variable identifiers like `graph_bs/CHR_...` or `_outfit_L`
        if cleaned.contains('_') && !cleaned.contains(' ') && !cleaned.contains('　') {
            return false;
        }
        let len = cleaned.chars().count();
        if len <= 5 {
            return cleaned.chars().all(|c| {
                matches!(c, '\u{3040}'..='\u{309F}' | '嗯' | '啊' | '哦' | '唔' | '喂' | '是' | '好' | '不')
            });
        }
        // Reject dual-speaker labels like `つかさ／悠馬` and bare Katakana speaker names
        if len <= 10 && (cleaned.contains('／') || cleaned.contains('/')) {
            return false;
        }
        if len <= 8
            && cleaned
                .chars()
                .all(|c| matches!(c, '\u{30A0}'..='\u{30FF}' | '　' | ' '))
        {
            return false;
        }
    }
    true
}
