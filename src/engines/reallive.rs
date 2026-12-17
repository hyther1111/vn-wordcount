//! Pure-Rust RealLive / Avg32 (`SEEN.TXT`) in-memory scanner.
//!
//! Zero per-game external key tables:
//! - Parses the standard RealLive `SEEN.TXT` 10,000-entry (`80,000`-byte) scene offset/size table.
//! - Decrypts each compressed scene using the engine-standard 256-byte RealLive XOR table (also
//!   capable of verifying against an unpacked `REALLIVE.EXE` in `game_dir`) and decompresses via
//!   RealLive LZ77 (`flags` LSB-first: `1` = literal, `0` = `u16` `(dist << 4) | (len - 2)`).
//! - Walks the decompressed RealLive bytecode cleanly (skipping `#` function calls, `$` variable
//!   expressions, line numbers `0x0A`, and kidoku markers `0x21`/`0x40`) to extract Shift-JIS /
//!   auto-detected dialogue, narration, and choice text while stripping `【speaker】` nameplates.

use crate::count::{clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct RealLiveScanner;

const SEEN_TABLE_ENTRIES: usize = 10_000;
const SEEN_TABLE_BYTES: usize = SEEN_TABLE_ENTRIES * 8;
const MAX_SCENE_BYTES: usize = 32 * 1024 * 1024;

/// Standard RealLive engine-constant 256-byte XOR table (shared by RealLive / Key titles).
pub const REALLIVE_XOR_KEY: [u8; 256] = [
    0x8B, 0xE5, 0x5D, 0xC3, 0xA1, 0xE0, 0x30, 0x44, 0x00, 0x85, 0xC0, 0x74, 0x09, 0x5F, 0x5E, 0x33,
    0xC0, 0x5B, 0x8B, 0xE5, 0x5D, 0xC3, 0x8B, 0x45, 0x0C, 0x85, 0xC0, 0x75, 0x14, 0x8B, 0x55, 0xEC,
    0x83, 0xC2, 0x20, 0x52, 0x6A, 0x00, 0xE8, 0xF5, 0x28, 0x01, 0x00, 0x83, 0xC4, 0x08, 0x89, 0x45,
    0x0C, 0x8B, 0x45, 0xE4, 0x6A, 0x00, 0x6A, 0x00, 0x50, 0x53, 0xFF, 0x15, 0x34, 0xB1, 0x43, 0x00,
    0x8B, 0x45, 0x10, 0x85, 0xC0, 0x74, 0x05, 0x8B, 0x4D, 0xEC, 0x89, 0x08, 0x8A, 0x45, 0xF0, 0x84,
    0xC0, 0x75, 0x78, 0xA1, 0xE0, 0x30, 0x44, 0x00, 0x8B, 0x7D, 0xE8, 0x8B, 0x75, 0x0C, 0x85, 0xC0,
    0x75, 0x44, 0x8B, 0x1D, 0xD0, 0xB0, 0x43, 0x00, 0x85, 0xFF, 0x76, 0x37, 0x81, 0xFF, 0x00, 0x00,
    0x04, 0x00, 0x6A, 0x00, 0x76, 0x43, 0x8B, 0x45, 0xF8, 0x8D, 0x55, 0xFC, 0x52, 0x68, 0x00, 0x00,
    0x04, 0x00, 0x56, 0x50, 0xFF, 0x15, 0x2C, 0xB1, 0x43, 0x00, 0x6A, 0x05, 0xFF, 0xD3, 0xA1, 0xE0,
    0x30, 0x44, 0x00, 0x81, 0xEF, 0x00, 0x00, 0x04, 0x00, 0x81, 0xC6, 0x00, 0x00, 0x04, 0x00, 0x85,
    0xFF, 0x74, 0x1D, 0x8B, 0x45, 0xF8, 0x8D, 0x4D, 0xFC, 0x51, 0x57, 0x56, 0x50, 0xFF, 0xD3, 0x8B,
    0x45, 0xFC, 0x01, 0x45, 0x08, 0xEB, 0x0A, 0x6A, 0x00, 0x57, 0x56, 0x50, 0xFF, 0xD3, 0x8B, 0x45,
    0xF8, 0x50, 0xFF, 0x15, 0xC4, 0xB0, 0x43, 0x00, 0x8B, 0x45, 0x08, 0x5F, 0x5E, 0x5B, 0x8B, 0xE5,
    0x5D, 0xC3, 0x8B, 0x55, 0xF8, 0x8D, 0x4D, 0xFC, 0x51, 0x57, 0x56, 0x52, 0xFF, 0xD3, 0x8B, 0x45,
    0xFC, 0x01, 0x45, 0x08, 0xEB, 0x0A, 0x6A, 0x00, 0x57, 0x56, 0x52, 0xFF, 0xD3, 0x8B, 0x45, 0xF8,
    0x50, 0xFF, 0x15, 0xC4, 0xB0, 0x43, 0x00, 0x8B, 0x45, 0x08, 0x5F, 0x5E, 0x5B, 0x8B, 0xE5, 0x5D,
];

#[derive(Debug, Clone, Copy)]
pub struct SeenEntry {
    pub scene_id: u32,
    pub offset: u32,
    pub size: u32,
}

impl EngineScanner for RealLiveScanner {
    fn id(&self) -> &'static str {
        "reallive"
    }

    fn display_name(&self) -> &'static str {
        "RealLive / Avg32"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let seen_path = find_seen_txt(game_dir)?;
        let mut f = File::open(&seen_path).ok()?;
        let entries = read_seen_index(&mut f).ok()?;
        if !entries.is_empty() {
            return Some(EngineConfidence::Exact);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let Some(seen_path) = find_seen_txt(game_dir) else {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes.push("No valid RealLive SEEN.TXT found".into());
            return Ok(res);
        };

        // Prefer an exact 256-byte XOR table read directly from an unpacked REALLIVE.EXE if
        // present, otherwise use the engine-standard REALLIVE_XOR_KEY.
        let xor_key = extract_reallive_xor_from_exe(game_dir).unwrap_or(REALLIVE_XOR_KEY);

        let mut f = File::open(&seen_path)?;
        let entries = read_seen_index(&mut f)?;
        let rel = seen_path
            .strip_prefix(game_dir)
            .unwrap_or(&seen_path)
            .to_string_lossy()
            .into_owned();
        notes.push(format!("Parsed {rel} ({} active scenes)", entries.len()));

        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut files_encrypted_skipped = 0usize;

        for entry in &entries {
            if entry.size < 48 || (entry.size as usize) > MAX_SCENE_BYTES {
                continue;
            }
            if f.seek(SeekFrom::Start(entry.offset as u64)).is_err() {
                files_encrypted_skipped += 1;
                continue;
            }
            let mut scene = vec![0u8; entry.size as usize];
            if f.read_exact(&mut scene).is_err() {
                files_encrypted_skipped += 1;
                continue;
            }
            let Some(bytecode) = decode_reallive_scene(&scene, &xor_key) else {
                files_encrypted_skipped += 1;
                continue;
            };
            files_scanned += 1;
            extract_reallive_dialogue(&bytecode, &mut counter);
        }

        let status = if counter.total_chars_no_punct > 0 {
            if files_encrypted_skipped > 0 {
                ScanStatus::PartialEncrypted
            } else {
                ScanStatus::Supported
            }
        } else {
            ScanStatus::EncryptedUnsupported
        };

        Ok(ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            status,
            files_scanned,
            files_encrypted_skipped,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_seen_txt(game_dir: &Path) -> Option<PathBuf> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return None;
    };
    let mut best: Option<(u8, PathBuf)> = None;
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let prio = if name == "seen.txt" {
            10
        } else if name.starts_with("seen") && name.ends_with(".txt") {
            5
        } else {
            continue;
        };
        if best.as_ref().is_none_or(|(bp, _)| prio > *bp) {
            best = Some((prio, p));
        }
    }
    best.map(|(_, p)| p)
}

fn extract_reallive_xor_from_exe(game_dir: &Path) -> Option<[u8; 256]> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return None;
    };
    let prefix = &REALLIVE_XOR_KEY[..32];
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(name.contains("reallive") || name.contains("avg32")) || !name.ends_with(".exe") {
            continue;
        }
        let Ok(exe) = std::fs::read(&p) else {
            continue;
        };
        // Find the last occurrence (which in RealLive is the full 256-byte table in `.data`)
        let mut pos = 0usize;
        let mut last_hit: Option<usize> = None;
        while pos + 256 <= exe.len() {
            let Some(rel) = memchr::memchr(prefix[0], &exe[pos..=exe.len() - 256]) else {
                break;
            };
            let hit = pos + rel;
            if &exe[hit..hit + 32] == prefix {
                last_hit = Some(hit);
            }
            pos = hit + 1;
        }
        if let Some(hit) = last_hit {
            let mut out = [0u8; 256];
            out.copy_from_slice(&exe[hit..hit + 256]);
            return Some(out);
        }
    }
    None
}

/// Parse the `80,000`-byte RealLive `SEEN.TXT` 10,000-entry offset/size table.
pub fn read_seen_index<R: Read + Seek>(reader: &mut R) -> Result<Vec<SeenEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < SEEN_TABLE_BYTES as u64 + 48 {
        return Err(ScanError::Parse("SEEN.TXT too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut tbl = vec![0u8; SEEN_TABLE_BYTES];
    reader.read_exact(&mut tbl)?;

    let mut entries = Vec::new();
    for (id, chunk) in tbl.chunks_exact(8).enumerate() {
        let offset = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let size = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        if size == 0 {
            continue;
        }
        if (offset as u64) < SEEN_TABLE_BYTES as u64
            || (offset as u64).saturating_add(size as u64) > file_len
        {
            return Err(ScanError::Parse("SEEN.TXT table entry out of bounds".into()));
        }
        entries.push(SeenEntry {
            scene_id: id as u32,
            offset,
            size,
        });
    }

    if entries.is_empty() {
        return Err(ScanError::Parse("SEEN.TXT contains no active scenes".into()));
    }
    // Validate first entry header signature (`0x1D0` / `KPRL` / `TPC32` / `KPRM` / `0x1CC`)
    let first = entries[0];
    reader.seek(SeekFrom::Start(first.offset as u64))?;
    let mut hdr = [0u8; 44];
    reader.read_exact(&mut hdr)?;
    let sig = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let valid_sig = sig == 0x1D0
        || sig == 0x1CC
        || &hdr[0..4] == b"KPRL"
        || &hdr[0..4] == b"KPRM"
        || &hdr[0..4] == b"TPC3";
    if !valid_sig {
        return Err(ScanError::Parse(format!(
            "unexpected RealLive scene header signature 0x{sig:08X}"
        )));
    }

    Ok(entries)
}

/// Decrypt and LZ77-decompress a single RealLive compiled scene entry in RAM.
pub fn decode_reallive_scene(scene: &[u8], xor_key: &[u8; 256]) -> Option<Vec<u8>> {
    if scene.len() < 44 {
        return None;
    }
    let sig = u32::from_le_bytes(scene[0..4].try_into().ok()?);

    let (data_off, uncomp_sz, comp_sz, is_compressed) =
        if sig == 0x1D0 || sig == 0x1CC || &scene[0..4] == b"KPRL" || &scene[0..4] == b"KPRM" {
            let data_off = u32::from_le_bytes(scene[0x20..0x24].try_into().ok()?) as usize;
            let uncomp_sz = u32::from_le_bytes(scene[0x24..0x28].try_into().ok()?) as usize;
            let comp_sz = u32::from_le_bytes(scene[0x28..0x2C].try_into().ok()?) as usize;
            let compressed = comp_sz > 0 && data_off + comp_sz <= scene.len();
            (data_off, uncomp_sz, comp_sz, compressed)
        } else {
            return None;
        };

    if data_off >= scene.len() || uncomp_sz == 0 || uncomp_sz > MAX_SCENE_BYTES {
        return None;
    }

    if !is_compressed {
        // Uncompressed KPRL/KPRM scene
        let end = data_off.saturating_add(uncomp_sz).min(scene.len());
        return Some(scene[data_off..end].to_vec());
    }

    let mut comp = vec![0u8; comp_sz];
    for (i, b) in comp.iter_mut().enumerate() {
        *b = scene[data_off + i] ^ xor_key[i & 0xFF];
    }

    reallive_lz77_decompress(&comp, uncomp_sz)
}

/// Decompress a RealLive LZ77 stream (`[comp_size: u32, uncomp_size: u32, ...]`).
pub fn reallive_lz77_decompress(comp: &[u8], expected_uncomp: usize) -> Option<Vec<u8>> {
    if comp.len() < 8 {
        return None;
    }
    let hdr_comp = u32::from_le_bytes(comp[0..4].try_into().ok()?) as usize;
    let hdr_uncomp = u32::from_le_bytes(comp[4..8].try_into().ok()?) as usize;
    if hdr_comp > comp.len() || hdr_uncomp == 0 || hdr_uncomp > MAX_SCENE_BYTES {
        return None;
    }
    let target = if expected_uncomp > 0 {
        expected_uncomp.min(hdr_uncomp)
    } else {
        hdr_uncomp
    };

    let mut out = Vec::with_capacity(target);
    let mut si = 8usize;
    while out.len() < target && si < comp.len() {
        let flags = comp[si];
        si += 1;
        for bit in 0..8 {
            if out.len() >= target || si >= comp.len() {
                break;
            }
            if ((flags >> bit) & 1) != 0 {
                out.push(comp[si]);
                si += 1;
            } else {
                if si + 1 >= comp.len() {
                    return None;
                }
                let v = u16::from_le_bytes([comp[si], comp[si + 1]]) as usize;
                si += 2;
                let len = (v & 0x0F) + 2;
                let dist = v >> 4;
                if dist == 0 || dist > out.len() {
                    return None;
                }
                for _ in 0..len {
                    if out.len() >= target {
                        break;
                    }
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
        }
    }

    if out.len() == target {
        Some(out)
    } else {
        None
    }
}

/// Walk decompressed RealLive bytecode and extract dialogue, narration, and choice lines.
///
/// In RealLive bytecode:
/// - Every displayable text / narration / dialogue block is preceded by a kidoku (`0x40 <u16>` or
///   `0x21 <u16>`) or source-line (`0x0A <u16>`) marker and consists of valid Shift-JIS / GBK
///   text directly in the bytecode stream (optionally wrapped in `"..."` quotes), terminated by
///   `0x00`, `0x0A`, `0x21`, `0x23` (`#`), `0x24` (`$`), or `0x40`.
/// - Function calls (`0x23` `#`) have an 8-byte header (`#`, type, mod, op: u16, argc: u16, overload)
///   and optional `(...)` / `{...}` parameters; we skip bounded parameter lists safely without ever
///   desyncing past the end of a scene.
pub fn extract_reallive_dialogue(code: &[u8], counter: &mut TextCounter) {
    let mut p = 0usize;
    let mut cur_text: Vec<u8> = Vec::new();
    let mut after_marker = false;

    let flush_text = |buf: &mut Vec<u8>, counter: &mut TextCounter| {
        if buf.len() < 2 {
            buf.clear();
            return;
        }
        // Require at least one valid multibyte CJK lead+trail pair so stray ASCII opcodes/labels
        // never leak into dialogue counts.
        let has_mb = buf.iter().any(|&b| b >= 0x81);
        if !has_mb {
            buf.clear();
            return;
        }
        let decoded = decode_bytes(buf, EncodingHint::ShiftJis);
        buf.clear();
        let cleaned = clean_reallive_line(&decoded);
        if !cleaned.is_empty() {
            counter.push_line(&cleaned);
        }
    };

    while p < code.len() {
        let b = code[p];
        match b {
            0x00 => {
                flush_text(&mut cur_text, counter);
                after_marker = false;
                p += 1;
            }
            // Source line number: 0x0A + u16
            0x0A => {
                flush_text(&mut cur_text, counter);
                after_marker = true;
                p = (p + 3).min(code.len());
            }
            // Kidoku (read-status) markers: 0x40 + u16 or 0x21 + u16
            0x40 | 0x21 => {
                flush_text(&mut cur_text, counter);
                after_marker = true;
                p = (p + 3).min(code.len());
            }
            // Function call `#`: 8-byte header
            0x23 => {
                flush_text(&mut cur_text, counter);
                after_marker = false;
                if p + 8 > code.len() {
                    break;
                }
                let mod_type = code[p + 1];
                let module = code[p + 2];
                let opcode = u16::from_le_bytes([code[p + 3], code[p + 4]]);
                let argc = u16::from_le_bytes([code[p + 5], code[p + 6]]) as usize;
                p += 8;

                let is_select = mod_type == 0 && module == 2;
                let is_goto = mod_type == 0 && module == 1;

                // Skip bounded `(...)` argument list (max 2048 bytes so unmatched parens never swallow a scene)
                if p < code.len() && code[p] == b'(' {
                    if let Some(end) = skip_balanced_bounded(code, p, b'(', b')', 2048) {
                        p = end;
                    } else {
                        p += 1;
                    }
                }
                // Optional `{...}` block (used by `select` choices)
                if p < code.len() && code[p] == b'{' {
                    if let Some(end) = skip_balanced_bounded(code, p, b'{', b'}', 8192) {
                        if is_select {
                            extract_select_choices(&code[p + 1..end.saturating_sub(1)], counter);
                        }
                        p = end;
                    } else {
                        p += 1;
                    }
                }
                // Goto/jump table targets (`u32` each)
                if is_goto {
                    match opcode {
                        0 | 1 | 2 | 5 | 6 => p = (p + 4).min(code.len()),
                        3 | 8 => {
                            // goto_on / gosub_on: `argc` u32 labels
                            p = p.saturating_add(argc.saturating_mul(4)).min(code.len());
                        }
                        _ => {}
                    }
                }
            }
            // Variable / expression `$`: skip integer literal `$FF <u32>` or short expression
            0x24 => {
                flush_text(&mut cur_text, counter);
                after_marker = false;
                if p + 1 < code.len() && code[p + 1] == 0xFF {
                    p = (p + 6).min(code.len());
                } else {
                    p += 1;
                }
            }
            // Double-quoted inline text literal (only when following a text/line/kidoku marker)
            b'"' if after_marker || !cur_text.is_empty() => {
                if let Some(end) = skip_quoted_bounded(code, p, 512) {
                    if end > p + 2 {
                        cur_text.extend_from_slice(&code[p + 1..end - 1]);
                    }
                    p = end;
                } else {
                    flush_text(&mut cur_text, counter);
                    after_marker = false;
                    p += 1;
                }
            }
            // Valid Shift-JIS multibyte character (only accumulate when in text context after a marker)
            0x81..=0x9F | 0xE0..=0xEF if after_marker || !cur_text.is_empty() => {
                if p + 1 < code.len() && is_valid_sjis_pair(b, code[p + 1]) {
                    cur_text.push(b);
                    cur_text.push(code[p + 1]);
                    p += 2;
                } else {
                    flush_text(&mut cur_text, counter);
                    after_marker = false;
                    p += 1;
                }
            }
            // Printable ASCII inside an active text run
            0x20..=0x7E if after_marker || !cur_text.is_empty() => {
                if matches!(b, b'(' | b')' | b'{' | b'}' | b'[' | b']' | b'\\' | b'=') && cur_text.is_empty() {
                    after_marker = false;
                } else {
                    cur_text.push(b);
                }
                p += 1;
            }
            _ => {
                flush_text(&mut cur_text, counter);
                after_marker = false;
                p += 1;
            }
        }
    }

    flush_text(&mut cur_text, counter);
}

#[inline]
fn is_valid_sjis_pair(b0: u8, b1: u8) -> bool {
    if b1 < 0x40 || b1 == 0x7F || b1 > 0xFC {
        return false;
    }
    // Exclude Shift-JIS unallocated/user-defined gap `0x85..=0x87` (except `0x87` NEC symbols)
    // and invalid lead/trail combos commonly hit by random binary bytes.
    if b0 == 0x85 || b0 == 0x86 {
        return false;
    }
    if b0 == 0x81 && b1 > 0xAC {
        return false;
    }
    if b0 == 0x82 && (b1 < 0x4F || b1 > 0xF1) {
        return false;
    }
    if b0 == 0x83 && (b1 < 0x40 || b1 > 0xD6) {
        return false;
    }
    true
}

fn skip_balanced_bounded(code: &[u8], start: usize, open: u8, close: u8, max_len: usize) -> Option<usize> {
    let limit = start.saturating_add(max_len).min(code.len());
    let mut p = start + 1;
    let mut depth = 1usize;
    while p < limit && depth > 0 {
        let b = code[p];
        if b == b'"' {
            p = skip_quoted_bounded(code, p, 512)?;
            continue;
        }
        if b == 0x24 && p + 1 < code.len() && code[p + 1] == 0xFF {
            p = (p + 6).min(code.len());
            continue;
        }
        if (0x81..=0x9F).contains(&b) || (0xE0..=0xEF).contains(&b) {
            if p + 1 < code.len() && is_valid_sjis_pair(b, code[p + 1]) {
                p += 2;
                continue;
            }
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
        }
        p += 1;
    }
    if depth == 0 {
        Some(p)
    } else {
        None
    }
}

fn skip_quoted_bounded(code: &[u8], start: usize, max_len: usize) -> Option<usize> {
    let limit = start.saturating_add(max_len).min(code.len());
    let mut p = start + 1;
    while p < limit {
        let b = code[p];
        if b == b'"' {
            return Some(p + 1);
        }
        if b == 0x00 || b == 0x0A {
            return None;
        }
        if (0x81..=0x9F).contains(&b) || (0xE0..=0xEF).contains(&b) {
            p = (p + 2).min(code.len());
            continue;
        }
        p += 1;
    }
    None
}

fn extract_select_choices(block: &[u8], counter: &mut TextCounter) {
    let mut p = 0usize;
    let mut buf = Vec::new();
    while p < block.len() {
        let b = block[p];
        if matches!(b, 0x0A | 0x23 | 0x24 | 0x00) {
            if !buf.is_empty() {
                let s = decode_bytes(&buf, EncodingHint::ShiftJis);
                buf.clear();
                let cleaned = clean_reallive_line(&s);
                if !cleaned.is_empty() {
                    counter.push_line(&cleaned);
                }
            }
            if b == 0x0A {
                p = (p + 3).min(block.len());
            } else if b == 0x24 && p + 1 < block.len() && block[p + 1] == 0xFF {
                p = (p + 6).min(block.len());
            } else {
                p += 1;
            }
        } else if (0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b) {
            if p + 1 < block.len() {
                buf.push(b);
                buf.push(block[p + 1]);
                p += 2;
            } else {
                p += 1;
            }
        } else if (0x20..=0x7E).contains(&b) && !matches!(b, b'(' | b')' | b':' | b';') {
            buf.push(b);
            p += 1;
        } else {
            p += 1;
        }
    }
    if !buf.is_empty() {
        let s = decode_bytes(&buf, EncodingHint::ShiftJis);
        let cleaned = clean_reallive_line(&s);
        if !cleaned.is_empty() {
            counter.push_line(&cleaned);
        }
    }
}

fn clean_reallive_line(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    // Strip leading RealLive speaker nameplate `【理樹】「...」` -> `「...」`
    if let Some(after_open) = s.strip_prefix('【') {
        if let Some((speaker, rest)) = after_open.split_once('】') {
            if speaker.chars().count() <= 12 {
                s = rest.trim();
            }
        }
    }
    if s.is_empty() {
        return String::new();
    }
    let cleaned = clean_dialogue_line(s);
    if cleaned.is_empty() {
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
