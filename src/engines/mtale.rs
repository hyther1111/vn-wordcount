//! Pure-Rust mTale / Custom `LZS\0` (`PAC\TAK.BIN`) in-memory scanner.
//!
//! - Detects `PAC\TAK.BIN` containing `LZS\0` (`0xFEE` LZSS) compressed script blocks.
//! - Decompresses all `LZS\0` blocks strictly in RAM (supporting both `0x800`-sector-aligned
//!   and tightly packed streams).
//! - Walks the 4-byte aligned mTale bytecode to extract `0xAA 0x00 .. 0xAB 0x00 0x00 0x00`
//!   dialogue strings while skipping `0xA8 0x00 .. 0xA9 0x00 0x00 0x00` speaker tags and
//!   normalizing `||` inline line breaks.

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, is_likely_dialogue, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub struct MtaleScanner;

const MAX_BLOCK_UNCOMP: usize = 16 * 1024 * 1024;
const SECTOR_ALIGN: usize = 0x800;

impl EngineScanner for MtaleScanner {
    fn id(&self) -> &'static str {
        "mtale"
    }

    fn display_name(&self) -> &'static str {
        "mTale (LZS)"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let tak = find_tak_bin(game_dir)?;
        if starts_with_lzs(&tak) {
            Some(EngineConfidence::Exact)
        } else {
            None
        }
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let Some(tak_path) = find_tak_bin(game_dir) else {
            return Ok(ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        };

        let raw_file = std::fs::read(&tak_path)?;
        let blocks = decompress_lzs_blocks(&raw_file);
        notes.push(format!(
            "PAC/TAK.BIN: decompressed {} LZS\\0 script blocks in RAM",
            blocks.len()
        ));

        let mut per_block_raw: Vec<Vec<Vec<u8>>> = Vec::with_capacity(blocks.len());
        let mut enc_samples: Vec<Vec<u8>> = Vec::new();
        let mut files_scanned = 0usize;

        for blk in &blocks {
            let extracted = extract_mtale_dialogue_bytes(blk);
            if !extracted.is_empty() {
                for s in extracted.iter().take(8) {
                    if enc_samples.len() < 400 {
                        enc_samples.push(s.clone());
                    }
                }
                per_block_raw.push(extracted);
                files_scanned += 1;
            }
        }

        let sample_refs: Vec<&[u8]> = enc_samples.iter().map(|v| v.as_slice()).collect();
        let enc = detect_legacy_encoding_for_corpus(&sample_refs);
        notes.push(format!("Detected mTale script encoding: {}", enc.name()));

        let mut counter = TextCounter::new();
        for blk_lines in &per_block_raw {
            for raw in blk_lines {
                let decoded = if let Ok(s) = std::str::from_utf8(raw) {
                    s.to_owned()
                } else {
                    enc.decode(raw).0.into_owned()
                };
                let cleaned = clean_mtale_dialogue(&decoded);
                if !cleaned.is_empty() {
                    counter.push_line(&cleaned);
                }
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
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_tak_bin(game_dir: &Path) -> Option<PathBuf> {
    let direct = game_dir.join("PAC").join("TAK.BIN");
    if direct.is_file() {
        return Some(direct);
    }
    let flat = game_dir.join("TAK.BIN");
    if flat.is_file() {
        return Some(flat);
    }
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return None;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir()
            && p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("pac"))
        {
            if let Ok(prd) = std::fs::read_dir(&p) {
                for pe in prd.flatten() {
                    let pp = pe.path();
                    if pp.is_file()
                        && pp
                            .file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(|n| n.eq_ignore_ascii_case("tak.bin"))
                    {
                        return Some(pp);
                    }
                }
            }
        }
    }
    None
}

fn starts_with_lzs(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 8];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    let usz = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    &hdr[0..4] == b"LZS\0" && usz > 0 && usz <= MAX_BLOCK_UNCOMP
}

/// Decompress a single `0xFEE` LZSS payload and return `(decompressed, compressed_bytes_consumed)`.
pub fn decompress_lzs_stream(src: &[u8], uncomp_size: usize) -> (Vec<u8>, usize) {
    let mut ring = [0u8; 4096];
    let mut r = 0xFEEusize;
    let mut dst = Vec::with_capacity(uncomp_size);
    let mut si = 0usize;
    let mut flags = 0u32;

    while dst.len() < uncomp_size && si < src.len() {
        flags >>= 1;
        if (flags & 0x100) == 0 {
            flags = (src[si] as u32) | 0xFF00;
            si += 1;
        }
        if (flags & 1) != 0 {
            if si >= src.len() {
                break;
            }
            let b = src[si];
            si += 1;
            dst.push(b);
            ring[r] = b;
            r = (r + 1) & 0xFFF;
        } else {
            if si + 1 >= src.len() {
                break;
            }
            let b1 = src[si] as usize;
            let b2 = src[si + 1] as usize;
            si += 2;
            let off = b1 | ((b2 & 0xF0) << 4);
            let len = (b2 & 0x0F) + 3;
            for k in 0..len {
                if dst.len() >= uncomp_size {
                    break;
                }
                let b = ring[(off + k) & 0xFFF];
                dst.push(b);
                ring[r] = b;
                r = (r + 1) & 0xFFF;
            }
        }
    }
    (dst, si)
}

/// Decompress all `LZS\0` blocks from a `TAK.BIN` buffer in RAM.
pub fn decompress_lzs_blocks(data: &[u8]) -> Vec<Vec<u8>> {
    // Primary layout: `0x800`-sector-aligned `LZS\0` blocks
    let mut offs = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        if &data[pos..pos + 4] == b"LZS\0" {
            let usz = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if usz > 0 && usz <= MAX_BLOCK_UNCOMP {
                offs.push(pos);
            }
        }
        pos += SECTOR_ALIGN;
    }

    if offs.len() > 1 {
        let mut blocks = Vec::with_capacity(offs.len());
        for (idx, &o) in offs.iter().enumerate() {
            let usz = u32::from_le_bytes(data[o + 4..o + 8].try_into().unwrap()) as usize;
            let next = offs.get(idx + 1).copied().unwrap_or(data.len());
            let (dec, _) = decompress_lzs_stream(&data[o + 8..next], usz);
            if !dec.is_empty() {
                blocks.push(dec);
            }
        }
        return blocks;
    }

    // Fallback: tightly packed sequential `LZS\0` blocks
    let mut blocks = Vec::new();
    let mut cur = 0usize;
    while cur + 8 <= data.len() {
        if &data[cur..cur + 4] != b"LZS\0" {
            break;
        }
        let usz = u32::from_le_bytes(data[cur + 4..cur + 8].try_into().unwrap()) as usize;
        if usz == 0 || usz > MAX_BLOCK_UNCOMP {
            break;
        }
        let (dec, consumed) = decompress_lzs_stream(&data[cur + 8..], usz);
        if dec.is_empty() || consumed == 0 {
            break;
        }
        blocks.push(dec);
        cur += 8 + consumed;
        // Skip optional zero padding to next `LZS\0`
        while cur + 4 <= data.len() && data[cur] == 0 {
            cur += 1;
        }
    }
    blocks
}

/// Extract raw dialogue byte slices from a decompressed mTale script block.
///
/// Walks 4-byte aligned commands:
/// - `AA 00 <u16 msg_id>` ... `AB 00 00 00` -> dialogue string (kept)
/// - `A8 00 <u16 spk_id>` ... `A9 00 00 00` -> speaker name (skipped)
pub fn extract_mtale_dialogue_bytes(block: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;

    while i + 4 <= block.len() {
        if block[i] == 0xAA && block[i + 1] == 0x00 {
            let start = i + 4;
            let mut j = start;
            let mut found_end = false;
            while j + 4 <= block.len() {
                if block[j..j + 4] == [0xAB, 0x00, 0x00, 0x00] {
                    found_end = true;
                    break;
                }
                j += 4;
            }
            if found_end && j > start {
                let mut end = j;
                while end > start && block[end - 1] == 0 {
                    end -= 1;
                }
                if end > start {
                    out.push(block[start..end].to_vec());
                }
                i = j + 4;
                continue;
            }
        } else if block[i] == 0xA8 && block[i + 1] == 0x00 {
            // Skip speaker name block up to `A9 00 00 00`
            let mut j = i + 4;
            while j + 4 <= block.len() {
                if block[j..j + 4] == [0xA9, 0x00, 0x00, 0x00] {
                    j += 4;
                    break;
                }
                j += 4;
            }
            i = j;
            continue;
        }
        i += 4;
    }

    out
}

fn clean_mtale_dialogue(raw: &str) -> String {
    // Normalize mTale `||` inline line breaks
    let joined = raw.replace("||", " ");
    let cleaned = clean_dialogue_line(&joined);
    if cleaned.is_empty() {
        return String::new();
    }
    if cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}
