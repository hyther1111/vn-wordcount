//! Pure-Rust NeXAS & Softpal/Pal (`.pac` archives + Softpal `$TEXT_LIST__` / NeXAS `.bin`) scanner.
//!
//! Supports two related Japanese VN `.pac` archive ecosystems in memory:
//! 1. **Softpal / Pal Engine** (`PAC ` magic with 40-byte entries at `0x804`, `TEXT.DAT` /
//!    `mai/sc/text.mai` `$TEXT_LIST__` encrypted with Softpal's `rol(b, cl) ^ key4` cipher where
//!    the 4-byte key is auto-recovered from entry ID `0` at offset `0x10` — zero hardcoded keys).
//!    Verified against `共结情缘的剑舞恋曲-椿恋歌-` (`trenka.exe` + `dll/Pal.dll` + `data.pac`).
//! 2. **NeXAS Engine** (`PAC\0` magic with EOF directory table & raw/zlib/LZSS `.bin` scripts).

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, is_likely_dialogue,
    TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use flate2::read::ZlibDecoder;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct NexasScanner;

const MAX_ENTRY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SoftpalPacEntry {
    pub name: String,
    pub size: u32,
    pub offset: u32,
}

#[derive(Debug, Clone)]
pub struct NexasPacEntry {
    pub name: String,
    pub offset: u32,
    pub uncomp_size: u32,
    pub comp_size: u32,
}

impl EngineScanner for NexasScanner {
    fn id(&self) -> &'static str {
        "nexas"
    }

    fn display_name(&self) -> &'static str {
        "Softpal / NeXAS"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let pacs = find_pac_files(game_dir);
        for p in &pacs {
            let Ok(mut f) = File::open(p) else {
                continue;
            };
            let mut m = [0u8; 4];
            if f.read_exact(&mut m).is_err() {
                continue;
            }
            if &m == b"PAC " && read_softpal_pac_index(&mut f).is_ok() {
                return Some(EngineConfidence::Exact);
            }
            if &m == b"PAC\0" && read_nexas_pac_index(&mut f).is_ok() {
                return Some(EngineConfidence::Exact);
            }
        }
        // Loose Softpal `$TEXT_LIST__` file (`TEXT.DAT` or `mai/sc/text.mai`)
        if find_loose_softpal_text(game_dir).is_some() {
            return Some(EngineConfidence::High);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let pacs = find_pac_files(game_dir);

        // 1. Try Softpal / Pal Engine (`PAC ` + `$TEXT_LIST__`) first
        let mut softpal_text_blob: Option<(String, Vec<u8>)> = None;
        for pac_path in &pacs {
            let Ok(mut f) = File::open(pac_path) else {
                continue;
            };
            let Ok(entries) = read_softpal_pac_index(&mut f) else {
                continue;
            };
            for e in entries {
                if e.name.eq_ignore_ascii_case("TEXT.DAT") {
                    if let Ok(blob) = read_softpal_entry_bytes(&mut f, &e) {
                        if blob.starts_with(b"$TEXT_LIST__") {
                            let rel = pac_path
                                .strip_prefix(game_dir)
                                .unwrap_or(pac_path)
                                .to_string_lossy()
                                .into_owned();
                            softpal_text_blob = Some((format!("{rel}::{}", e.name), blob));
                            break;
                        }
                    }
                }
            }
            if softpal_text_blob.is_some() {
                break;
            }
        }

        // Check for loose/patch Softpal `$TEXT_LIST__` (`mai/sc/text.mai` or `TEXT.DAT`).
        // If `mai/word.mai` exists, the patch uses a proprietary custom SJIS->bitmap font remap table
        // inside `mai.dll`; in that case prefer clean `data.pac::TEXT.DAT` to avoid mojibake.
        let has_word_mai = game_dir.join("mai").join("word.mai").is_file();
        if let Some(loose_path) = find_loose_softpal_text(game_dir) {
            if has_word_mai && softpal_text_blob.is_some() {
                notes.push(
                    "Detected mai/word.mai custom font-remap CN patch; scanning clean data.pac::TEXT.DAT to prevent glyph mojibake"
                        .into(),
                );
            } else if let Ok(blob) = std::fs::read(&loose_path) {
                if blob.starts_with(b"$TEXT_LIST__") {
                    let rel = loose_path
                        .strip_prefix(game_dir)
                        .unwrap_or(&loose_path)
                        .to_string_lossy()
                        .into_owned();
                    softpal_text_blob = Some((rel, blob));
                }
            }
        }

        if let Some((label, blob)) = softpal_text_blob {
            let entries = parse_softpal_text_list(&blob)?;
            notes.push(format!("{label}: {} raw $TEXT_LIST__ entries", entries.len()));

            let sample_refs: Vec<&[u8]> = entries
                .iter()
                .skip(entries.len() / 5)
                .take(400)
                .map(|v| v.as_slice())
                .collect();
            let enc = detect_legacy_encoding_for_corpus(&sample_refs);
            notes.push(format!("Detected Softpal TEXT.DAT encoding: {}", enc.name()));

            let decoded_all: Vec<String> = entries
                .iter()
                .map(|raw| {
                    if let Ok(s) = std::str::from_utf8(raw) {
                        s.to_owned()
                    } else {
                        enc.decode(raw).0.into_owned()
                    }
                })
                .collect();

            let mut counter = TextCounter::new();
            for (idx, line) in decoded_all.iter().enumerate() {
                let cleaned = clean_softpal_dialogue(line);
                if cleaned.is_empty() {
                    continue;
                }
                // Skip bare speaker-name entries immediately preceding a quoted dialogue line
                let is_speaker = is_bare_speaker_entry(&cleaned)
                    && decoded_all
                        .get(idx + 1)
                        .is_some_and(|next| starts_with_dialogue_quote(next));
                if is_speaker {
                    continue;
                }
                // Skip isolated 1..=5 char unpunctuated character/menu labels inside Softpal global string list
                if is_bare_speaker_entry(&cleaned) && cleaned.chars().count() <= 5 {
                    continue;
                }
                counter.push_line(&cleaned);
            }

            let status = if counter.total_chars_no_punct > 0 {
                ScanStatus::Supported
            } else {
                ScanStatus::EncryptedUnsupported
            };

            return Ok(ScanResult::from_counter(
                game_dir,
                self.id(),
                "Softpal (Pal Engine)",
                status,
                1,
                0,
                &counter,
                opts,
                notes,
            ));
        }

        // 2. Standard NeXAS `PAC\0` archive path (`Script.pac` / `Update.pac` + `.bin` compiled scripts)
        let mut nexas_pacs: Vec<(u32, PathBuf)> = pacs
            .into_iter()
            .filter(|p| is_nexas_pac_magic(p))
            .map(|p| (pac_overlay_priority(&p), p))
            .collect();
        nexas_pacs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut winning_bins: BTreeMap<String, (PathBuf, u32, NexasPacEntry)> = BTreeMap::new();
        for (_prio, pac_path) in &nexas_pacs {
            let Ok(mut f) = File::open(pac_path) else {
                continue;
            };
            let Ok((comp_type, entries)) = read_nexas_pac_index(&mut f) else {
                continue;
            };
            let mut bin_cnt = 0usize;
            for e in entries {
                if e.name.to_ascii_lowercase().ends_with(".bin") {
                    let key = e.name.to_ascii_uppercase();
                    winning_bins.insert(key, (pac_path.clone(), comp_type, e));
                    bin_cnt += 1;
                }
            }
            if bin_cnt > 0 {
                let rel = pac_path
                    .strip_prefix(game_dir)
                    .unwrap_or(pac_path)
                    .to_string_lossy()
                    .into_owned();
                notes.push(format!("{rel}: {bin_cnt} NeXAS .bin scripts (comp={comp_type})"));
            }
        }

        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut per_file_raw: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut enc_samples: Vec<Vec<u8>> = Vec::new();
        let mut files_scanned = 0usize;

        for (_key, (pac_path, comp_type, entry)) in &winning_bins {
            if !open_files.contains_key(pac_path) {
                let Ok(f) = File::open(pac_path) else {
                    continue;
                };
                open_files.insert(pac_path.clone(), f);
            }
            let Some(f) = open_files.get_mut(pac_path) else {
                continue;
            };
            let Ok(blob) = read_nexas_entry_bytes(f, entry, *comp_type) else {
                continue;
            };
            let extracted = extract_nexas_bin_strings(&blob);
            if !extracted.is_empty() {
                for s in extracted.iter().take(6) {
                    if enc_samples.len() < 400 {
                        enc_samples.push(s.clone());
                    }
                }
                per_file_raw.push(extracted);
                files_scanned += 1;
            }
        }

        let sample_refs: Vec<&[u8]> = enc_samples.iter().map(|v| v.as_slice()).collect();
        let enc = detect_legacy_encoding_for_corpus(&sample_refs);
        let mut counter = TextCounter::new();

        for lines in &per_file_raw {
            for raw in lines {
                let decoded = if let Ok(s) = std::str::from_utf8(raw) {
                    s.to_owned()
                } else {
                    enc.decode(raw).0.into_owned()
                };
                let cleaned = clean_softpal_dialogue(&decoded);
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
            "NeXAS",
            status,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_pac_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("pac"))
        {
            out.push(entry.into_path());
        }
    }
    out.sort();
    out
}

fn find_loose_softpal_text(game_dir: &Path) -> Option<PathBuf> {
    let candidates = [
        game_dir.join("mai").join("sc").join("text.mai"),
        game_dir.join("TEXT.DAT"),
        game_dir.join("data").join("TEXT.DAT"),
    ];
    for p in candidates {
        if p.is_file() {
            if let Ok(mut f) = File::open(&p) {
                let mut m = [0u8; 12];
                if f.read_exact(&mut m).is_ok() && &m == b"$TEXT_LIST__" {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn is_nexas_pac_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut m = [0u8; 4];
    f.read_exact(&mut m).is_ok() && &m == b"PAC\0"
}

fn pac_overlay_priority(path: &Path) -> u32 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.contains("chs") || name.contains("cht") || name.contains("_cn") || name.contains("patch")
    {
        100
    } else if name.contains("update") {
        10
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// Softpal / Pal Engine (`PAC ` + `$TEXT_LIST__`)
// ---------------------------------------------------------------------------

/// Parse a Softpal `PAC ` archive directory table (`count` at `+8`, 40-byte records starting at `0x804`).
pub fn read_softpal_pac_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<Vec<SoftpalPacEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 0x82C {
        return Err(ScanError::Parse("Softpal PAC too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 16];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"PAC " {
        return Err(ScanError::Parse("not a Softpal PAC archive".into()));
    }
    let count = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    let table_end = 0x804u64.saturating_add((count as u64).saturating_mul(40));
    if count == 0 || count > 200_000 || table_end > file_len {
        return Err(ScanError::Parse("invalid Softpal PAC count".into()));
    }

    reader.seek(SeekFrom::Start(0x804))?;
    let mut raw = vec![0u8; count * 40];
    reader.read_exact(&mut raw)?;

    let mut entries = Vec::with_capacity(count);
    for chunk in raw.chunks_exact(40) {
        let nul = memchr::memchr(0, &chunk[..32]).unwrap_or(32);
        let name = String::from_utf8_lossy(&chunk[..nul]).into_owned();
        let size = u32::from_le_bytes(chunk[32..36].try_into().unwrap());
        let offset = u32::from_le_bytes(chunk[36..40].try_into().unwrap());
        if (offset as u64).saturating_add(size as u64) <= file_len {
            entries.push(SoftpalPacEntry { name, size, offset });
        }
    }

    Ok(entries)
}

pub fn read_softpal_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &SoftpalPacEntry,
) -> Result<Vec<u8>, ScanError> {
    if (entry.size as usize) > MAX_ENTRY_BYTES {
        return Err(ScanError::Parse("Softpal entry exceeds size cap".into()));
    }
    reader.seek(SeekFrom::Start(entry.offset as u64))?;
    let mut buf = vec![0u8; entry.size as usize];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Decrypt (if encrypted) and parse a Softpal `$TEXT_LIST__` (`TEXT.DAT`) buffer in memory.
///
/// Auto-recovers the 4-byte Softpal key directly from entry ID `0` at offset `0x10..0x14`:
/// `k0 = data[16].rotate_left(4), k1 = data[17], k2 = data[18], k3 = data[19]`.
pub fn parse_softpal_text_list(data: &[u8]) -> Result<Vec<Vec<u8>>, ScanError> {
    if data.len() < 20 || &data[0..12] != b"$TEXT_LIST__" {
        return Err(ScanError::Parse("not a Softpal $TEXT_LIST__ buffer".into()));
    }
    let count = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    if count == 0 || count > 2_000_000 {
        return Err(ScanError::Parse("invalid $TEXT_LIST__ entry count".into()));
    }

    let mut buf = data.to_vec();
    // If entry 0's 4-byte ID at `0x10..0x14` is non-zero, decrypt using Softpal's `rol(b, cl) ^ key4` loop
    if &buf[16..20] != &[0, 0, 0, 0] {
        let k0 = buf[16].rotate_left(4);
        let k1 = buf[17];
        let k2 = buf[18];
        let k3 = buf[19];
        let mut cl = 4u32;
        let mut i = 16usize;
        while i + 4 <= buf.len() {
            buf[i] = buf[i].rotate_left(cl) ^ k0;
            buf[i + 1] ^= k1;
            buf[i + 2] ^= k2;
            buf[i + 3] ^= k3;
            cl = (cl + 1) & 7;
            i += 4;
        }
    }

    let mut entries = Vec::with_capacity(count.min(65_536));
    let mut pos = 16usize;
    while pos + 5 <= buf.len() && entries.len() < count {
        pos += 4; // skip u32 entry ID
        let Some(nul_rel) = memchr::memchr(0, &buf[pos..]) else {
            break;
        };
        entries.push(buf[pos..pos + nul_rel].to_vec());
        pos += nul_rel + 1;
    }

    Ok(entries)
}

fn clean_softpal_dialogue(raw: &str) -> String {
    // Strip `<br>` / `<BR>` line breaks and Softpal inline tags
    let no_br = raw
        .replace("<br>", " ")
        .replace("<BR>", " ")
        .replace("<br/>", " ")
        .replace("\\n", " ");
    let cleaned = clean_dialogue_line(&no_br);
    // Reject obvious font names (`MS ゴシック`, `MS 明朝`) and engine/config keys
    if cleaned.starts_with("MS ")
        || cleaned.starts_with("SOUND_")
        || cleaned.starts_with("voice_")
        || cleaned == "オリジナル"
    {
        return String::new();
    }
    if cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}

fn starts_with_dialogue_quote(s: &str) -> bool {
    let t = s.trim_start();
    t.starts_with('「') || t.starts_with('『') || t.starts_with('（') || t.starts_with('“')
}

fn is_bare_speaker_entry(s: &str) -> bool {
    let cnt = s.chars().count();
    cnt <= 10
        && !s.chars().any(|c| {
            matches!(
                c,
                '。' | '、' | '，' | '！' | '？' | '…' | '「' | '」' | '『' | '』' | '（' | '）'
                    | '“' | '”' | '―' | '—'
            )
        })
}

// ---------------------------------------------------------------------------
// Standard NeXAS (`PAC\0` archive + `.bin` compiled script string table)
// ---------------------------------------------------------------------------

/// Parse a standard NeXAS `PAC\0` archive header & EOF directory table in memory.
pub fn read_nexas_pac_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<(u32, Vec<NexasPacEntry>), ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 16 {
        return Err(ScanError::Parse("NeXAS PAC too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 12];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"PAC\0" {
        return Err(ScanError::Parse("not a NeXAS PAC\\0 archive".into()));
    }
    let count = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let comp_type = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    if count == 0 || count > 200_000 {
        return Err(ScanError::Parse("invalid NeXAS PAC count".into()));
    }

    // Last 4 bytes store compressed directory size; bytes before that are the directory table
    reader.seek(SeekFrom::End(-4))?;
    let mut sz_buf = [0u8; 4];
    reader.read_exact(&mut sz_buf)?;
    let dir_comp_sz = u32::from_le_bytes(sz_buf) as usize;
    let expected_uncomp = count.saturating_mul(76);
    if dir_comp_sz == 0
        || (dir_comp_sz as u64) + 4 > file_len
        || expected_uncomp > MAX_ENTRY_BYTES
    {
        return Err(ScanError::Parse("invalid NeXAS PAC directory size".into()));
    }

    reader.seek(SeekFrom::End(-4 - (dir_comp_sz as i64)))?;
    let mut raw_dir = vec![0u8; dir_comp_sz];
    reader.read_exact(&mut raw_dir)?;

    let dir_bytes = if dir_comp_sz == expected_uncomp {
        raw_dir
    } else {
        // NeXAS XOR-inverts the compressed directory bytes (`b ^ 0xFF`) before zlib/Huffman
        let inverted: Vec<u8> = raw_dir.iter().map(|&b| !b).collect();
        let mut dec = ZlibDecoder::new(inverted.as_slice());
        let mut out = Vec::with_capacity(expected_uncomp);
        if dec.read_to_end(&mut out).is_ok() && out.len() >= expected_uncomp {
            out
        } else {
            let mut dec2 = ZlibDecoder::new(raw_dir.as_slice());
            let mut out2 = Vec::with_capacity(expected_uncomp);
            dec2.read_to_end(&mut out2)
                .map_err(|e| ScanError::Parse(format!("NeXAS PAC dir inflate error: {e}")))?;
            out2
        }
    };

    let mut entries = Vec::with_capacity(count);
    for chunk in dir_bytes.chunks_exact(76).take(count) {
        let nul = memchr::memchr(0, &chunk[..64]).unwrap_or(64);
        let name = encoding_rs::SHIFT_JIS.decode(&chunk[..nul]).0.into_owned();
        let offset = u32::from_le_bytes(chunk[64..68].try_into().unwrap());
        let uncomp_size = u32::from_le_bytes(chunk[68..72].try_into().unwrap());
        let comp_size = u32::from_le_bytes(chunk[72..76].try_into().unwrap());
        if (offset as u64).saturating_add(comp_size as u64) <= file_len {
            entries.push(NexasPacEntry {
                name,
                offset,
                uncomp_size,
                comp_size,
            });
        }
    }

    Ok((comp_type, entries))
}

pub fn read_nexas_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &NexasPacEntry,
    comp_type: u32,
) -> Result<Vec<u8>, ScanError> {
    if (entry.comp_size as usize) > MAX_ENTRY_BYTES
        || (entry.uncomp_size as usize) > MAX_ENTRY_BYTES
    {
        return Err(ScanError::Parse("NeXAS entry exceeds size cap".into()));
    }
    reader.seek(SeekFrom::Start(entry.offset as u64))?;
    let mut raw = vec![0u8; entry.comp_size as usize];
    reader.read_exact(&mut raw)?;

    if comp_type == 0 || entry.comp_size == entry.uncomp_size {
        return Ok(raw);
    }
    // Type 3/4: zlib stream
    let mut dec = ZlibDecoder::new(raw.as_slice());
    let mut out = Vec::with_capacity(entry.uncomp_size as usize);
    if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
        return Ok(out);
    }
    // Fallback: standard 4096-byte LZSS (0xFEE)
    Ok(nexas_lzss_decompress(&raw, entry.uncomp_size as usize))
}

fn nexas_lzss_decompress(src: &[u8], uncomp_size: usize) -> Vec<u8> {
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
    dst
}

/// Extract clean CJK dialogue strings from a NeXAS compiled `.bin` script string table.
pub fn extract_nexas_bin_strings(data: &[u8]) -> Vec<Vec<u8>> {
    if data.len() < 16 {
        return Vec::new();
    }
    // NeXAS `.bin` structure: `u32 code_count`, `code_count * 8` bytes bytecode,
    // `u32 str_count`, followed by `str_count` NUL-terminated strings.
    let code_count = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let str_tbl_off = 4usize.saturating_add(code_count.saturating_mul(8));
    if str_tbl_off + 4 < data.len() {
        let str_count = u32::from_le_bytes(data[str_tbl_off..str_tbl_off + 4].try_into().unwrap())
            as usize;
        if str_count > 0 && str_count <= 200_000 {
            let mut out = Vec::new();
            let mut p = str_tbl_off + 4;
            for _ in 0..str_count {
                if p >= data.len() {
                    break;
                }
                let Some(nul_rel) = memchr::memchr(0, &data[p..]) else {
                    break;
                };
                let slice = &data[p..p + nul_rel];
                if nul_rel >= 2 && slice.iter().any(|&b| b >= 0x81) {
                    out.push(slice.to_vec());
                }
                p += nul_rel + 1;
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    Vec::new()
}
