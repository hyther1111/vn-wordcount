//! Streaming pure-Rust Nintendo 3DS decrypted ROM (`.3ds`/`.cci` NCSD -> NCCH Partition 0 ->
//! IVFC Level 3 RomFS) scanner.
//!
//! Strictly uses `File::seek` to read only the RomFS metadata tables and individual candidate
//! script files — never loads multi-GB ROMs into memory and never bundles or hardcodes Nintendo
//! encryption keys. Encrypted ROMs are reported cleanly as `EncryptedUnsupported`.
//!
//! Supports:
//! - Gzip-compressed and raw `SSCR` binary script string tables (e.g., Imageepoch / 3DS ADV/RPG
//!   titles such as `Toushin Toshi - Girls Gift RPG`)
//! - Plaintext `.txt`/`.csv`/`.tsv`/`.json`/`.ks`/`.scn` scripts inside decrypted RomFS

use crate::count::{clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use flate2::read::GzDecoder;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct Nintendo3dsScanner;

const MEDIA_UNIT_SIZE: u64 = 0x200;
const MAX_ROMFS_META_BYTES: usize = 32 * 1024 * 1024;
const MAX_SCRIPT_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DECOMPRESSED_ENTRY_BYTES: usize = 16 * 1024 * 1024;

impl EngineScanner for Nintendo3dsScanner {
    fn id(&self) -> &'static str {
        "nintendo3ds"
    }

    fn display_name(&self) -> &'static str {
        "Nintendo 3DS (RomFS)"
    }

    fn detect(&self, path: &Path) -> Option<EngineConfidence> {
        let rom = find_3ds_rom(path)?;
        if has_ncsd_magic(&rom) {
            return Some(EngineConfidence::Exact);
        }
        None
    }

    fn scan(&self, path: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let Some(rom_path) = find_3ds_rom(path) else {
            return Ok(ScanResult::empty(
                path,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        };

        let mut f = File::open(&rom_path)?;
        let header = match parse_ncsd_romfs_header(&mut f) {
            Ok(h) => h,
            Err(RomOpenError::Encrypted(prod)) => {
                let mut res = ScanResult::empty(
                    path,
                    self.id(),
                    self.display_name(),
                    ScanStatus::EncryptedUnsupported,
                );
                res.notes.push(format!(
                    "Nintendo 3DS ROM ({prod}) is encrypted (NCCH NoCrypto flag not set); decryption keys are not bundled"
                ));
                return Ok(res);
            }
            Err(RomOpenError::Invalid(reason)) => {
                let mut res = ScanResult::empty(
                    path,
                    self.id(),
                    self.display_name(),
                    ScanStatus::EncryptedUnsupported,
                );
                res.notes.push(format!("Nintendo 3DS ROM could not be parsed: {reason}"));
                return Ok(res);
            }
        };

        let entries = match read_romfs_entries(&mut f, &header) {
            Ok(v) => v,
            Err(reason) => {
                let mut res = ScanResult::empty(
                    path,
                    self.id(),
                    self.display_name(),
                    ScanStatus::EncryptedUnsupported,
                );
                res.notes.push(format!(
                    "Nintendo 3DS RomFS ({}) metadata error: {reason}",
                    header.product_code
                ));
                return Ok(res);
            }
        };

        let mut counter = TextCounter::new();
        let mut seen_lines: HashSet<String> = HashSet::new();
        let mut sscr_files = 0usize;
        let mut plain_files = 0usize;
        let mut buf = Vec::new();

        for entry in &entries {
            if entry.size == 0 || entry.size > MAX_SCRIPT_ENTRY_BYTES {
                continue;
            }
            if is_skipped_romfs_path(&entry.path) {
                continue;
            }
            let lower = entry.path.to_ascii_lowercase();
            let is_bin = lower.ends_with(".bin");
            let is_plain = lower.ends_with(".txt")
                || lower.ends_with(".csv")
                || lower.ends_with(".tsv")
                || lower.ends_with(".json")
                || lower.ends_with(".ks")
                || lower.ends_with(".scn");
            if !is_bin && !is_plain {
                continue;
            }

            if f.seek(SeekFrom::Start(entry.abs_offset)).is_err() {
                continue;
            }
            buf.clear();
            buf.resize(entry.size as usize, 0);
            if f.read_exact(&mut buf).is_err() {
                continue;
            }

            let data_cow: std::borrow::Cow<'_, [u8]> = if buf.starts_with(&[0x1F, 0x8B]) {
                let mut dec = Vec::new();
                let mut gz = GzDecoder::new(&buf[..]).take(MAX_DECOMPRESSED_ENTRY_BYTES as u64);
                if gz.read_to_end(&mut dec).is_err() {
                    continue;
                }
                std::borrow::Cow::Owned(dec)
            } else {
                std::borrow::Cow::Borrowed(&buf[..])
            };

            if let Some(lines) = extract_sscr_dialogue_lines(&data_cow) {
                let mut added_any = false;
                for line in lines {
                    // Deduplicate shared town/system strings embedded in every map's SSCR table
                    if seen_lines.insert(line.clone()) {
                        counter.push_line(&line);
                        added_any = true;
                    }
                }
                if added_any {
                    sscr_files += 1;
                }
            } else if is_plain {
                let text = decode_bytes(&data_cow, EncodingHint::Auto);
                let mut added_any = false;
                for raw_line in text.lines() {
                    let cleaned = clean_3ds_dialogue_line(raw_line);
                    if !cleaned.is_empty() && seen_lines.insert(cleaned.clone()) {
                        counter.push_line(&cleaned);
                        added_any = true;
                    }
                }
                if added_any {
                    plain_files += 1;
                }
            }
        }

        let files_scanned = sscr_files + plain_files;
        let rom_name = rom_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("rom.3ds");

        if counter.total_chars_no_punct == 0 {
            let mut res = ScanResult::empty(
                path,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes.push(format!(
                "Decrypted Nintendo 3DS RomFS ({}, {} files in {rom_name}), but no supported SSCR or plaintext dialogue scripts were found",
                header.product_code,
                entries.len()
            ));
            return Ok(res);
        }

        let mut notes = vec![format!(
            "Streamed decrypted 3DS RomFS ({}, {} total files in {rom_name})",
            header.product_code,
            entries.len()
        )];
        if sscr_files > 0 {
            notes.push(format!(
                "Parsed {sscr_files} SSCR binary script tables (deduplicated shared map strings)"
            ));
        }
        if plain_files > 0 {
            notes.push(format!("Parsed {plain_files} plaintext RomFS script files"));
        }

        Ok(ScanResult::from_counter(
            path,
            self.id(),
            self.display_name(),
            ScanStatus::Supported,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_3ds_rom(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "3ds" | "cci") {
            return Some(path.to_path_buf());
        }
        return None;
    }

    let mut found = Vec::new();
    for entry in WalkDir::new(path)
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
            .is_some_and(|e| e.eq_ignore_ascii_case("3ds") || e.eq_ignore_ascii_case("cci"))
        {
            found.push(p.to_path_buf());
        }
    }
    found.sort();
    found.into_iter().next()
}

fn has_ncsd_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    if f.seek(SeekFrom::Start(0x100)).is_err() {
        return false;
    }
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && &magic == b"NCSD"
}

enum RomOpenError {
    Encrypted(String),
    Invalid(String),
}

struct RomFsHeaderInfo {
    product_code: String,
    l3_base: u64,
    dir_meta_off: u32,
    dir_meta_len: u32,
    file_meta_off: u32,
    file_meta_len: u32,
    data_off: u32,
}

struct RomFsEntry {
    path: String,
    abs_offset: u64,
    size: u64,
}

fn parse_ncsd_romfs_header<R: Read + Seek>(f: &mut R) -> Result<RomFsHeaderInfo, RomOpenError> {
    f.seek(SeekFrom::Start(0))
        .map_err(|e| RomOpenError::Invalid(e.to_string()))?;
    let mut ncsd = [0u8; 0x200];
    f.read_exact(&mut ncsd)
        .map_err(|_| RomOpenError::Invalid("truncated NCSD header".into()))?;
    if &ncsd[0x100..0x104] != b"NCSD" {
        return Err(RomOpenError::Invalid("missing NCSD magic".into()));
    }

    let p0_units = u32::from_le_bytes(ncsd[0x120..0x124].try_into().unwrap()) as u64;
    let p0_size_units = u32::from_le_bytes(ncsd[0x124..0x128].try_into().unwrap()) as u64;
    if p0_size_units == 0 {
        return Err(RomOpenError::Invalid("empty NCSD partition 0".into()));
    }
    let p0_off = p0_units.saturating_mul(MEDIA_UNIT_SIZE);

    f.seek(SeekFrom::Start(p0_off))
        .map_err(|e| RomOpenError::Invalid(e.to_string()))?;
    let mut ncch = [0u8; 0x200];
    f.read_exact(&mut ncch)
        .map_err(|_| RomOpenError::Invalid("truncated NCCH header".into()))?;
    if &ncch[0x100..0x104] != b"NCCH" {
        return Err(RomOpenError::Invalid("missing NCCH magic".into()));
    }

    let product_code = String::from_utf8_lossy(
        ncch[0x150..0x160]
            .split(|&b| b == 0)
            .next()
            .unwrap_or(&[]),
    )
    .into_owned();
    let no_crypto = (ncch[0x18F] & 0x04) != 0;
    if !no_crypto {
        return Err(RomOpenError::Encrypted(product_code));
    }

    let romfs_rel_units = u32::from_le_bytes(ncch[0x1B0..0x1B4].try_into().unwrap()) as u64;
    let romfs_sz_units = u32::from_le_bytes(ncch[0x1B4..0x1B8].try_into().unwrap()) as u64;
    if romfs_sz_units == 0 {
        return Err(RomOpenError::Invalid("NCCH partition 0 has no RomFS".into()));
    }
    let romfs_off = p0_off.saturating_add(romfs_rel_units.saturating_mul(MEDIA_UNIT_SIZE));

    f.seek(SeekFrom::Start(romfs_off))
        .map_err(|e| RomOpenError::Invalid(e.to_string()))?;
    let mut ivfc = [0u8; 0x60];
    f.read_exact(&mut ivfc)
        .map_err(|_| RomOpenError::Invalid("truncated IVFC header".into()))?;
    if &ivfc[0..4] != b"IVFC" {
        return Err(RomOpenError::Invalid("missing IVFC RomFS magic".into()));
    }
    let master_hash_sz = u32::from_le_bytes(ivfc[8..12].try_into().unwrap()) as u64;
    let l3_blk_log = u32::from_le_bytes(ivfc[0x4C..0x50].try_into().unwrap()).min(20);
    let blk_sz = 1u64 << l3_blk_log;
    let aligned_l3 = (0x60u64.saturating_add(master_hash_sz) + blk_sz - 1) & !(blk_sz - 1);

    for rel in [0x1000u64, aligned_l3] {
        let l3_base = romfs_off.saturating_add(rel);
        if f.seek(SeekFrom::Start(l3_base)).is_err() {
            continue;
        }
        let mut rh = [0u8; 0x28];
        if f.read_exact(&mut rh).is_err() {
            continue;
        }
        let hlen = u32::from_le_bytes(rh[0..4].try_into().unwrap());
        if hlen == 0x28 {
            return Ok(RomFsHeaderInfo {
                product_code,
                l3_base,
                dir_meta_off: u32::from_le_bytes(rh[12..16].try_into().unwrap()),
                dir_meta_len: u32::from_le_bytes(rh[16..20].try_into().unwrap()),
                file_meta_off: u32::from_le_bytes(rh[28..32].try_into().unwrap()),
                file_meta_len: u32::from_le_bytes(rh[32..36].try_into().unwrap()),
                data_off: u32::from_le_bytes(rh[36..40].try_into().unwrap()),
            });
        }
    }

    Err(RomOpenError::Invalid(
        "could not locate valid RomFS Level 3 header".into(),
    ))
}

fn read_romfs_entries<R: Read + Seek>(
    f: &mut R,
    hdr: &RomFsHeaderInfo,
) -> Result<Vec<RomFsEntry>, String> {
    if (hdr.dir_meta_len as usize) > MAX_ROMFS_META_BYTES
        || (hdr.file_meta_len as usize) > MAX_ROMFS_META_BYTES
    {
        return Err("RomFS metadata tables exceed safety limit".into());
    }

    let mut dm = vec![0u8; hdr.dir_meta_len as usize];
    f.seek(SeekFrom::Start(
        hdr.l3_base.saturating_add(hdr.dir_meta_off as u64),
    ))
    .map_err(|e| e.to_string())?;
    f.read_exact(&mut dm).map_err(|e| e.to_string())?;

    let mut fm = vec![0u8; hdr.file_meta_len as usize];
    f.seek(SeekFrom::Start(
        hdr.l3_base.saturating_add(hdr.file_meta_off as u64),
    ))
    .map_err(|e| e.to_string())?;
    f.read_exact(&mut fm).map_err(|e| e.to_string())?;

    let data_base = hdr.l3_base.saturating_add(hdr.data_off as u64);
    let mut entries = Vec::new();
    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut stack: Vec<(u32, String)> = vec![(0, String::new())];

    while let Some((doff, prefix)) = stack.pop() {
        let d = doff as usize;
        if d + 24 > dm.len() || !visited_dirs.insert(doff) {
            continue;
        }
        let child_dir = u32::from_le_bytes(dm[d + 8..d + 12].try_into().unwrap());
        let child_file = u32::from_le_bytes(dm[d + 12..d + 16].try_into().unwrap());
        let nlen = u32::from_le_bytes(dm[d + 20..d + 24].try_into().unwrap()) as usize;
        let name = if nlen > 0 && d + 24 + nlen <= dm.len() {
            encoding_rs::UTF_16LE
                .decode(&dm[d + 24..d + 24 + nlen])
                .0
                .into_owned()
        } else {
            String::new()
        };
        let cur_path = if name.is_empty() {
            prefix
        } else {
            format!("{prefix}/{name}")
        };

        let mut fo = child_file;
        let mut guard = 0usize;
        while fo != u32::MAX && guard < 100_000 {
            guard += 1;
            let fi = fo as usize;
            if fi + 32 > fm.len() {
                break;
            }
            let fsib = u32::from_le_bytes(fm[fi + 4..fi + 8].try_into().unwrap());
            let fdoff = u64::from_le_bytes(fm[fi + 8..fi + 16].try_into().unwrap());
            let fdsz = u64::from_le_bytes(fm[fi + 16..fi + 24].try_into().unwrap());
            let fnlen = u32::from_le_bytes(fm[fi + 28..fi + 32].try_into().unwrap()) as usize;
            let fname = if fnlen > 0 && fi + 32 + fnlen <= fm.len() {
                encoding_rs::UTF_16LE
                    .decode(&fm[fi + 32..fi + 32 + fnlen])
                    .0
                    .into_owned()
            } else {
                String::new()
            };
            if !fname.is_empty() {
                entries.push(RomFsEntry {
                    path: format!("{cur_path}/{fname}"),
                    abs_offset: data_base.saturating_add(fdoff),
                    size: fdsz,
                });
            }
            fo = fsib;
        }

        let mut cd = child_dir;
        let mut dguard = 0usize;
        let mut children = Vec::new();
        while cd != u32::MAX && dguard < 10_000 {
            dguard += 1;
            let ci = cd as usize;
            if ci + 8 > dm.len() {
                break;
            }
            children.push(cd);
            cd = u32::from_le_bytes(dm[ci + 4..ci + 8].try_into().unwrap());
        }
        for c in children.into_iter().rev() {
            stack.push((c, cur_path.clone()));
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn is_skipped_romfs_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/voice/")
        || lower.starts_with("/bgm/")
        || lower.starts_with("/movie/")
        || lower.starts_with("/test/")
        || lower.starts_with("/back/")
        || lower.starts_with("/pic/")
        || lower.starts_with("/cutin/")
        || lower.starts_with("/btlchr/")
        || lower.starts_with("/mapchr/")
        || lower.starts_with("/schr/")
        || lower.starts_with("/card/")
        || lower.starts_with("/shader/")
        || lower.starts_with("/ui/")
        || lower.starts_with("/menu/")
        || lower.starts_with("/cshop/")
        || lower.starts_with("/shop/")
        || lower == "/sys_scene.bin"
        || lower.ends_with(".bcwav")
        || lower.ends_with(".moflex")
        || lower.ends_with(".bcstm")
        || lower.ends_with(".bcmdl")
        || lower.ends_with(".bclim")
}

/// Extract clean dialogue lines from an embedded `SSCR` binary script string table.
pub fn extract_sscr_dialogue_lines(data: &[u8]) -> Option<Vec<String>> {
    let spos = find_subslice(data, b"SSCR")?;
    if spos + 0x28 > data.len() {
        return None;
    }
    let str_off = u32::from_le_bytes(data[spos + 0x18..spos + 0x1C].try_into().ok()?) as usize;
    let str_end = u32::from_le_bytes(data[spos + 0x20..spos + 0x24].try_into().ok()?) as usize;
    if str_off == 0 || str_off >= str_end || spos + str_end > data.len() {
        return None;
    }

    let blob = &data[spos + str_off..spos + str_end];
    let mut out = Vec::new();
    for chunk in blob.split(|&b| b == 0) {
        if chunk.len() < 4 || chunk.len() > 2048 {
            continue;
        }
        let Ok(s) = std::str::from_utf8(chunk) else {
            continue;
        };
        let cleaned = clean_3ds_dialogue_line(s);
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    Some(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut pos = 0usize;
    while let Some(rel) = memchr::memchr(first, &haystack[pos..]) {
        let idx = pos + rel;
        if idx + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

/// Clean inline placeholders (`<player/>`, `<t0/>`, `<t1/>`) and skip debug/format strings.
pub fn clean_3ds_dialogue_line(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("****")
        || trimmed.starts_with("<<<<")
        || trimmed.contains("未定義")
        || trimmed.contains("%d")
        || trimmed.contains("%s")
        || trimmed.contains("%f")
    {
        return String::new();
    }

    let mut out = String::with_capacity(trimmed.len());
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '<' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '>') {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                if inner.ends_with('/') || inner.starts_with("color") || inner == "/color" {
                    i += rel_end + 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    let cleaned = clean_dialogue_line(&out);
    if !cleaned.is_empty() && cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}
