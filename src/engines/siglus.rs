//! Pure-Rust SiglusEngine (`Scene.pck` / `SceneCN.pck` / `scene.chs`) in-memory scanner.
//!
//! Zero external per-game key tables:
//! - Parses the `0x5C`-byte Siglus `Scene.pck` header and prefers localized packs (`SceneCN.pck`,
//!   `scene.chs`, `Scene.chs`, `SceneEN.pck`) over base `Scene.pck` without double-counting.
//! - When `extra_key_use != 0`, statically extracts the 16-byte game XOR key in RAM from unpacked
//!   `SiglusEngine*.exe` PE binaries by locating xrefs to the engine-standard 256-byte secondary
//!   table and resolving the `[ebp + stack_base + i]` byte loads from `.data`/`.rdata`.
//! - Decrypts and LZSS-decompresses scenes in RAM, then decodes each scene's UTF-16LE string table
//!   (`u16 ^ (index * 0x7087)`), filtering engine tokens and bare speaker names.

use crate::count::{clean_dialogue_line, is_cjk, is_likely_dialogue, TextCounter};
use crate::engines::EngineScanner;
use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct SiglusScanner;

const MAX_SCENE_BYTES: usize = 32 * 1024 * 1024;
const MAX_EXE_BYTES: usize = 64 * 1024 * 1024;

/// Standard SiglusEngine engine-constant 256-byte secondary XOR table (shared by all Siglus games).
pub const SIGLUS_COMMON_KEY: [u8; 256] = [
    0x70, 0xF8, 0xA6, 0xB0, 0xA1, 0xA5, 0x28, 0x4F, 0xB5, 0x2F, 0x48, 0xFA, 0xE1, 0xE9, 0x4B, 0xDE,
    0xB7, 0x4F, 0x62, 0x95, 0x8B, 0xE0, 0x03, 0x80, 0xE7, 0xCF, 0x0F, 0x6B, 0x92, 0x01, 0xEB, 0xF8,
    0xA2, 0x88, 0xCE, 0x63, 0x04, 0x38, 0xD2, 0x6D, 0x8C, 0xD2, 0x88, 0x76, 0xA7, 0x92, 0x71, 0x8F,
    0x4E, 0xB6, 0x8D, 0x01, 0x79, 0x88, 0x83, 0x0A, 0xF9, 0xE9, 0x2C, 0xDB, 0x67, 0xDB, 0x91, 0x14,
    0xD5, 0x9A, 0x4E, 0x79, 0x17, 0x23, 0x08, 0x96, 0x0E, 0x1D, 0x15, 0xF9, 0xA5, 0xA0, 0x6F, 0x58,
    0x17, 0xC8, 0xA9, 0x46, 0xDA, 0x22, 0xFF, 0xFD, 0x87, 0x12, 0x42, 0xFB, 0xA9, 0xB8, 0x67, 0x6C,
    0x91, 0x67, 0x64, 0xF9, 0xD1, 0x1E, 0xE4, 0x50, 0x64, 0x6F, 0xF2, 0x0B, 0xDE, 0x40, 0xE7, 0x47,
    0xF1, 0x03, 0xCC, 0x2A, 0xAD, 0x7F, 0x34, 0x21, 0xA0, 0x64, 0x26, 0x98, 0x6C, 0xED, 0x69, 0xF4,
    0xB5, 0x23, 0x08, 0x6E, 0x7D, 0x92, 0xF6, 0xEB, 0x93, 0xF0, 0x7A, 0x89, 0x5E, 0xF9, 0xF8, 0x7A,
    0xAF, 0xE8, 0xA9, 0x48, 0xC2, 0xAC, 0x11, 0x6B, 0x2B, 0x33, 0xA7, 0x40, 0x0D, 0xDC, 0x7D, 0xA7,
    0x5B, 0xCF, 0xC8, 0x31, 0xD1, 0x77, 0x52, 0x8D, 0x82, 0xAC, 0x41, 0xB8, 0x73, 0xA5, 0x4F, 0x26,
    0x7C, 0x0F, 0x39, 0xDA, 0x5B, 0x37, 0x4A, 0xDE, 0xA4, 0x49, 0x0B, 0x7C, 0x17, 0xA3, 0x43, 0xAE,
    0x77, 0x06, 0x64, 0x73, 0xC0, 0x43, 0xA3, 0x18, 0x5A, 0x0F, 0x9F, 0x02, 0x4C, 0x7E, 0x8B, 0x01,
    0x9F, 0x2D, 0xAE, 0x72, 0x54, 0x13, 0xFF, 0x96, 0xAE, 0x0B, 0x34, 0x58, 0xCF, 0xE3, 0x00, 0x78,
    0xBE, 0xE3, 0xF5, 0x61, 0xE4, 0x87, 0x7C, 0xFC, 0x80, 0xAF, 0xC4, 0x8D, 0x46, 0x3A, 0x5D, 0xD0,
    0x36, 0xBC, 0xE5, 0x60, 0x77, 0x68, 0x08, 0x4F, 0xBB, 0xAB, 0xE2, 0x78, 0x07, 0xE8, 0x73, 0xBF,
];

#[derive(Debug, Clone)]
pub struct ScenePckHeader {
    pub header_size: u32,
    pub scene_info_offset: u32,
    pub scene_info_count: u32,
    pub scene_data_offset: u32,
    pub scene_data_count: u32,
    pub extra_key_use: u32,
}

#[derive(Debug, Clone)]
pub struct SceneEntry {
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

impl EngineScanner for SiglusScanner {
    fn id(&self) -> &'static str {
        "siglus"
    }

    fn display_name(&self) -> &'static str {
        "SiglusEngine"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let packs = find_scene_packs(game_dir);
        if !packs.is_empty() {
            return Some(EngineConfidence::Exact);
        }
        if has_siglus_exe(game_dir) {
            return Some(EngineConfidence::High);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let packs = find_scene_packs(game_dir);
        if packs.is_empty() {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes
                .push("SiglusEngine executable detected but no valid 0x5C Scene pack found".into());
            return Ok(res);
        }

        // Try packs in priority order (localized CN/CHS > EN > base Scene.pck) without double-counting.
        let mut selected: Option<(PathBuf, ScenePckHeader, Vec<SceneEntry>, Option<[u8; 16]>)> =
            None;
        let mut last_encrypted_pack: Option<(String, u32)> = None;
        let mut runtime_attempted = false;

        for (pck_path, hdr, entries) in packs {
            let rel = pck_path
                .strip_prefix(game_dir)
                .unwrap_or(&pck_path)
                .to_string_lossy()
                .into_owned();

            if hdr.extra_key_use == 0 {
                // Verify standard 256-byte common key works on this pack
                if verify_pack_key(&pck_path, &hdr, &entries, None) {
                    notes.push(format!(
                        "Selected {rel} ({} scenes, extra_key_use=0)",
                        entries.len()
                    ));
                    selected = Some((pck_path, hdr, entries, None));
                    break;
                }
            } else {
                // Attempt static 16-byte key extraction from unpacked PE executables/DLLs in RAM
                // (falling back once to short-lived Job Object ReadProcessMemory on Windows if packed)
                if let Some((key16, source_desc)) = extract_verified_key16_from_dir(
                    game_dir,
                    &pck_path,
                    &hdr,
                    &entries,
                    &mut runtime_attempted,
                ) {
                    notes.push(format!(
                        "Selected {rel} ({} scenes, extra_key_use=1; 16-byte key recovered from {source_desc})",
                        entries.len()
                    ));
                    selected = Some((pck_path, hdr, entries, Some(key16)));
                    break;
                }
                last_encrypted_pack = Some((rel, hdr.scene_info_count));
            }
        }

        let Some((pck_path, hdr, entries, key16)) = selected else {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            if let Some((rel, cnt)) = last_encrypted_pack {
                res.notes.push(format!(
                    "{rel} ({cnt} scenes, extra_key_use=1) requires a 16-byte per-game key, but SiglusEngine executable is packed/protected (static PE key extraction unavailable)"
                ));
            } else {
                res.notes
                    .push("No decryptable SiglusEngine scene pack found".into());
            }
            return Ok(res);
        };

        let mut f = File::open(&pck_path)?;
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut files_encrypted_skipped = 0usize;

        for entry in &entries {
            if entry.size == 0 || (entry.size as usize) > MAX_SCENE_BYTES {
                continue;
            }
            if is_siglus_system_scene_name(&entry.name) {
                continue;
            }
            let abs_off = (hdr.scene_data_offset as u64).saturating_add(entry.offset as u64);
            if f.seek(SeekFrom::Start(abs_off)).is_err() {
                files_encrypted_skipped += 1;
                continue;
            }
            let mut raw = vec![0u8; entry.size as usize];
            if f.read_exact(&mut raw).is_err() {
                files_encrypted_skipped += 1;
                continue;
            }
            decrypt_scene_bytes(&mut raw, key16.as_ref());
            let Some(decompressed) = siglus_lzss_decompress(&raw) else {
                files_encrypted_skipped += 1;
                continue;
            };
            let strings = extract_ss_strings(&decompressed);
            files_scanned += 1;
            feed_siglus_strings(&strings, &mut counter);
        }

        // Some multilingual/HD SiglusEngine ports (e.g. Steam CLANNAD HD) store scene logic in
        // `Scene*.pck` while storing all actual story dialogue in `dat/text*.dbs` databases.
        if counter.total_chars_no_punct < 2_000 {
            let dbs_files = find_text_dbs_files(game_dir);
            if !dbs_files.is_empty() {
                let mut dbs_counter = TextCounter::new();
                let mut dbs_scanned = 0usize;
                for dbs_path in &dbs_files {
                    if let Ok(raw_dbs) = std::fs::read(dbs_path) {
                        if let Some(rows) = extract_siglus_dbs_dialogue_rows(&raw_dbs) {
                            if !rows.is_empty() {
                                dbs_scanned += 1;
                                for line in rows {
                                    dbs_counter.push_line(&line);
                                }
                            }
                        }
                    }
                }
                if dbs_counter.total_chars_no_punct > counter.total_chars_no_punct {
                    notes.push(format!(
                        "Detected SiglusEngine text database architecture: parsed {dbs_scanned} dat/text*.dbs files in memory"
                    ));
                    counter = dbs_counter;
                    files_scanned = dbs_scanned;
                    files_encrypted_skipped = 0;
                }
            }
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

fn has_siglus_exe(game_dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        let p = e.path();
        if !p.is_file() {
            return false;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        name.starts_with("siglusengine") && name.ends_with(".exe")
    })
}

fn scene_pack_priority(path: &Path) -> u32 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == "scene.chs"
        || name == "scenecn.pck"
        || name == "scenezh.pck"
        || name == "scene_cn.pck"
        || name == "scene_chs.pck"
        || name == "scene_zh.pck"
        || name.contains("chs")
        || name.contains("cht")
        || name.contains("cn")
        || name.contains("zh")
    {
        100
    } else if name == "sceneen.pck" || name.contains("_en") || name.ends_with("en.pck") {
        50
    } else if name == "scene.pck" {
        10
    } else {
        5
    }
}

fn find_scene_packs(game_dir: &Path) -> Vec<(PathBuf, ScenePckHeader, Vec<SceneEntry>)> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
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
        if !(name.starts_with("scene") && (name.ends_with(".pck") || name.ends_with(".chs"))) {
            continue;
        }
        if let Ok(mut f) = File::open(&p) {
            if let Ok((hdr, entries)) = read_scene_pck_index(&mut f) {
                found.push((scene_pack_priority(&p), p, hdr, entries));
            }
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    found
        .into_iter()
        .map(|(_, p, h, e)| (p, h, e))
        .collect()
}

/// Parse the `0x5C`-byte Siglus `Scene.pck` header and scene offset/size table.
pub fn read_scene_pck_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<(ScenePckHeader, Vec<SceneEntry>), ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 0x5C {
        return Err(ScanError::Parse("Siglus Scene.pck too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut raw = [0u8; 0x5C];
    reader.read_exact(&mut raw)?;

    let u32_at = |i: usize| u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
    let header_size = u32_at(0);
    if header_size != 0x5C {
        return Err(ScanError::Parse(format!(
            "unexpected Siglus header size 0x{header_size:X}"
        )));
    }
    let scene_name_idx_off = u32_at(13);
    let scene_name_idx_cnt = u32_at(14);
    let scene_name_off = u32_at(15);
    let scene_info_offset = u32_at(17);
    let scene_info_count = u32_at(18);
    let scene_data_offset = u32_at(19);
    let scene_data_count = u32_at(20);
    let extra_key_use = u32_at(21);

    if scene_info_count == 0
        || scene_info_count > 100_000
        || (scene_info_offset as u64)
            .saturating_add((scene_info_count as u64).saturating_mul(8))
            > file_len
        || (scene_data_offset as u64) > file_len
    {
        return Err(ScanError::Parse("invalid Siglus Scene.pck table bounds".into()));
    }

    // Optionally read UTF-16LE scene names when present in the header
    let mut scene_names: Vec<String> = vec![String::new(); scene_info_count as usize];
    if scene_name_idx_cnt == scene_info_count
        && (scene_name_idx_off as u64)
            .saturating_add((scene_name_idx_cnt as u64).saturating_mul(8))
            <= file_len
        && (scene_name_off as u64) < file_len
    {
        if reader
            .seek(SeekFrom::Start(scene_name_idx_off as u64))
            .is_ok()
        {
            let mut nidx = vec![0u8; (scene_name_idx_cnt as usize) * 8];
            if reader.read_exact(&mut nidx).is_ok() {
                let mut max_end = 0u64;
                let mut pairs = Vec::with_capacity(scene_name_idx_cnt as usize);
                for ch in nidx.chunks_exact(8) {
                    let co = u32::from_le_bytes(ch[0..4].try_into().unwrap()) as u64;
                    let cl = u32::from_le_bytes(ch[4..8].try_into().unwrap()) as u64;
                    let end = co.saturating_add(cl).saturating_mul(2);
                    if end > max_end {
                        max_end = end;
                    }
                    pairs.push((co as usize, cl as usize));
                }
                if max_end > 0
                    && max_end <= 16 * 1024 * 1024
                    && (scene_name_off as u64).saturating_add(max_end) <= file_len
                    && reader.seek(SeekFrom::Start(scene_name_off as u64)).is_ok()
                {
                    let mut nbuf = vec![0u8; max_end as usize];
                    if reader.read_exact(&mut nbuf).is_ok() {
                        for (i, (co, cl)) in pairs.into_iter().enumerate() {
                            let bs = co * 2;
                            let be = bs + cl * 2;
                            if cl > 0 && be <= nbuf.len() {
                                let u16s: Vec<u16> = nbuf[bs..be]
                                    .chunks_exact(2)
                                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                    .collect();
                                scene_names[i] = String::from_utf16_lossy(&u16s);
                            }
                        }
                    }
                }
            }
        }
    }

    reader.seek(SeekFrom::Start(scene_info_offset as u64))?;
    let mut tbl = vec![0u8; (scene_info_count as usize) * 8];
    reader.read_exact(&mut tbl)?;

    let mut entries = Vec::with_capacity(scene_info_count as usize);
    for (idx, chunk) in tbl.chunks_exact(8).enumerate() {
        let offset = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let size = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        if (scene_data_offset as u64)
            .saturating_add(offset as u64)
            .saturating_add(size as u64)
            <= file_len
        {
            entries.push(SceneEntry {
                name: scene_names.get(idx).cloned().unwrap_or_default(),
                offset,
                size,
            });
        }
    }

    Ok((
        ScenePckHeader {
            header_size,
            scene_info_offset,
            scene_info_count,
            scene_data_offset,
            scene_data_count,
            extra_key_use,
        },
        entries,
    ))
}

/// XOR-decrypt a single Siglus scene payload in place using optional 16-byte game key
/// and the engine-standard 256-byte secondary table.
pub fn decrypt_scene_bytes(buf: &mut [u8], key16: Option<&[u8; 16]>) {
    if let Some(k16) = key16 {
        for (i, b) in buf.iter_mut().enumerate() {
            *b ^= k16[i & 15] ^ SIGLUS_COMMON_KEY[i & 0xFF];
        }
    } else {
        for (i, b) in buf.iter_mut().enumerate() {
            *b ^= SIGLUS_COMMON_KEY[i & 0xFF];
        }
    }
}

/// Decompress a SiglusEngine LZSS stream (`[comp_size: u32, uncomp_size: u32, ...]`) in RAM.
pub fn siglus_lzss_decompress(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 8 {
        return None;
    }
    let comp_size = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let uncomp_size = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    if comp_size != data.len() || uncomp_size == 0 || uncomp_size > MAX_SCENE_BYTES {
        return None;
    }

    let mut out = Vec::with_capacity(uncomp_size);
    let mut si = 8usize;
    while out.len() < uncomp_size && si < data.len() {
        let flags = data[si];
        si += 1;
        for bit in 0..8 {
            if out.len() >= uncomp_size || si >= data.len() {
                break;
            }
            if ((flags >> bit) & 1) != 0 {
                out.push(data[si]);
                si += 1;
            } else {
                if si + 1 >= data.len() {
                    return None;
                }
                let v = u16::from_le_bytes([data[si], data[si + 1]]) as usize;
                si += 2;
                let len = (v & 0x0F) + 2;
                let dist = v >> 4;
                if dist == 0 || dist > out.len() {
                    return None;
                }
                for _ in 0..len {
                    if out.len() >= uncomp_size {
                        break;
                    }
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
        }
    }
    if out.len() == uncomp_size {
        Some(out)
    } else {
        None
    }
}

/// Extract decoded UTF-16LE strings from a decompressed Siglus `.ss` scene bytecode buffer.
pub fn extract_ss_strings(ss: &[u8]) -> Vec<String> {
    if ss.len() < 0x30 {
        return Vec::new();
    }
    let u32_at = |i: usize| u32::from_le_bytes(ss[i * 4..i * 4 + 4].try_into().unwrap());
    let hdr_size = u32_at(0) as usize;
    if !(0x40..=0x200).contains(&hdr_size) || hdr_size > ss.len() {
        return Vec::new();
    }
    let str_idx_off = u32_at(3) as usize;
    let str_idx_cnt = u32_at(4) as usize;
    let str_data_off = u32_at(5) as usize;

    if str_idx_cnt == 0
        || str_idx_cnt > 500_000
        || str_idx_off.saturating_add(str_idx_cnt.saturating_mul(8)) > ss.len()
        || str_data_off >= ss.len()
    {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(str_idx_cnt.min(4096));
    let mut u16_buf = Vec::new();
    for i in 0..str_idx_cnt {
        let pos = str_idx_off + i * 8;
        let char_off = u32::from_le_bytes(ss[pos..pos + 4].try_into().unwrap()) as usize;
        let char_len = u32::from_le_bytes(ss[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if char_len == 0 || char_len > 32_768 {
            continue;
        }
        let byte_start = str_data_off.saturating_add(char_off.saturating_mul(2));
        let byte_end = byte_start.saturating_add(char_len.saturating_mul(2));
        if byte_end > ss.len() {
            continue;
        }
        let xor_key = (i as u16).wrapping_mul(0x7087);
        u16_buf.clear();
        u16_buf.reserve(char_len);
        for chunk in ss[byte_start..byte_end].chunks_exact(2) {
            let code = u16::from_le_bytes([chunk[0], chunk[1]]) ^ xor_key;
            u16_buf.push(code);
        }
        let s = String::from_utf16_lossy(&u16_buf);
        out.push(s);
    }
    out
}

fn verify_pack_key(
    pck_path: &Path,
    hdr: &ScenePckHeader,
    entries: &[SceneEntry],
    key16: Option<&[u8; 16]>,
) -> bool {
    let Ok(mut f) = File::open(pck_path) else {
        return false;
    };
    let mut tested = 0usize;
    for e in entries {
        if e.size < 16 || (e.size as usize) > MAX_SCENE_BYTES {
            continue;
        }
        let abs_off = (hdr.scene_data_offset as u64).saturating_add(e.offset as u64);
        if f.seek(SeekFrom::Start(abs_off)).is_err() {
            return false;
        }
        let mut raw = vec![0u8; e.size as usize];
        if f.read_exact(&mut raw).is_err() {
            return false;
        }
        decrypt_scene_bytes(&mut raw, key16);
        let Some(ss) = siglus_lzss_decompress(&raw) else {
            return false;
        };
        if ss.len() < 0x40 {
            return false;
        }
        let hdr_sz = u32::from_le_bytes(ss[0..4].try_into().unwrap());
        if !(0x40..=0x200).contains(&hdr_sz) {
            return false;
        }
        tested += 1;
        if tested >= 2 {
            return true;
        }
    }
    tested > 0
}

fn extract_verified_key16_from_dir(
    game_dir: &Path,
    pck_path: &Path,
    hdr: &ScenePckHeader,
    entries: &[SceneEntry],
    runtime_attempted: &mut bool,
) -> Option<([u8; 16], String)> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return None;
    };
    let mut candidates: Vec<(u8, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let meta_len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if meta_len < 0x200 || meta_len > MAX_EXE_BYTES as u64 {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.starts_with("siglusengine") && name.ends_with(".exe") {
            let prio = if name.contains("chs") || name.contains("cn") {
                0
            } else {
                1
            };
            candidates.push((prio, p));
        } else if name.ends_with(".exe") || name.ends_with(".dll") {
            candidates.push((2, p));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    // 1. Static PE scan first (fast, zero process creation)
    let mut runtime_exes: Vec<(u8, PathBuf)> = Vec::new();
    let siglus_exe_u16: Vec<u8> = "SiglusEngine.exe"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    for (prio, exe_path) in &candidates {
        let Ok(pe_bytes) = std::fs::read(exe_path) else {
            continue;
        };
        for key16 in extract_siglus_key16_candidates_from_pe(&pe_bytes) {
            if verify_pack_key(pck_path, hdr, entries, Some(&key16)) {
                let name = exe_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("SiglusEngine.exe")
                    .to_owned();
                return Some((key16, format!("{name} (static PE)")));
            }
        }
        // Track candidate executables for runtime unpacking fallback:
        // - Patch launchers that spawn `SiglusEngine.exe` (contain `"SiglusEngine.exe"` in UTF-16LE/ASCII,
        //   excluding config/counter/uninstall helpers) get priority 0.
        // - Packed `SiglusEngine*.exe` itself gets priority 1.
        let lower_name = exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if lower_name.ends_with(".exe") {
            if *prio <= 1 {
                runtime_exes.push((1, exe_path.clone()));
            } else if !lower_name.contains("config")
                && !lower_name.contains("counter")
                && !lower_name.contains("uninst")
                && !lower_name.contains("tracelog")
                && !lower_name.contains("配置")
                && (find_subslice(&pe_bytes, &siglus_exe_u16).is_some()
                    || find_subslice(&pe_bytes, b"SiglusEngine.exe").is_some())
            {
                runtime_exes.push((0, exe_path.clone()));
            }
        }
    }

    // 2. Fallback for packed `SiglusEngine*.exe`: spawn in a kill-on-close Job Object with a neutral
    // temp working directory, poll ReadProcessMemory across all Job processes until SIGLUS_COMMON_KEY
    // unpacks in RAM, recover the 16-byte key via the same xref analyzer, and immediately terminate.
    #[cfg(windows)]
    if !*runtime_attempted {
        *runtime_attempted = true;
        runtime_exes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, exe_path) in &runtime_exes {
            if let Some(key16) =
                extract_siglus_key16_via_runtime_memory(exe_path, pck_path, hdr, entries)
            {
                let name = exe_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("SiglusEngine.exe")
                    .to_owned();
                return Some((key16, format!("{name} (runtime ReadProcessMemory)")));
            }
        }
    }

    None
}

#[derive(Debug, Clone, Copy)]
struct PeSection {
    va: u32,
    raw_off: u32,
    raw_size: u32,
}

fn parse_pe32_sections(pe: &[u8]) -> Option<(u32, Vec<PeSection>)> {
    if pe.len() < 0x100 || &pe[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(pe[0x3C..0x40].try_into().ok()?) as usize;
    if pe_off + 0x58 > pe.len() || &pe[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = u16::from_le_bytes(pe[pe_off + 6..pe_off + 8].try_into().ok()?) as usize;
    let opt_sz = u16::from_le_bytes(pe[pe_off + 20..pe_off + 22].try_into().ok()?) as usize;
    let opt_magic = u16::from_le_bytes(pe[pe_off + 24..pe_off + 26].try_into().ok()?);
    if opt_magic != 0x010B || opt_sz < 0x20 {
        return None;
    }
    let img_base = u32::from_le_bytes(pe[pe_off + 24 + 28..pe_off + 24 + 32].try_into().ok()?);
    let sec_off = pe_off + 24 + opt_sz;
    if sec_off + num_sec * 40 > pe.len() {
        return None;
    }
    let mut secs = Vec::with_capacity(num_sec);
    for i in 0..num_sec {
        let so = sec_off + i * 40;
        let va = u32::from_le_bytes(pe[so + 12..so + 16].try_into().ok()?);
        let raw_size = u32::from_le_bytes(pe[so + 16..so + 20].try_into().ok()?);
        let raw_off = u32::from_le_bytes(pe[so + 20..so + 24].try_into().ok()?);
        secs.push(PeSection {
            va,
            raw_off,
            raw_size,
        });
    }
    Some((img_base, secs))
}

fn read_byte_at_va(regions: &[(u32, &[u8])], va: u32) -> Option<u8> {
    for &(base, data) in regions {
        if let Some(delta) = va.checked_sub(base) {
            if (delta as usize) < data.len() {
                return Some(data[delta as usize]);
            }
        }
    }
    None
}

/// Statically extract candidate 16-byte SiglusEngine game keys from an unpacked PE32 binary in RAM.
///
/// Maps PE32 sections to virtual-address regions and delegates to [`extract_siglus_key16_from_regions`].
pub fn extract_siglus_key16_candidates_from_pe(pe: &[u8]) -> Vec<[u8; 16]> {
    let Some((img_base, secs)) = parse_pe32_sections(pe) else {
        return Vec::new();
    };
    let mut regions: Vec<(u32, &[u8])> = Vec::with_capacity(secs.len());
    for s in secs {
        let start = s.raw_off as usize;
        let end = start.saturating_add(s.raw_size as usize).min(pe.len());
        if start < end {
            if let Some(base_va) = img_base.checked_add(s.va) {
                regions.push((base_va, &pe[start..end]));
            }
        }
    }
    extract_siglus_key16_from_regions(&regions)
}

/// Extract candidate 16-byte SiglusEngine game keys from a slice of `(base_va, bytes)` memory regions.
///
/// Works identically for static PE sections and live unpacked virtual-memory snapshots read via
/// `ReadProcessMemory`: locates `SIGLUS_COMMON_KEY`, finds xrefs to its VA in code regions,
/// recovers the stack frame base from `mov al, [ebp + ecx + base]`, and traces all byte/dword
/// loads populating `[ebp + base .. ebp + base + 15]`.
pub fn extract_siglus_key16_from_regions(regions: &[(u32, &[u8])]) -> Vec<[u8; 16]> {
    let needle = &SIGLUS_COMMON_KEY[..32];
    let mut key256_vas: Vec<u32> = Vec::new();
    for &(base_va, data) in regions {
        let mut search_from = 0usize;
        while let Some(rel) = find_subslice(&data[search_from..], needle) {
            let abs = search_from + rel;
            if abs + 256 <= data.len() && data[abs..abs + 256] == SIGLUS_COMMON_KEY {
                if let Some(kva) = base_va.checked_add(abs as u32) {
                    if !key256_vas.contains(&kva) {
                        key256_vas.push(kva);
                    }
                }
            }
            search_from = abs + 1;
        }
    }

    let mut out = Vec::new();
    for kva in key256_vas {
        let kva_bytes = kva.to_le_bytes();
        for &(_code_va, code) in regions {
            let mut xf = 0usize;
            while let Some(rel) = find_subslice(&code[xf..], &kva_bytes) {
                let p = xf + rel;
                xf = p + 1;

                // Find stack base disp8 from `8A 44 0D <disp8>` (`mov al, [ebp + ecx + disp8]`)
                let loop_start = p.saturating_sub(0x70);
                let loop_end = p.saturating_sub(4);
                let mut stack_base: Option<i8> = None;
                for off in loop_start..loop_end {
                    if off + 4 <= code.len()
                        && code[off] == 0x8A
                        && code[off + 1] == 0x44
                        && code[off + 2] == 0x0D
                    {
                        stack_base = Some(code[off + 3] as i8);
                        break;
                    }
                }
                let Some(base) = stack_base else {
                    continue;
                };

                let scan_start = p.saturating_sub(0x380);
                let scan_end = p.saturating_sub(0x28);
                let mut key: [Option<u8>; 16] = [None; 16];

                let mut i = scan_start;
                while i + 8 < scan_end {
                    if code[i] == 0xA0 {
                        let va = u32::from_le_bytes(code[i + 1..i + 5].try_into().unwrap());
                        if let Some(val) = read_byte_at_va(regions, va) {
                            let look_end = (i + 24).min(scan_end);
                            for j in (i + 5)..look_end.saturating_sub(2) {
                                if code[j] == 0xA0 {
                                    break;
                                }
                                if code[j] == 0x88 && code[j + 1] == 0x45 {
                                    let disp = code[j + 2] as i8;
                                    let idx = (disp as i32) - (base as i32);
                                    if (0..16).contains(&idx) {
                                        key[idx as usize] = Some(val);
                                        break;
                                    }
                                }
                            }
                        }
                    } else if code[i] == 0x8A && (code[i + 1] & 0xC7) == 0x05 {
                        // `mov reg8, [VA]` -> `mov [ebp + disp8], reg8`
                        let reg = (code[i + 1] >> 3) & 7;
                        let va = u32::from_le_bytes(code[i + 2..i + 6].try_into().unwrap());
                        if let Some(val) = read_byte_at_va(regions, va) {
                            let expected_modrm = 0x45 | (reg << 3);
                            let look_end = (i + 24).min(scan_end);
                            for j in (i + 6)..look_end.saturating_sub(2) {
                                if code[j] == 0x88 && code[j + 1] == expected_modrm {
                                    let disp = code[j + 2] as i8;
                                    let idx = (disp as i32) - (base as i32);
                                    if (0..16).contains(&idx) {
                                        key[idx as usize] = Some(val);
                                        break;
                                    }
                                }
                            }
                        }
                    } else if code[i] == 0xC6 && code[i + 1] == 0x45 {
                        // Immediate byte store: `mov byte ptr [ebp + disp8], imm8`
                        let disp = code[i + 2] as i8;
                        let idx = (disp as i32) - (base as i32);
                        if (0..16).contains(&idx) && key[idx as usize].is_none() {
                            key[idx as usize] = Some(code[i + 3]);
                        }
                    } else if code[i] == 0xC7 && code[i + 1] == 0x45 && i + 7 <= scan_end {
                        // Immediate dword store: `mov dword ptr [ebp + disp8], imm32`
                        let disp = code[i + 2] as i8;
                        let idx = (disp as i32) - (base as i32);
                        if (0..=12).contains(&idx) {
                            for k in 0..4usize {
                                if key[idx as usize + k].is_none() {
                                    key[idx as usize + k] = Some(code[i + 3 + k]);
                                }
                            }
                        }
                    }
                    i += 1;
                }

                if key.iter().all(Option::is_some) {
                    let mut arr = [0u8; 16];
                    for (k, slot) in key.iter().enumerate() {
                        arr[k] = slot.unwrap();
                    }
                    if !out.contains(&arr) {
                        out.push(arr);
                    }
                }
            }
        }
    }

    out
}

#[cfg(windows)]
fn extract_siglus_key16_via_runtime_memory(
    exe_path: &Path,
    pck_path: &Path,
    hdr: &ScenePckHeader,
    entries: &[SceneEntry],
) -> Option<[u8; 16]> {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
        PAGE_READWRITE, PAGE_WRITECOPY,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, OpenProcess, ResumeThread, CREATE_SUSPENDED, PROCESS_INFORMATION,
        PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, STARTF_USESHOWWINDOW, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct JobGuard(HANDLE);
    impl Drop for JobGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    TerminateJobObject(self.0, 0);
                    CloseHandle(self.0);
                }
            }
        }
    }

    #[repr(C)]
    struct JobPidBuf {
        hdr: JOBOBJECT_BASIC_PROCESS_ID_LIST,
        extra: [usize; 31],
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = s.encode_utf16().collect();
        v.push(0);
        v
    }

    fn is_readable_protect(protect: u32) -> bool {
        if (protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0 {
            return false;
        }
        let base = protect & 0xFF;
        matches!(
            base,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        )
    }

    /// Snapshot readable committed memory in the 32-bit PE image range `[0x0040_0000 .. 0x0180_0000]`
    /// in 2 MB chunks (handles packed images whose `.rdata`/`.data` span large contiguous regions).
    fn read_siglus_image_window(h_proc: HANDLE) -> Vec<(u32, Vec<u8>)> {
        let mut regions = Vec::new();
        let mut addr: usize = 0x0040_0000;
        let max_addr: usize = 0x0180_0000;
        let chunk_cap: usize = 2 * 1024 * 1024;

        while addr < max_addr {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
            let queried = unsafe {
                VirtualQueryEx(
                    h_proc,
                    addr as *const c_void,
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if queried == 0 || mbi.RegionSize == 0 {
                break;
            }
            let base = mbi.BaseAddress as usize;
            let end = base.saturating_add(mbi.RegionSize).min(max_addr);
            addr = end;

            if mbi.State != MEM_COMMIT || !is_readable_protect(mbi.Protect) {
                continue;
            }

            let mut cur = base;
            while cur < end {
                let csz = (end - cur).min(chunk_cap);
                let mut buf = vec![0u8; csz];
                let mut bytes_read: usize = 0;
                let ok = unsafe {
                    ReadProcessMemory(
                        h_proc,
                        cur as *const c_void,
                        buf.as_mut_ptr() as *mut c_void,
                        csz,
                        &mut bytes_read,
                    )
                };
                if ok != 0 && bytes_read > 0 {
                    buf.truncate(bytes_read);
                    regions.push((cur as u32, buf));
                }
                cur = cur.saturating_add(csz);
            }
        }
        regions
    }

    fn query_job_pids(h_job: HANDLE) -> Vec<u32> {
        let mut buf: JobPidBuf = unsafe { core::mem::zeroed() };
        let mut ret_len = 0u32;
        let ok = unsafe {
            QueryInformationJobObject(
                h_job,
                JobObjectBasicProcessIdList,
                &mut buf as *mut _ as *mut c_void,
                size_of::<JobPidBuf>() as u32,
                &mut ret_len,
            )
        };
        if ok == 0 {
            return Vec::new();
        }
        let count = (buf.hdr.NumberOfProcessIdsInList as usize).min(32);
        let mut pids = Vec::with_capacity(count);
        let ptr = buf.hdr.ProcessIdList.as_ptr();
        for i in 0..count {
            let pid = unsafe { *ptr.add(i) } as u32;
            if pid != 0 {
                pids.push(pid);
            }
        }
        pids
    }

    // Create a Job Object that guarantees termination of the spawned process and all children
    let h_job_raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if h_job_raw.is_null() {
        return None;
    }
    let job = JobGuard(h_job_raw);
    let mut jeli: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { core::mem::zeroed() };
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let set_ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &jeli as *const _ as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if set_ok == 0 {
        return None;
    }

    // Use a neutral temp working directory so no save/config files can ever be written into the game directory
    let exe_str = exe_path.to_string_lossy();
    let app_w = to_wide_nul(&exe_str);
    let mut cmd_w = to_wide_nul(&format!("\"{exe_str}\""));
    let neutral_cwd = std::env::temp_dir();
    let dir_w = to_wide_nul(&neutral_cwd.to_string_lossy());

    let mut si: STARTUPINFOW = unsafe { core::mem::zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE as u16;

    let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
    let created = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED,
            ptr::null(),
            dir_w.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if created == 0 {
        return None;
    }
    let h_proc = HandleGuard(pi.hProcess);
    let h_thread = HandleGuard(pi.hThread);

    if unsafe { AssignProcessToJobObject(job.0, h_proc.0) } == 0 {
        return None;
    }

    unsafe {
        ResumeThread(h_thread.0);
    }

    let deadline = Instant::now() + Duration::from_millis(1500);
    let needle = &SIGLUS_COMMON_KEY[..32];

    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(35));

        let pids = query_job_pids(job.0);
        if pids.is_empty() {
            break;
        }

        // Check child processes first (if a launcher spawned `SiglusEngine.exe`), then root process
        let mut ordered_pids: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|&pid| pid != pi.dwProcessId)
            .collect();
        if pids.contains(&pi.dwProcessId) {
            ordered_pids.push(pi.dwProcessId);
        }

        for pid in ordered_pids {
            let hp_raw = if pid == pi.dwProcessId {
                h_proc.0
            } else {
                unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) }
            };
            if hp_raw.is_null() {
                continue;
            }
            let _child_guard = if pid != pi.dwProcessId {
                Some(HandleGuard(hp_raw))
            } else {
                None
            };

            let owned_regions = read_siglus_image_window(hp_raw);
            let has_common_key = owned_regions
                .iter()
                .any(|(_, buf)| find_subslice(buf, needle).is_some());

            if has_common_key {
                let region_refs: Vec<(u32, &[u8])> = owned_regions
                    .iter()
                    .map(|(base, buf)| (*base, buf.as_slice()))
                    .collect();
                for key16 in extract_siglus_key16_from_regions(&region_refs) {
                    if verify_pack_key(pck_path, hdr, entries, Some(&key16)) {
                        // `job` drops here -> TerminateJobObject + CloseHandle immediately
                        return Some(key16);
                    }
                }
            }
        }
    }

    // `job` drops here -> TerminateJobObject + CloseHandle immediately
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut start = 0usize;
    while start + needle.len() <= haystack.len() {
        let rel = memchr::memchr(first, &haystack[start..=haystack.len() - needle.len()])?;
        let pos = start + rel;
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn feed_siglus_strings(strings: &[String], counter: &mut TextCounter) {
    let cleaned_all: Vec<String> = strings.iter().map(|s| clean_siglus_string(s)).collect();

    for (idx, line) in cleaned_all.iter().enumerate() {
        if line.is_empty() {
            continue;
        }
        // Skip bare speaker names immediately preceding a quoted dialogue line
        if is_bare_speaker_token(line)
            && cleaned_all
                .get(idx + 1)
                .is_some_and(|next| starts_with_dialogue_quote(next))
        {
            continue;
        }
        // Skip short unpunctuated isolated labels (character names, scene tags, menu labels)
        if is_bare_speaker_token(line) && line.chars().count() <= 5 {
            continue;
        }
        counter.push_line(line);
    }
}

fn clean_siglus_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Reject obvious Siglus internal macros, script labels, paths, system IDs, and debug prompts
    if trimmed.starts_with('_')
        || trimmed.starts_with("../")
        || trimmed.starts_with("..\\")
        || trimmed.starts_with('$')
        || trimmed.starts_with('#')
        || trimmed.contains("≪デバッグ用≫")
        || trimmed.contains("<<デバッグ用>>")
        || trimmed.contains("【デバッグ用】")
        || trimmed.contains("[デバッグ用]")
        || trimmed.contains("≪デバッグ")
        || trimmed.contains("<<デバッグ")
        || trimmed.contains("システムコマンド等が禁止")
        || trimmed.contains("システムコマンド等の禁止")
        || (trimmed.starts_with('■') && trimmed.contains("ID:"))
    {
        return String::new();
    }

    // Strip Siglus inline ruby `{base:ruby}` -> `base` if present
    let stripped = strip_siglus_ruby(trimmed);
    let cleaned = clean_dialogue_line(&stripped);
    if cleaned.is_empty() {
        return String::new();
    }
    // Require CJK or valid multi-word English sentence (skipping 2-word engine tokens like `KFX resync`)
    if cleaned.chars().any(is_cjk) {
        if is_likely_dialogue(&cleaned) {
            cleaned
        } else {
            String::new()
        }
    } else if (cleaned.split_whitespace().count() >= 4
        || cleaned.ends_with('.')
        || cleaned.ends_with('!')
        || cleaned.ends_with('?')
        || cleaned.ends_with('"'))
        && is_likely_dialogue(&cleaned)
    {
        cleaned
    } else {
        String::new()
    }
}

fn is_siglus_system_scene_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with('_')
        || lower.starts_with("sys_")
        || lower.starts_with("sysny_")
        || lower.starts_with("system")
        || lower.starts_with("macro")
        || lower == "ed_common"
        || lower.contains("debug")
        || lower.contains("sample")
        || name.contains("サンプル")
        || name.contains("デバッグ")
        || name.contains("シナリオフロー")
    {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("sys") {
        if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn strip_siglus_ruby(s: &str) -> String {
    if !s.contains('{') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '{' {
            if let Some(close_rel) = chars[i + 1..].iter().position(|&c| c == '}') {
                let inner: String = chars[i + 1..i + 1 + close_rel].iter().collect();
                if let Some((base, _ruby)) = inner.split_once(':').or_else(|| inner.split_once('：'))
                {
                    out.push_str(base);
                } else {
                    out.push_str(&inner);
                }
                i += close_rel + 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn starts_with_dialogue_quote(s: &str) -> bool {
    let t = s.trim_start();
    t.starts_with('「')
        || t.starts_with('『')
        || t.starts_with('（')
        || t.starts_with('“')
        || t.starts_with('"')
}

fn is_bare_speaker_token(s: &str) -> bool {
    let cnt = s.chars().count();
    cnt <= 10
        && !s.chars().any(|c| {
            matches!(
                c,
                '。' | '、' | '，' | '！' | '？' | '…' | '「' | '」' | '『' | '』' | '（' | '）'
                    | '“' | '”' | '―' | '—' | '!' | '?' | '.' | ','
            )
        })
}

// ---------------------------------------------------------------------------
// SiglusEngine `.dbs` text database support (e.g. Steam CLANNAD HD `dat/text*.dbs`)
// ---------------------------------------------------------------------------

/// Standard SiglusEngine engine-constant 5x5 tile mask used for `.dbs` map decryption.
const SIGLUS_DBS_MAP: [u8; 25] = [
    0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0x00, 0xFF,
    0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
];
const SIGLUS_DBS_XOR_PACK: u32 = 0x89F4_622D;
const SIGLUS_DBS_XOR_HI: u32 = 0x7190_C70E;
const SIGLUS_DBS_XOR_LO: u32 = 0x499B_F135;

fn find_text_dbs_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for sub in ["dat", "DAT", ""] {
        let dir = if sub.is_empty() {
            game_dir.to_path_buf()
        } else {
            game_dir.join(sub)
        };
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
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
            if name.starts_with("text") && name.ends_with(".dbs") {
                out.push(p);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out.sort();
    out
}

/// Decrypt and parse a SiglusEngine `.dbs` text database strictly in RAM, returning cleaned
/// dialogue lines (pairing side-by-side JP+CN columns into `cn\njp` so `TextCounter` tracks
/// both scripts without double-counting).
pub fn extract_siglus_dbs_dialogue_rows(raw: &[u8]) -> Option<Vec<String>> {
    if raw.len() < 16 || raw.len() > MAX_SCENE_BYTES {
        return None;
    }
    let mode = u32::from_le_bytes(raw[0..4].try_into().ok()?);
    if mode > 1 {
        return None;
    }

    let k0 = SIGLUS_DBS_XOR_PACK.to_le_bytes();
    let mut dec = vec![0u8; raw.len() - 4];
    for (i, b) in dec.iter_mut().enumerate() {
        *b = raw[4 + i] ^ k0[i & 3];
    }

    let mut uncomp = siglus_lzss_decompress(&dec)?;
    if uncomp.len() < 28 {
        return None;
    }

    // Apply standard 5x5 SiglusEngine `.dbs` tile XOR (16 dwords = 64 bytes per tile row)
    let num_rows = uncomp.len() / 64;
    for r in 0..num_rows {
        let ry = r % 5;
        for c in 0..16 {
            let rx = c % 5;
            let off = (r * 16 + c) * 4;
            let mask = if SIGLUS_DBS_MAP[ry * 5 + rx] >= 0x80 {
                SIGLUS_DBS_XOR_HI
            } else {
                SIGLUS_DBS_XOR_LO
            };
            let v = u32::from_le_bytes(uncomp[off..off + 4].try_into().ok()?) ^ mask;
            uncomp[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    let row_cnt = u32::from_le_bytes(uncomp[4..8].try_into().ok()?) as usize;
    let col_cnt = u32::from_le_bytes(uncomp[8..12].try_into().ok()?) as usize;
    let col_hdr_off = u32::from_le_bytes(uncomp[16..20].try_into().ok()?) as usize;
    let data_off = u32::from_le_bytes(uncomp[20..24].try_into().ok()?) as usize;
    let str_off = u32::from_le_bytes(uncomp[24..28].try_into().ok()?) as usize;

    if row_cnt == 0
        || col_cnt == 0
        || col_cnt > 64
        || col_hdr_off.saturating_add(col_cnt * 8) > uncomp.len()
        || data_off.saturating_add(row_cnt.saturating_mul(col_cnt).saturating_mul(4))
            > uncomp.len()
        || str_off >= uncomp.len()
    {
        return None;
    }

    let mut col_meta: Vec<(u32, u32)> = Vec::with_capacity(col_cnt);
    for c in 0..col_cnt {
        let p = col_hdr_off + c * 8;
        let call_no = u32::from_le_bytes(uncomp[p..p + 4].try_into().ok()?);
        let dtype = u32::from_le_bytes(uncomp[p + 4..p + 8].try_into().ok()?);
        col_meta.push((call_no, dtype));
    }

    let read_dbs_str = |cell_off: usize| -> String {
        let start = str_off.saturating_add(cell_off);
        if start >= uncomp.len() {
            return String::new();
        }
        if mode == 1 {
            // UTF-16LE null-terminated
            let mut u16s = Vec::new();
            let mut p = start;
            while p + 1 < uncomp.len() {
                let code = u16::from_le_bytes([uncomp[p], uncomp[p + 1]]);
                if code == 0 {
                    break;
                }
                u16s.push(code);
                p += 2;
                if u16s.len() >= 16_384 {
                    break;
                }
            }
            String::from_utf16_lossy(&u16s)
        } else {
            // Shift-JIS / legacy null-terminated
            let end = uncomp[start..]
                .iter()
                .position(|&b| b == 0)
                .map(|rel| start + rel)
                .unwrap_or(uncomp.len());
            crate::count::decode_bytes(&uncomp[start..end], crate::count::EncodingHint::Auto)
        }
    };

    // Identify string columns (dtype == 'S' = 0x53), skipping speaker/header column (call_no == 50)
    // when dialogue columns (call_no == 0, 1, 2, ...) exist.
    let string_cols: Vec<(usize, u32)> = col_meta
        .iter()
        .enumerate()
        .filter(|(_, &(_, dt))| dt == 0x53)
        .map(|(idx, &(call_no, _))| (idx, call_no))
        .collect();
    if string_cols.is_empty() {
        return Some(Vec::new());
    }

    let dialogue_cols: Vec<usize> = {
        let non_speaker: Vec<usize> = string_cols
            .iter()
            .filter(|&&(_, call_no)| call_no != 50)
            .map(|&(idx, _)| idx)
            .collect();
        if non_speaker.is_empty() {
            string_cols.iter().map(|&(idx, _)| idx).collect()
        } else {
            non_speaker
        }
    };

    let mut out = Vec::with_capacity(row_cnt.min(16_384));
    for r in 0..row_cnt {
        let mut texts: Vec<String> = Vec::new();
        for &c in &dialogue_cols {
            let cell_pos = data_off + (r * col_cnt + c) * 4;
            let cell_off = u32::from_le_bytes(uncomp[cell_pos..cell_pos + 4].try_into().ok()?) as usize;
            let raw_s = read_dbs_str(cell_off);
            let cleaned = clean_siglus_string(&raw_s);
            if !cleaned.is_empty() && !cleaned.starts_with('☆') {
                texts.push(cleaned);
            }
        }
        if texts.is_empty() {
            continue;
        }
        if texts.len() >= 2 {
            // Pair bilingual columns (e.g. col 1 = JP, col 2 = ZH) with '\n' so TextCounter's
            // bilingual splitter records JP & CN cleanly without double-counting.
            out.push(format!("{}\n{}", texts[1], texts[0]));
        } else {
            out.push(texts.remove(0));
        }
    }

    Some(out)
}
