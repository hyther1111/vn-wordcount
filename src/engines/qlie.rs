//! Pure-Rust QLIE v3.1 (`FilePackVer3.1`) in-memory scanner.
//!
//! Zero external per-game key tables:
//! - Extracts the embedded `RESKEY` (`KeyFile ver1.0`) resource statically in RAM from the game's
//!   unpacked PE `.rsrc` section (skipping packed stubs whose `RESKEY` is zeroed).
//! - Builds the 1024-byte QLIE v3.1 code table from `RESKEY`, validates `FilePackVer3.1` archives
//!   via the `EOF - 0x440` MMX hash (`0xA35793A7` + `rotl32(3)` + `pmaddwd`), decrypts UTF-16LE
//!   entry names, decrypts `enc=1`/`enc=2` entries, and decompresses `1PC\xFF` BPE streams in RAM.
//! - Extracts clean dialogue from QLIE `.s` scenario scripts, stripping commands (`^...`, `@@...`,
//!   `％...`), `【speaker】` headers, and inline tags (`[rb,base,ruby]`, `[n]`).

use crate::count::{clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct QlieScanner;

const FILEPACK_V31_MAGIC: &[u8; 16] = b"FilePackVer3.1\0\0";
const QLIE_CHECK_STR: &[u8; 32] = b"8hr48uky,8ugi8ewra4g8d5vbf5hb5s6";
const MAX_SCRIPT_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct QlieEntry {
    pub name: String,
    pub offset: u64,
    pub comp_size: u32,
    pub uncomp_size: u32,
    pub is_compressed: u32,
    pub enc_type: u32,
    pub hash: u32,
}

impl EngineScanner for QlieScanner {
    fn id(&self) -> &'static str {
        "qlie"
    }

    fn display_name(&self) -> &'static str {
        "QLIE (FilePackVer3.1)"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let packs = find_qlie_packs(game_dir);
        if packs.is_empty() {
            return None;
        }
        Some(EngineConfidence::Exact)
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let packs = find_qlie_packs(game_dir);
        if packs.is_empty() {
            return Ok(ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::Unknown,
            ));
        }

        // Extract embedded RESKEY from an unpacked PE executable in RAM
        let reskey_opt = find_reskey_in_dir(game_dir);
        let code_table = reskey_opt
            .as_ref()
            .map(|(rk, _)| build_qlie_v31_code_table(rk));
        if let Some((_, exe_name)) = &reskey_opt {
            notes.push(format!("Extracted RESKEY from {exe_name} (.rsrc)"));
        } else {
            notes.push("No unpacked RESKEY resource found in game executables".into());
        }

        // Sort packs in ascending overlay priority so later/localized packs win on path collisions
        let mut ordered_packs: Vec<(u32, PathBuf)> = packs
            .into_iter()
            .map(|p| (pack_overlay_priority(&p), p))
            .collect();
        ordered_packs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        // Collect all `.s` script entries across all packs (deduplicated by normalized lowercase path)
        let mut winning_scripts: BTreeMap<String, (PathBuf, u32, QlieEntry)> = BTreeMap::new();
        let mut total_pack_entries = 0usize;

        for (_prio, pack_path) in &ordered_packs {
            let Ok(mut f) = File::open(pack_path) else {
                continue;
            };
            let Ok((common_key, entries)) = read_qlie_v31_index(&mut f) else {
                continue;
            };
            total_pack_entries += entries.len();
            for e in entries {
                if e.name.to_ascii_lowercase().ends_with(".s") {
                    let norm = e.name.replace('/', "\\").to_ascii_lowercase();
                    winning_scripts.insert(norm, (pack_path.clone(), common_key, e));
                }
            }
        }

        // Also check for any loose `.s` scenario scripts in `GameData\` or `scenario\` (override packs)
        let loose_scripts = find_loose_s_files(game_dir);

        // Also check Enigma Virtual Box (`EVB\0`) containers (e.g. `*_cn.exe`) for embedded
        // `FilePackVer3.1` `.pack` patch archives (e.g. `GameData/data8.pack`).
        let mut evb_scripts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for evb_path in crate::engines::evb::find_evb_containers(game_dir, 2) {
            let Ok(mut ef) = File::open(&evb_path) else {
                continue;
            };
            let Some(entries) = crate::engines::evb::read_evb_entries(&mut ef) else {
                continue;
            };
            for entry in entries {
                let fname = entry.file_name().to_ascii_lowercase();
                if !fname.ends_with(".pack") {
                    continue;
                }
                let Some(pack_bytes) = crate::engines::evb::read_evb_entry_bytes(&mut ef, &entry)
                else {
                    continue;
                };
                let mut cur = std::io::Cursor::new(pack_bytes.as_slice());
                let Ok((common_key, q_entries)) = read_qlie_v31_index(&mut cur) else {
                    continue;
                };
                let mut extracted_s = 0usize;
                for qe in q_entries {
                    if !qe.name.to_ascii_lowercase().ends_with(".s") {
                        continue;
                    }
                    if (qe.comp_size as usize) > MAX_SCRIPT_BYTES
                        || (qe.uncomp_size as usize) > MAX_SCRIPT_BYTES
                    {
                        continue;
                    }
                    if let Ok(raw) =
                        read_qlie_entry_bytes(&mut cur, &qe, common_key, code_table.as_ref())
                    {
                        let norm = qe.name.replace('/', "\\").to_ascii_lowercase();
                        evb_scripts.insert(norm, raw);
                        extracted_s += 1;
                    }
                }
                if extracted_s > 0 {
                    if let Some(evb_name) = evb_path.file_name().and_then(|s| s.to_str()) {
                        notes.push(format!(
                            "{evb_name} (EVB) -> {}: extracted {extracted_s} .s script overrides",
                            entry.file_name()
                        ));
                    }
                }
            }
        }

        // Decide whether to restrict to `scenario\` scripts when a `scenario\` hierarchy exists
        let has_scenario_dir = winning_scripts
            .keys()
            .any(|k| k.starts_with("scenario\\"))
            || loose_scripts.keys().any(|k| k.starts_with("scenario\\"))
            || evb_scripts.keys().any(|k| k.starts_with("scenario\\"));

        notes.push(format!(
            "Indexed {} FilePackVer3.1 archives ({total_pack_entries} total entries, {} .s scripts)",
            ordered_packs.len(),
            winning_scripts.len() + loose_scripts.len()
        ));

        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut counter = TextCounter::new();
        let mut base_jp_counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut files_encrypted_skipped = 0usize;
        let has_evb_overlay = !evb_scripts.is_empty();

        // First scan pack scripts (recording superseded base pack scripts into `base_jp_counter`
        // when EVB overrides them so both original JP and patched CN totals can be reported)
        for (norm_key, (pack_path, common_key, entry)) in &winning_scripts {
            let overridden_by_loose = loose_scripts.contains_key(norm_key);
            let overridden_by_evb = evb_scripts.contains_key(norm_key);
            if overridden_by_loose {
                continue;
            }
            if !is_story_script_path(norm_key, has_scenario_dir) {
                continue;
            }
            if (entry.comp_size as usize) > MAX_SCRIPT_BYTES
                || (entry.uncomp_size as usize) > MAX_SCRIPT_BYTES
            {
                continue;
            }

            if !open_files.contains_key(pack_path) {
                let Ok(f) = File::open(pack_path) else {
                    if !overridden_by_evb {
                        files_encrypted_skipped += 1;
                    }
                    continue;
                };
                open_files.insert(pack_path.clone(), f);
            }
            let Some(f) = open_files.get_mut(pack_path) else {
                continue;
            };

            let Ok(raw_bytes) = read_qlie_entry_bytes(f, entry, *common_key, code_table.as_ref())
            else {
                if !overridden_by_evb {
                    files_encrypted_skipped += 1;
                }
                continue;
            };

            let text = decode_bytes(&raw_bytes, EncodingHint::Auto);
            if overridden_by_evb {
                extract_qlie_script_dialogue(&text, &mut base_jp_counter);
            } else {
                files_scanned += 1;
                extract_qlie_script_dialogue(&text, &mut counter);
                if has_evb_overlay {
                    extract_qlie_script_dialogue(&text, &mut base_jp_counter);
                }
            }
        }

        // Scan EVB `.pack` `.s` script overrides (not overridden by loose `.s` files)
        for (norm_key, raw_bytes) in &evb_scripts {
            if loose_scripts.contains_key(norm_key) {
                continue;
            }
            if !is_story_script_path(norm_key, has_scenario_dir) {
                continue;
            }
            let text = decode_bytes(raw_bytes, EncodingHint::Auto);
            files_scanned += 1;
            extract_qlie_script_dialogue(&text, &mut counter);
        }

        // Then scan loose `.s` scripts (if any CN patch placed loose scripts on disk)
        for (norm_key, loose_path) in &loose_scripts {
            if !is_story_script_path(norm_key, has_scenario_dir) {
                continue;
            }
            if let Ok(raw_bytes) = std::fs::read(loose_path) {
                let text = decode_bytes(&raw_bytes, EncodingHint::Auto);
                files_scanned += 1;
                extract_qlie_script_dialogue(&text, &mut counter);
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

        let mut res = ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            status,
            files_scanned,
            files_encrypted_skipped,
            &counter,
            opts,
            notes,
        );
        if has_evb_overlay {
            crate::apply_base_jp_companion(&mut res, &base_jp_counter, "base .pack archives");
        }
        Ok(res)
    }
}

fn is_story_script_path(norm_lower: &str, has_scenario_dir: bool) -> bool {
    if norm_lower.starts_with("avg\\")
        || norm_lower.starts_with("system\\")
        || norm_lower == "startup.s"
        || norm_lower == "sysstartup.s"
        || norm_lower.ends_with("\\header.s")
    {
        return false;
    }
    if has_scenario_dir {
        norm_lower.starts_with("scenario\\")
    } else {
        true
    }
}

fn pack_overlay_priority(path: &Path) -> u32 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.contains("chs") || name.contains("cht") || name.contains("_cn") || name.contains("patch")
    {
        1000
    } else if let Some(rest) = name.strip_prefix("data").and_then(|s| s.strip_suffix(".pack")) {
        rest.parse::<u32>().unwrap_or(50)
    } else {
        500
    }
}

fn find_qlie_packs(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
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
        if !p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("pack"))
        {
            continue;
        }
        if is_qlie_v31_pack(p) {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn is_qlie_v31_pack(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(len) = f.seek(SeekFrom::End(0)) else {
        return false;
    };
    if len < 0x440 {
        return false;
    }
    if f.seek(SeekFrom::End(-28)).is_err() {
        return false;
    }
    let mut sig = [0u8; 16];
    f.read_exact(&mut sig).is_ok() && &sig == FILEPACK_V31_MAGIC
}

fn find_loose_s_files(game_dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    let gamedata = game_dir.join("GameData");
    let root = if gamedata.is_dir() {
        gamedata
    } else {
        game_dir.to_path_buf()
    };
    for entry in WalkDir::new(&root)
        .max_depth(3)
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
            .is_some_and(|s| s.eq_ignore_ascii_case("s"))
        {
            let rel = p
                .strip_prefix(&root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            out.insert(rel, p.to_path_buf());
        }
    }
    out
}

fn find_reskey_in_dir(game_dir: &Path) -> Option<(Vec<u8>, String)> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return None;
    };
    let mut exes: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        })
        .collect();
    exes.sort();

    let mut fallback: Option<(Vec<u8>, String)> = None;
    for exe_path in exes {
        let len = std::fs::metadata(&exe_path).map(|m| m.len()).unwrap_or(0);
        if len < 0x200 || len > MAX_EXE_BYTES as u64 {
            continue;
        }
        let Ok(pe) = std::fs::read(&exe_path) else {
            continue;
        };
        if let Some(rk) = extract_pe_reskey(&pe) {
            if rk.len() < 0x80 || rk.iter().all(|&b| b == 0) {
                continue;
            }
            let name = exe_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("game.exe")
                .to_owned();
            if rk.starts_with(b"KeyFile ") {
                return Some((rk, name));
            }
            if fallback.is_none() {
                fallback = Some((rk, name));
            }
        }
    }
    fallback
}

/// Extract the `RESKEY` resource bytes from a PE32/PE32+ `.rsrc` section strictly in RAM.
pub fn extract_pe_reskey(pe: &[u8]) -> Option<Vec<u8>> {
    if pe.len() < 0x100 || &pe[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(pe[0x3C..0x40].try_into().ok()?) as usize;
    if pe_off + 24 > pe.len() || &pe[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = u16::from_le_bytes(pe[pe_off + 6..pe_off + 8].try_into().ok()?) as usize;
    let opt_sz = u16::from_le_bytes(pe[pe_off + 20..pe_off + 22].try_into().ok()?) as usize;
    let sec_off = pe_off + 24 + opt_sz;
    if sec_off + num_sec * 40 > pe.len() {
        return None;
    }

    let mut secs = Vec::with_capacity(num_sec);
    let mut rsrc_roff = None;
    for i in 0..num_sec {
        let so = sec_off + i * 40;
        let name = &pe[so..so + 8];
        let vsize = u32::from_le_bytes(pe[so + 8..so + 12].try_into().ok()?);
        let va = u32::from_le_bytes(pe[so + 12..so + 16].try_into().ok()?);
        let raw_size = u32::from_le_bytes(pe[so + 16..so + 20].try_into().ok()?);
        let raw_off = u32::from_le_bytes(pe[so + 20..so + 24].try_into().ok()?);
        secs.push((va, vsize, raw_off, raw_size));
        if name.starts_with(b".rsrc") {
            rsrc_roff = Some(raw_off as usize);
        }
    }
    let rsrc_base = rsrc_roff?;

    fn rva_to_off(rva: u32, secs: &[(u32, u32, u32, u32)]) -> Option<usize> {
        for &(va, vsz, roff, rsz) in secs {
            let span = vsz.max(rsz);
            if rva >= va && rva < va.saturating_add(span) {
                let delta = rva - va;
                if delta < rsz {
                    return Some((roff + delta) as usize);
                }
            }
        }
        None
    }

    fn walk_rsrc(
        pe: &[u8],
        rsrc_base: usize,
        dir_off: usize,
        secs: &[(u32, u32, u32, u32)],
        matched_reskey: bool,
        depth: usize,
    ) -> Option<Vec<u8>> {
        if depth > 4 {
            return None;
        }
        let base = rsrc_base.checked_add(dir_off)?;
        if base + 16 > pe.len() {
            return None;
        }
        let n_named = u16::from_le_bytes(pe[base + 12..base + 14].try_into().ok()?) as usize;
        let n_id = u16::from_le_bytes(pe[base + 14..base + 16].try_into().ok()?) as usize;
        let total = n_named.saturating_add(n_id).min(4096);

        for i in 0..total {
            let eo = base + 16 + i * 8;
            if eo + 8 > pe.len() {
                break;
            }
            let name_or_id = u32::from_le_bytes(pe[eo..eo + 4].try_into().ok()?);
            let data_or_sub = u32::from_le_bytes(pe[eo + 4..eo + 8].try_into().ok()?);

            let mut is_reskey = matched_reskey;
            if (name_or_id & 0x8000_0000) != 0 {
                let str_off = rsrc_base.checked_add((name_or_id & 0x7FFF_FFFF) as usize)?;
                if str_off + 2 <= pe.len() {
                    let slen = u16::from_le_bytes(pe[str_off..str_off + 2].try_into().ok()?) as usize;
                    let end = str_off + 2 + slen * 2;
                    if slen <= 64 && end <= pe.len() {
                        let u16s: Vec<u16> = pe[str_off + 2..end]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        if String::from_utf16_lossy(&u16s).eq_ignore_ascii_case("RESKEY") {
                            is_reskey = true;
                        }
                    }
                }
            }

            if (data_or_sub & 0x8000_0000) != 0 {
                if let Some(found) = walk_rsrc(
                    pe,
                    rsrc_base,
                    (data_or_sub & 0x7FFF_FFFF) as usize,
                    secs,
                    is_reskey,
                    depth + 1,
                ) {
                    return Some(found);
                }
            } else if is_reskey {
                let de_off = rsrc_base.checked_add(data_or_sub as usize)?;
                if de_off + 8 <= pe.len() {
                    let d_rva = u32::from_le_bytes(pe[de_off..de_off + 4].try_into().ok()?);
                    let d_sz = u32::from_le_bytes(pe[de_off + 4..de_off + 8].try_into().ok()?) as usize;
                    if let Some(fo) = rva_to_off(d_rva, secs) {
                        if d_sz <= 1024 * 1024 && fo + d_sz <= pe.len() {
                            return Some(pe[fo..fo + d_sz].to_vec());
                        }
                    }
                }
            }
        }
        None
    }

    walk_rsrc(pe, rsrc_base, 0, &secs, false, 0)
}

/// Build the 1024-byte QLIE v3.1 `FCodeTable` from raw `RESKEY` (`KeyFile ver1.0`) bytes.
pub fn build_qlie_v31_code_table(reskey: &[u8]) -> [u8; 1024] {
    let mut table = [0u8; 1024];
    for i in 0..256i32 {
        let v = if i % 3 == 0 {
            (i + 3).wrapping_mul(i + 7)
        } else {
            (-(i + 3)).wrapping_mul(i + 7)
        };
        let off = (i as usize) * 4;
        table[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    if reskey.len() >= 0x80 {
        let mut idx = (reskey[0x31] as usize % 0x49) + 0x80;
        let step = (reskey[0x4F] as usize % 7) + 7;
        for b in &mut table {
            idx = (idx + step) % reskey.len();
            *b ^= reskey[idx];
        }
    }
    table
}

/// QLIE v3.1 MMX-based 32-bit hash (`0xA35793A7` + `paddw` + `rotl32(3)` + `pmaddwd`).
pub fn qlie_hash_v31(data: &[u8]) -> u32 {
    let mut h = [0u16; 4];
    let mut k = [0u16; 4];
    let c = [0x93A7u16, 0xA357, 0x93A7, 0xA357];

    for chunk in data.chunks_exact(8) {
        let w = [
            u16::from_le_bytes([chunk[0], chunk[1]]),
            u16::from_le_bytes([chunk[2], chunk[3]]),
            u16::from_le_bytes([chunk[4], chunk[5]]),
            u16::from_le_bytes([chunk[6], chunk[7]]),
        ];
        for j in 0..4 {
            k[j] = k[j].wrapping_add(c[j]);
            h[j] = h[j].wrapping_add(w[j] ^ k[j]);
        }
        let d0 = ((h[0] as u32) | ((h[1] as u32) << 16)).rotate_left(3);
        let d1 = ((h[2] as u32) | ((h[3] as u32) << 16)).rotate_left(3);
        h[0] = d0 as u16;
        h[1] = (d0 >> 16) as u16;
        h[2] = d1 as u16;
        h[3] = (d1 >> 16) as u16;
    }

    let p0 = (h[0] as i16 as i32).wrapping_mul(h[2] as i16 as i32);
    let p1 = (h[1] as i16 as i32).wrapping_mul(h[3] as i16 as i32);
    p0.wrapping_add(p1) as u32
}

/// Decrypt a QLIE v3.1 header check block (`8hr48uky,...`) in place.
pub fn qlie_decrypt_header_v31(buf: &mut [u8], seed: u32) {
    let key_u32 = (buf.len() as u32).wrapping_add(seed) ^ 0xFEC9_753E;
    let mut m7_0 = 0xA73C_5F9Du32;
    let mut m7_1 = 0xA73C_5F9Du32;
    let m6_0 = 0xCE24_F523u32;
    let m6_1 = 0xCE24_F523u32;
    let mut m5_0 = key_u32;
    let mut m5_1 = key_u32;

    for chunk in buf.chunks_exact_mut(8) {
        m7_0 = m7_0.wrapping_add(m6_0) ^ m5_0;
        m7_1 = m7_1.wrapping_add(m6_1) ^ m5_1;
        let c0 = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let c1 = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        let p0 = c0 ^ m7_0;
        let p1 = c1 ^ m7_1;
        m5_0 = p0;
        m5_1 = p1;
        chunk[0..4].copy_from_slice(&p0.to_le_bytes());
        chunk[4..8].copy_from_slice(&p1.to_le_bytes());
    }
}

/// Decrypt a QLIE v3.1 UTF-16LE archive entry filename using `common_key`.
pub fn qlie_decrypt_name_v31(enc_bytes: &[u8], common_key: u32) -> String {
    let n = enc_bytes.len() / 2;
    let ebx = common_key ^ ((common_key >> 16) & 0xFFFF);
    let base_key = (ebx ^ ((n as u32) ^ 0x3E13) ^ ((n as u32).wrapping_mul(n as u32))) as u16;
    let mut key = base_key;
    let mut u16s = Vec::with_capacity(n);
    for (i, chunk) in enc_bytes.chunks_exact(2).enumerate() {
        key = key.wrapping_shl(3).wrapping_add(i as u16).wrapping_add(base_key);
        let v = u16::from_le_bytes([chunk[0], chunk[1]]);
        u16s.push(v ^ key);
    }
    String::from_utf16_lossy(&u16s)
}

#[inline]
fn paddd(a: u64, b: u64) -> u64 {
    let lo = (a as u32).wrapping_add(b as u32) as u64;
    let hi = ((a >> 32) as u32).wrapping_add((b >> 32) as u32) as u64;
    lo | (hi << 32)
}

#[inline]
fn paddw(a: u64, b: u64) -> u64 {
    let w0 = (a as u16).wrapping_add(b as u16) as u64;
    let w1 = ((a >> 16) as u16).wrapping_add((b >> 16) as u16) as u64;
    let w2 = ((a >> 32) as u16).wrapping_add((b >> 32) as u16) as u64;
    let w3 = ((a >> 48) as u16).wrapping_add((b >> 48) as u16) as u64;
    w0 | (w1 << 16) | (w2 << 32) | (w3 << 48)
}

#[inline]
fn paddb(a: u64, b: u64) -> u64 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = ab[i].wrapping_add(bb[i]);
    }
    u64::from_le_bytes(out)
}

#[inline]
fn pslld1(a: u64) -> u64 {
    let lo = ((a as u32) << 1) as u64;
    let hi = (((a >> 32) as u32) << 1) as u64;
    lo | (hi << 32)
}

/// Decrypt a QLIE v3.1 `enc_type == 1` entry payload in place (no RESKEY required).
pub fn qlie_decrypt_entry_v1(buf: &mut [u8], name: &str, common_key: u32) {
    let mut ebx = 0x0085_F532u32;
    let mut esi = 0x0033_F641u32;
    for (i, ch) in name.encode_utf16().enumerate() {
        ebx = ebx.wrapping_add((ch as u32) << (i & 7));
        esi ^= ebx;
    }
    let ln = buf.len() as u32;
    let mut eax = (ln ^ 0x008F_32DC) ^ ebx;
    eax = eax
        .wrapping_add(ebx)
        .wrapping_add(ln)
        .wrapping_add((ln & 0x00FF_FFFF).wrapping_mul(7));
    eax ^= common_key;
    esi = esi.wrapping_add(eax);
    let seed = (esi & 0x00FF_FFFF).wrapping_mul(9);

    let tbl = qlie_gen_table(seed);
    let mut edx = ((u32::from_le_bytes(tbl[0x24..0x28].try_into().unwrap()) & 0x0F) * 8) as usize;
    let mut mm7 = u64::from_le_bytes(tbl[0x18..0x20].try_into().unwrap());

    for chunk in buf.chunks_exact_mut(8) {
        let tq = u64::from_le_bytes(tbl[edx..edx + 8].try_into().unwrap());
        mm7 ^= tq;
        mm7 = paddd(mm7, tq);
        let c0 = u64::from_le_bytes(chunk.try_into().unwrap());
        let p0 = c0 ^ mm7;
        chunk.copy_from_slice(&p0.to_le_bytes());
        mm7 = paddb(mm7, p0);
        mm7 ^= p0;
        mm7 = pslld1(mm7);
        mm7 = paddw(mm7, p0);
        edx = (edx + 8) & 0x7F;
    }
}

/// Decrypt a QLIE v3.1 `enc_type == 2` entry payload in place using `common_key` and `code_table`.
pub fn qlie_decrypt_entry_v2(
    buf: &mut [u8],
    name: &str,
    common_key: u32,
    code_table: &[u8; 1024],
) {
    let mut ebx = 0x0086_F7E2u32;
    let mut esi = 0x0044_37F1u32;
    for (i, ch) in name.encode_utf16().enumerate() {
        ebx = ebx.wrapping_add((ch as u32) << (i & 7));
        esi ^= ebx;
    }
    let ln = buf.len() as u32;
    let mut eax = (ln ^ 0x0056_E213) ^ ebx;
    eax = eax
        .wrapping_add(ebx)
        .wrapping_add(ln)
        .wrapping_add((ln & 0x00FF_FFFF).wrapping_mul(13));
    eax ^= common_key;
    esi = esi.wrapping_add(eax);
    let seed = (esi & 0x00FF_FFFF).wrapping_mul(13);

    let tbl = qlie_gen_table(seed);
    let mut edx = ((u32::from_le_bytes(tbl[0x20..0x24].try_into().unwrap()) & 0x0D) * 8) as usize;
    let mut mm7 = u64::from_le_bytes(tbl[0x18..0x20].try_into().unwrap());

    for chunk in buf.chunks_exact_mut(8) {
        let toff = (edx & 0x0F) * 8;
        let koff = (edx & 0x7F) * 8;
        let tq = u64::from_le_bytes(tbl[toff..toff + 8].try_into().unwrap());
        let kq = u64::from_le_bytes(code_table[koff..koff + 8].try_into().unwrap());
        let mm6 = tq ^ kq;
        mm7 ^= mm6;
        mm7 = paddd(mm7, mm6);
        let c0 = u64::from_le_bytes(chunk.try_into().unwrap());
        let p0 = c0 ^ mm7;
        chunk.copy_from_slice(&p0.to_le_bytes());
        mm7 = paddb(mm7, p0);
        mm7 ^= p0;
        mm7 = pslld1(mm7);
        mm7 = paddw(mm7, p0);
        edx = (edx + 1) & 0x7F;
    }
}

fn qlie_gen_table(seed: u32) -> [u8; 256] {
    let mut tbl = [0u8; 256];
    let mut a = seed;
    let c = 0x8A77_F473u32;
    for i in 0..64usize {
        a ^= c;
        let prod = (a as u64).wrapping_mul(c as u64);
        a = (prod as u32).wrapping_add((prod >> 32) as u32);
        tbl[i * 4..i * 4 + 4].copy_from_slice(&a.to_le_bytes());
    }
    tbl
}

/// Decompress a QLIE `1PC\xFF` Byte Pair Encoding (BPE) stream in RAM.
pub fn qlie_decompress_1pc(data: &[u8]) -> Result<Vec<u8>, ScanError> {
    if data.len() < 12 || &data[0..4] != b"1PC\xff" {
        return Ok(data.to_vec());
    }
    let flags = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let uncomp_size = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    if uncomp_size > MAX_SCRIPT_BYTES {
        return Err(ScanError::Parse("QLIE 1PC uncompressed size exceeds cap".into()));
    }

    let mut out = Vec::with_capacity(uncomp_size);
    let mut si = 12usize;
    let mut stack = Vec::with_capacity(256);

    while si < data.len() && out.len() < uncomp_size {
        let mut node_l = [0u8; 256];
        let mut node_r = [0u8; 256];
        for i in 0..256usize {
            node_l[i] = i as u8;
        }

        let mut c = 0usize;
        while c < 256 && si < data.len() {
            let mut d = data[si] as usize;
            si += 1;
            if d > 127 {
                c += d - 127;
                d = 0;
            }
            if c >= 256 {
                break;
            }
            for _ in 0..=d {
                if c >= 256 || si >= data.len() {
                    break;
                }
                let nl = data[si];
                si += 1;
                node_l[c] = nl;
                if nl as usize != c {
                    if si >= data.len() {
                        break;
                    }
                    node_r[c] = data[si];
                    si += 1;
                }
                c += 1;
            }
        }

        let blk_len = if (flags & 1) != 0 {
            if si + 2 > data.len() {
                break;
            }
            let v = u16::from_le_bytes([data[si], data[si + 1]]) as usize;
            si += 2;
            v
        } else {
            if si + 4 > data.len() {
                break;
            }
            let v = u32::from_le_bytes(data[si..si + 4].try_into().unwrap()) as usize;
            si += 4;
            v
        };

        let end_si = si.saturating_add(blk_len).min(data.len());
        stack.clear();
        while si < end_si || !stack.is_empty() {
            let b = if let Some(top) = stack.pop() {
                top
            } else {
                let v = data[si];
                si += 1;
                v
            };
            let nl = node_l[b as usize];
            if nl == b {
                out.push(b);
                if out.len() >= uncomp_size {
                    break;
                }
            } else {
                stack.push(node_r[b as usize]);
                stack.push(nl);
            }
        }
    }

    Ok(out)
}

/// Parse a `FilePackVer3.1` archive index and return `(common_key, entries)`.
pub fn read_qlie_v31_index<R: Read + Seek>(
    reader: &mut R,
) -> Result<(u32, Vec<QlieEntry>), ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 0x440 {
        return Err(ScanError::Parse("QLIE pack too small".into()));
    }

    reader.seek(SeekFrom::End(-28))?;
    let mut footer = [0u8; 28];
    reader.read_exact(&mut footer)?;
    if &footer[0..16] != FILEPACK_V31_MAGIC {
        return Err(ScanError::Parse("not a FilePackVer3.1 archive".into()));
    }
    let count = u32::from_le_bytes(footer[16..20].try_into().unwrap()) as usize;
    let index_offset = u64::from_le_bytes(footer[20..28].try_into().unwrap());
    let index_end = file_len.saturating_sub(0x440);
    if count == 0 || count > 200_000 || index_offset >= index_end {
        return Err(ScanError::Parse("invalid FilePackVer3.1 footer bounds".into()));
    }

    reader.seek(SeekFrom::Start(index_end))?;
    let mut tail_440 = vec![0u8; 0x440];
    reader.read_exact(&mut tail_440)?;
    let common_key = qlie_hash_v31(&tail_440[0x24..0x124]) & 0x0FFF_FFFF;

    // Validate common_key against the encrypted 32-byte check signature
    let mut check = [0u8; 32];
    check.copy_from_slice(&tail_440[0..32]);
    qlie_decrypt_header_v31(&mut check, common_key);
    if &check != QLIE_CHECK_STR {
        return Err(ScanError::Parse("QLIE v3.1 common_key check mismatch".into()));
    }

    let idx_len = (index_end - index_offset) as usize;
    if idx_len > 64 * 1024 * 1024 {
        return Err(ScanError::Parse("QLIE index exceeds size cap".into()));
    }
    reader.seek(SeekFrom::Start(index_offset))?;
    let mut idx = vec![0u8; idx_len];
    reader.read_exact(&mut idx)?;

    let mut entries = Vec::with_capacity(count);
    let mut pos = 0usize;
    for _ in 0..count {
        if pos + 2 > idx.len() {
            break;
        }
        let nlen = u16::from_le_bytes([idx[pos], idx[pos + 1]]) as usize;
        pos += 2;
        let name_bytes_len = nlen.saturating_mul(2);
        if pos + name_bytes_len + 28 > idx.len() {
            break;
        }
        let name = qlie_decrypt_name_v31(&idx[pos..pos + name_bytes_len], common_key);
        pos += name_bytes_len;

        let offset = u64::from_le_bytes(idx[pos..pos + 8].try_into().unwrap());
        let comp_size = u32::from_le_bytes(idx[pos + 8..pos + 12].try_into().unwrap());
        let uncomp_size = u32::from_le_bytes(idx[pos + 12..pos + 16].try_into().unwrap());
        let is_compressed = u32::from_le_bytes(idx[pos + 16..pos + 20].try_into().unwrap());
        let enc_type = u32::from_le_bytes(idx[pos + 20..pos + 24].try_into().unwrap());
        let hash = u32::from_le_bytes(idx[pos + 24..pos + 28].try_into().unwrap());
        pos += 28;

        if offset.saturating_add(comp_size as u64) <= index_offset {
            entries.push(QlieEntry {
                name,
                offset,
                comp_size,
                uncomp_size,
                is_compressed,
                enc_type,
                hash,
            });
        }
    }

    Ok((common_key, entries))
}

/// Read, decrypt, and decompress a single QLIE v3.1 entry strictly in RAM.
pub fn read_qlie_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &QlieEntry,
    common_key: u32,
    code_table: Option<&[u8; 1024]>,
) -> Result<Vec<u8>, ScanError> {
    reader.seek(SeekFrom::Start(entry.offset))?;
    let mut buf = vec![0u8; entry.comp_size as usize];
    reader.read_exact(&mut buf)?;

    match entry.enc_type {
        0 => {}
        1 => qlie_decrypt_entry_v1(&mut buf, &entry.name, common_key),
        2 => {
            let ct = code_table.ok_or_else(|| {
                ScanError::Parse("QLIE enc_type=2 requires RESKEY code table".into())
            })?;
            qlie_decrypt_entry_v2(&mut buf, &entry.name, common_key, ct);
        }
        _ => {
            return Err(ScanError::Parse(format!(
                "unsupported QLIE enc_type {}",
                entry.enc_type
            )));
        }
    }

    if entry.is_compressed != 0 || buf.starts_with(b"1PC\xff") {
        qlie_decompress_1pc(&buf)
    } else {
        Ok(buf)
    }
}

/// Extract clean dialogue lines from a decoded QLIE `.s` scenario script.
pub fn extract_qlie_script_dialogue(text: &str, counter: &mut TextCounter) {
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Skip directives (`@@`, `@@@`), script commands (`^...`), voice IDs (`%`, `％`), comments
        if trimmed.starts_with('@')
            || trimmed.starts_with('^')
            || trimmed.starts_with('%')
            || trimmed.starts_with('％')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('\\')
        {
            continue;
        }
        // Skip bare speaker headers like `【零の語り部】` or `【揺蕩うもの＠綺久羅美守毘売】`
        if (trimmed.starts_with('【') && trimmed.ends_with('】'))
            || (trimmed.starts_with('［') && trimmed.ends_with('］'))
        {
            continue;
        }

        let stripped = strip_qlie_inline_tags(trimmed);
        let cleaned = clean_dialogue_line(&stripped);
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
            counter.push_line(&cleaned);
        }
    }
}

fn strip_qlie_inline_tags(s: &str) -> String {
    if !s.contains('[') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '[' {
            if let Some(close_rel) = chars[i + 1..].iter().position(|&c| c == ']') {
                let inner: String = chars[i + 1..i + 1 + close_rel].iter().collect();
                let lower = inner.to_ascii_lowercase();
                if lower.starts_with("rb,") || lower.starts_with("ruby,") {
                    // `[rb,base,ruby]` -> keep `base`
                    let mut parts = inner.split(',');
                    let _tag = parts.next();
                    if let Some(base) = parts.next() {
                        out.push_str(base);
                    }
                } else if lower == "n" || lower == "r" || lower == "p" {
                    out.push(' ');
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
