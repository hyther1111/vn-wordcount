//! Pure-Rust CatSystem2 (`.int` KIF archives + `.cst` CatScene scripts) scanner.
//!
//! Features:
//! - Static PE `.rsrc` extraction of `KEY_CODE` (`XOR 0xCD`) and `V_CODE2` (Blowfish-decrypted)
//!   directly from the game's `.exe` in RAM — zero hardcoded per-game keys.
//! - Pure-Rust Blowfish (`CBlowFish` little-endian 32-bit half layout) + CatSystem2 custom
//!   MT19937 (`69069` LCG seed init) for decrypting encrypted `__key__.dat` KIF `.int` archives.
//! - Patch overlay priority (`scene*.int` < `update*.int` < `*chs*`/`*cn*`/`*patch*.int`), plus
//!   automatic UIF (`uif_config.json`) character-substitution restoration when present alongside
//!   unencrypted Shift-JIS Chinese patch `.int` archives.
//! - Zlib decompression and bytecode parsing of `CatScene` (`.cst`) scripts (`[0x01, 0x20]` text,
//!   skipping `[0x01, 0x21]` speakers and `[0x01, 0x30]` commands).

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, is_likely_dialogue,
    TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use flate2::read::ZlibDecoder;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct CatSystem2Scanner;

const MAX_CST_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct KifEntry {
    pub name: String,
    pub offset: u64,
    pub size: u32,
    pub file_key: Option<u32>,
}

impl EngineScanner for CatSystem2Scanner {
    fn id(&self) -> &'static str {
        "catsystem2"
    }

    fn display_name(&self) -> &'static str {
        "CatSystem2"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        for p in find_int_files(game_dir) {
            if is_kif_int(&p) {
                return Some(EngineConfidence::Exact);
            }
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let vcode2 = extract_vcode2_from_game_dir(game_dir);
        if let Some(ref vc) = vcode2 {
            notes.push(format!("Extracted PE V_CODE2 statically ({} bytes)", vc.len()));
        }

        // Load optional UIF character substitution map (used by Shift-JIS Chinese patches like `update02.int`)
        let uif_sub = load_uif_char_substitution(game_dir);
        if let Some(ref map) = uif_sub {
            notes.push(format!(
                "Loaded UIF character substitution table ({} mappings)",
                map.len()
            ));
        }

        let mut int_paths = find_int_files(game_dir);
        int_paths.sort_by(|a, b| {
            int_overlay_priority(a)
                .cmp(&int_overlay_priority(b))
                .then_with(|| a.cmp(b))
        });

        let mut winning_cst: BTreeMap<String, (PathBuf, KifEntry, bool)> = BTreeMap::new();
        let mut encrypted_skipped = 0usize;

        for int_path in &int_paths {
            if !is_kif_int(int_path) {
                continue;
            }
            // Skip obvious audio/image/movie/particle archives by filename before reading full index
            if is_non_script_int_name(int_path) {
                continue;
            }
            let Ok(mut f) = File::open(int_path) else {
                continue;
            };
            let is_patch = int_overlay_priority(int_path) > 0;
            match read_kif_index(&mut f, vcode2.as_deref()) {
                Ok(entries) => {
                    let mut cst_cnt = 0usize;
                    for e in entries {
                        if e.name.to_ascii_lowercase().ends_with(".cst") {
                            let key = e.name.to_ascii_uppercase();
                            winning_cst.insert(key, (int_path.clone(), e, is_patch));
                            cst_cnt += 1;
                        }
                    }
                    if cst_cnt > 0 {
                        let rel = int_path
                            .strip_prefix(game_dir)
                            .unwrap_or(int_path)
                            .to_string_lossy()
                            .into_owned();
                        notes.push(format!("{rel}: {cst_cnt} .cst scripts"));
                    }
                }
                Err(_) => {
                    encrypted_skipped += 1;
                }
            }
        }

        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut per_file_raw: Vec<(bool, Vec<Vec<u8>>)> = Vec::new();
        let mut enc_samples: Vec<Vec<u8>> = Vec::new();
        let mut files_scanned = 0usize;

        for (_key, (int_path, entry, is_patch)) in &winning_cst {
            if is_system_cst_name(&entry.name) {
                continue;
            }
            if !open_files.contains_key(int_path) {
                let Ok(f) = File::open(int_path) else {
                    continue;
                };
                open_files.insert(int_path.clone(), f);
            }
            let Some(f) = open_files.get_mut(int_path) else {
                continue;
            };
            let Ok(cst_bytes) = read_kif_entry_bytes(f, entry) else {
                continue;
            };
            let Ok(lines) = extract_cst_dialogue_bytes(&cst_bytes) else {
                continue;
            };
            if !lines.is_empty() {
                for s in lines.iter().take(6) {
                    if enc_samples.len() < 400 {
                        enc_samples.push(s.clone());
                    }
                }
                per_file_raw.push((*is_patch, lines));
                files_scanned += 1;
            }
        }

        let sample_refs: Vec<&[u8]> = enc_samples.iter().map(|v| v.as_slice()).collect();
        let enc = if uif_sub.is_some() && per_file_raw.iter().any(|(is_p, _)| *is_p) {
            // UIF character substitution patches encode mapped characters inside Shift-JIS
            encoding_rs::SHIFT_JIS
        } else {
            detect_legacy_encoding_for_corpus(&sample_refs)
        };
        notes.push(format!("Detected CatSystem2 script encoding: {}", enc.name()));

        let mut counter = TextCounter::new();
        for (is_patch, lines) in &per_file_raw {
            for raw in lines {
                let decoded = if let Ok(s) = std::str::from_utf8(raw) {
                    s.to_owned()
                } else {
                    enc.decode(raw).0.into_owned()
                };
                let restored = if *is_patch {
                    if let Some(ref map) = uif_sub {
                        apply_char_substitution(&decoded, map)
                    } else {
                        decoded
                    }
                } else {
                    decoded
                };
                let cleaned = clean_cst_dialogue(&restored);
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
            encrypted_skipped,
            &counter,
            opts,
            notes,
        ))
    }
}

fn find_int_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    // Only scan top-level `.int` files (avoid duplicate patch-backup folders like `gemini3pro\update02.int`)
    if let Ok(rd) = std::fs::read_dir(game_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("int"))
            {
                out.push(p);
            }
        }
    }
    // Fallback to depth 2 if no top-level `.int` files exist
    if out.is_empty() {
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
                    .is_some_and(|s| s.eq_ignore_ascii_case("int"))
            {
                out.push(entry.into_path());
            }
        }
    }
    out.sort();
    out
}

fn is_kif_int(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut m = [0u8; 4];
    f.read_exact(&mut m).is_ok() && &m == b"KIF\0"
}

fn is_non_script_int_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name.starts_with("pcm")
        || name.starts_with("bgm")
        || name.starts_with("se.")
        || name.starts_with("image")
        || name.starts_with("movie")
        || name.starts_with("ptcl")
        || name.starts_with("mot.")
        || name.starts_with("fes.")
        || name.starts_with("kcs.")
        || name.starts_with("config.")
}

fn int_overlay_priority(path: &Path) -> u32 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.contains("chs") || name.contains("cht") || name.contains("_cn") || name.contains("patch")
    {
        100
    } else if let Some(rest) = name.strip_prefix("update") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        10 + digits.parse::<u32>().unwrap_or(1)
    } else {
        0
    }
}

fn is_system_cst_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let stem = lower.trim_end_matches(".cst");
    matches!(
        stem,
        "start" | "init" | "sys" | "system" | "title" | "config" | "menu" | "debug" | "test"
    ) || stem.starts_with("sys_")
        || stem.starts_with("debug_")
}

fn load_uif_char_substitution(game_dir: &Path) -> Option<HashMap<char, char>> {
    for entry in WalkDir::new(game_dir)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        if entry.file_type().is_file()
            && entry
                .path()
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("uif_config.json"))
        {
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let Some(cs) = val.get("character_substitution") else {
                continue;
            };
            if !cs
                .get("enable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                continue;
            }
            let src = cs.get("source_characters").and_then(|v| v.as_str())?;
            let dst = cs.get("target_characters").and_then(|v| v.as_str())?;
            let mut map = HashMap::new();
            for (sc, dc) in src.chars().zip(dst.chars()) {
                map.insert(sc, dc);
            }
            if !map.is_empty() {
                return Some(map);
            }
        }
    }
    None
}

fn apply_char_substitution(s: &str, map: &HashMap<char, char>) -> String {
    s.chars().map(|c| map.get(&c).copied().unwrap_or(c)).collect()
}

/// Extract `V_CODE2` key statically from the PE `.rsrc` resource section of the game's `.exe` in RAM.
pub fn extract_vcode2_from_game_dir(game_dir: &Path) -> Option<Vec<u8>> {
    let mut exes = Vec::new();
    if let Ok(rd) = std::fs::read_dir(game_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
            {
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !name.contains("uninst") && !name.contains("setup") && !name.contains("backup") {
                    exes.push(p);
                }
            }
        }
    }
    exes.sort();
    for exe in exes {
        if let Ok(bytes) = std::fs::read(&exe) {
            if let Some(vc) = extract_vcode2_from_pe_bytes(&bytes) {
                return Some(vc);
            }
        }
    }
    None
}

/// Parse a Windows PE executable in memory to extract `KEY_CODE` and `V_CODE2` resources and
/// decrypt `V_CODE2` via `Blowfish(KEY_CODE ^ 0xCD)`.
pub fn extract_vcode2_from_pe_bytes(pe: &[u8]) -> Option<Vec<u8>> {
    if pe.len() < 0x100 || &pe[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(pe[0x3C..0x40].try_into().ok()?) as usize;
    if pe_off + 24 > pe.len() || &pe[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = u16::from_le_bytes(pe[pe_off + 6..pe_off + 8].try_into().ok()?) as usize;
    let opt_sz = u16::from_le_bytes(pe[pe_off + 20..pe_off + 22].try_into().ok()?) as usize;
    let sec_start = pe_off + 24 + opt_sz;

    let mut rsrc_va = 0u32;
    let mut rsrc_raw = 0usize;
    let mut rsrc_sz = 0usize;

    for i in 0..num_sec {
        let o = sec_start + i * 40;
        if o + 40 > pe.len() {
            break;
        }
        let name = &pe[o..o + 8];
        if name.starts_with(b".rsrc") {
            rsrc_va = u32::from_le_bytes(pe[o + 12..o + 16].try_into().ok()?);
            rsrc_sz = u32::from_le_bytes(pe[o + 16..o + 20].try_into().ok()?) as usize;
            rsrc_raw = u32::from_le_bytes(pe[o + 20..o + 24].try_into().ok()?) as usize;
            break;
        }
    }
    if rsrc_raw == 0 || rsrc_raw + rsrc_sz > pe.len() {
        return None;
    }

    let mut key_code_raw: Option<Vec<u8>> = None;
    let mut vcode2_raw: Option<Vec<u8>> = None;
    walk_pe_rsrc(
        pe,
        rsrc_raw,
        rsrc_raw,
        rsrc_va,
        0,
        "",
        &mut key_code_raw,
        &mut vcode2_raw,
    );

    let mut key_code = key_code_raw?;
    for b in &mut key_code {
        *b ^= 0xCD;
    }
    while key_code.last() == Some(&0) {
        key_code.pop();
    }
    if key_code.is_empty() {
        return None;
    }

    let vcode2_raw = vcode2_raw?;
    let mut vcode2_le = vcode2_raw.clone();
    let mut vcode2_be = vcode2_raw;
    if vcode2_le.len() < 8 {
        return None;
    }
    let bf = Blowfish::new(&key_code);
    bf.decrypt_le_bytes(&mut vcode2_le);
    bf.decrypt_be_bytes(&mut vcode2_be);

    let trim_nul = |mut v: Vec<u8>| -> Vec<u8> {
        if let Some(nul) = memchr::memchr(0, &v) {
            v.truncate(nul);
        }
        v
    };
    let is_ascii_vcode = |v: &[u8]| -> bool {
        !v.is_empty() && v.iter().all(|&b| (0x20..=0x7E).contains(&b))
    };

    let cand_le = trim_nul(vcode2_le);
    let cand_be = trim_nul(vcode2_be);
    if is_ascii_vcode(&cand_le) {
        return Some(cand_le);
    }
    if is_ascii_vcode(&cand_be) {
        return Some(cand_be);
    }
    if !cand_le.is_empty() {
        Some(cand_le)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_pe_rsrc(
    pe: &[u8],
    rsrc_base: usize,
    dir_off: usize,
    rsrc_va: u32,
    depth: usize,
    prefix: &str,
    key_code_out: &mut Option<Vec<u8>>,
    vcode2_out: &mut Option<Vec<u8>>,
) {
    if depth > 4 || dir_off + 16 > pe.len() {
        return;
    }
    let named = u16::from_le_bytes(pe[dir_off + 12..dir_off + 14].try_into().unwrap()) as usize;
    let id_cnt = u16::from_le_bytes(pe[dir_off + 14..dir_off + 16].try_into().unwrap()) as usize;
    let total = (named + id_cnt).min(512);

    for i in 0..total {
        let e_off = dir_off + 16 + i * 8;
        if e_off + 8 > pe.len() {
            break;
        }
        let name_or_id = u32::from_le_bytes(pe[e_off..e_off + 4].try_into().unwrap());
        let data_or_sub = u32::from_le_bytes(pe[e_off + 4..e_off + 8].try_into().unwrap());

        let label = if (name_or_id & 0x8000_0000) != 0 {
            let str_off = rsrc_base + (name_or_id & 0x7FFF_FFFF) as usize;
            if str_off + 2 <= pe.len() {
                let len = u16::from_le_bytes(pe[str_off..str_off + 2].try_into().unwrap()) as usize;
                let byte_len = len * 2;
                if str_off + 2 + byte_len <= pe.len() {
                    let units: Vec<u16> = pe[str_off + 2..str_off + 2 + byte_len]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        } else {
            format!("#{name_or_id}")
        };

        let full = if prefix.is_empty() {
            label
        } else {
            format!("{prefix}/{label}")
        };

        if (data_or_sub & 0x8000_0000) != 0 {
            let sub_off = rsrc_base + (data_or_sub & 0x7FFF_FFFF) as usize;
            walk_pe_rsrc(
                pe,
                rsrc_base,
                sub_off,
                rsrc_va,
                depth + 1,
                &full,
                key_code_out,
                vcode2_out,
            );
        } else if full.starts_with("KEY_CODE/") || full.starts_with("V_CODE2/") {
            let de = rsrc_base + data_or_sub as usize;
            if de + 8 <= pe.len() {
                let va = u32::from_le_bytes(pe[de..de + 4].try_into().unwrap());
                let sz = u32::from_le_bytes(pe[de + 4..de + 8].try_into().unwrap()) as usize;
                if va >= rsrc_va && sz <= 4096 {
                    let foff = rsrc_base + (va - rsrc_va) as usize;
                    if foff + sz <= pe.len() {
                        let blob = pe[foff..foff + sz].to_vec();
                        if full.starts_with("KEY_CODE/") {
                            *key_code_out = Some(blob);
                        } else if full.starts_with("V_CODE2/") {
                            *vcode2_out = Some(blob);
                        }
                    }
                }
            }
        }
    }
}

/// CatSystem2 CRC-like hash used to derive the name seed from `V_CODE2`.
pub fn cs2_gen_hash(key: &[u8]) -> u32 {
    let mut hash = 0xFFFF_FFFFu32;
    for &c in key {
        if c == 0 {
            break;
        }
        hash ^= (c as u32) << 24;
        for _ in 0..8 {
            if (hash & 0x8000_0000) != 0 {
                hash = (hash << 1) ^ 0x04C1_1DB7;
            } else {
                hash <<= 1;
            }
        }
        hash = !hash;
    }
    hash
}

/// CatSystem2 MT19937 (1999 `mt19937int.c` `sgenrand` with `69069 * seed + 1` initialization).
pub struct Cs2Mt19937 {
    mt: [u32; 624],
    mti: usize,
}

impl Cs2Mt19937 {
    pub fn new(mut seed: u32) -> Self {
        let mut mt = [0u32; 624];
        for slot in &mut mt {
            let hi = seed & 0xFFFF_0000;
            seed = seed.wrapping_mul(69069).wrapping_add(1);
            let lo = (seed & 0xFFFF_0000) >> 16;
            seed = seed.wrapping_mul(69069).wrapping_add(1);
            *slot = hi | lo;
        }
        Self { mt, mti: 624 }
    }

    pub fn new_mt2002(seed: u32) -> Self {
        let mut mt = [0u32; 624];
        mt[0] = seed;
        for i in 1..624 {
            let prev = mt[i - 1];
            mt[i] = 1812433253u32
                .wrapping_mul(prev ^ (prev >> 30))
                .wrapping_add(i as u32);
        }
        Self { mt, mti: 624 }
    }

    pub fn next_u32(&mut self) -> u32 {
        const MAG01: [u32; 2] = [0, 0x9908_B0DF];
        if self.mti >= 624 {
            for kk in 0..227 {
                let y = (self.mt[kk] & 0x8000_0000) | (self.mt[kk + 1] & 0x7FFF_FFFF);
                self.mt[kk] = self.mt[kk + 397] ^ (y >> 1) ^ MAG01[(y & 1) as usize];
            }
            for kk in 227..623 {
                let y = (self.mt[kk] & 0x8000_0000) | (self.mt[kk + 1] & 0x7FFF_FFFF);
                self.mt[kk] = self.mt[kk - 227] ^ (y >> 1) ^ MAG01[(y & 1) as usize];
            }
            let y = (self.mt[623] & 0x8000_0000) | (self.mt[0] & 0x7FFF_FFFF);
            self.mt[623] = self.mt[396] ^ (y >> 1) ^ MAG01[(y & 1) as usize];
            self.mti = 0;
        }
        let mut y = self.mt[self.mti];
        self.mti += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }
}

fn decrypt_kif_filename(raw: &[u8], key: u32) -> String {
    // CatSystem2 KIF v3 filename involution over 52 ASCII letters (`A-Z`, `a-z`):
    // `shift = ((key >> 24) + ((key >> 16) & 0xFF) + ((key >> 8) & 0xFF) + (key & 0xFF)) & 0xFF`
    // For byte at position `idx`: `plain_pos = (51 - shift - idx - cipher_pos) mod 52`
    const ALPHA: &[u8; 52] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let shift0 = (((key >> 24) + ((key >> 16) & 0xFF) + ((key >> 8) & 0xFF) + (key & 0xFF)) & 0xFF)
        as usize;
    let mut out = Vec::with_capacity(64);
    for (idx, &b) in raw.iter().enumerate() {
        if b == 0 {
            break;
        }
        let c = if let Some(pos) = ALPHA.iter().position(|&ch| ch == b) {
            let s = (shift0 + idx) % 52;
            let plain_pos = (51 + 104 - s - pos) % 52;
            ALPHA[plain_pos]
        } else {
            b
        };
        out.push(c);
    }
    encoding_rs::SHIFT_JIS.decode(&out).0.into_owned()
}

/// Parse a CatSystem2 KIF `.int` archive index in memory (supporting both unencrypted and
/// `__key__.dat` Blowfish + MT19937 encrypted archives).
pub fn read_kif_index<R: Read + Seek>(
    reader: &mut R,
    vcode2: Option<&[u8]>,
) -> Result<Vec<KifEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 16 {
        return Err(ScanError::Parse("KIF file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 8];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"KIF\0" {
        return Err(ScanError::Parse("not a KIF archive".into()));
    }
    let count = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if count == 0 || count > 200_000 || 8u64.saturating_add((count as u64) * 72) > file_len {
        return Err(ScanError::Parse("invalid KIF entry count".into()));
    }

    let mut raw_tbl = vec![0u8; count * 72];
    reader.read_exact(&mut raw_tbl)?;

    let first_nul = memchr::memchr(0, &raw_tbl[..64]).unwrap_or(64);
    let first_name = String::from_utf8_lossy(&raw_tbl[..first_nul]);
    let is_encrypted = first_name == "__key__.dat";

    if !is_encrypted {
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let e = &raw_tbl[i * 72..(i + 1) * 72];
            let nul = memchr::memchr(0, &e[..64]).unwrap_or(64);
            let name = encoding_rs::SHIFT_JIS.decode(&e[..nul]).0.into_owned();
            let offset = u32::from_le_bytes(e[64..68].try_into().unwrap()) as u64;
            let size = u32::from_le_bytes(e[68..72].try_into().unwrap());
            if offset.saturating_add(size as u64) <= file_len {
                entries.push(KifEntry {
                    name,
                    offset,
                    size,
                    file_key: None,
                });
            }
        }
        return Ok(entries);
    }

    let seed = u32::from_le_bytes(raw_tbl[68..72].try_into().unwrap());
    let name_seed = vcode2.map(cs2_gen_hash);

    // Derive Blowfish archive key from `__key__.dat` seed using CatSystem2 MT19937 (1999 sgenrand).
    // In CatSystem2 KIF v3, entry `i`'s `(offset, size)` is decrypted as `bf.decipher(raw_off + i, raw_sz)`.
    let min_data_off = (8 + count * 72) as u64;
    let try_decode_kif_entries = |key_u32: u32, pre_add_index: bool| -> Option<Vec<KifEntry>> {
        let bf = Blowfish::new(&key_u32.to_le_bytes());
        let mut out = Vec::with_capacity(count.saturating_sub(1));
        for i in 1..count {
            let e = &raw_tbl[i * 72..(i + 1) * 72];
            let raw_off = u32::from_le_bytes(e[64..68].try_into().unwrap());
            let raw_sz = u32::from_le_bytes(e[68..72].try_into().unwrap());
            let mut l = if pre_add_index {
                raw_off.wrapping_add(i as u32)
            } else {
                raw_off
            };
            let mut r = raw_sz;
            bf.decipher(&mut l, &mut r);
            let offset = l as u64;
            let size = r;
            if offset < min_data_off || size == 0 || offset.saturating_add(size as u64) > file_len {
                return None;
            }
            let nul = memchr::memchr(0, &e[..64]).unwrap_or(64);
            let name = if let Some(ns) = name_seed {
                let mut mt_n = Cs2Mt19937::new(ns.wrapping_add(i as u32));
                let nk = mt_n.next_u32();
                decrypt_kif_filename(&e[..nul], nk)
            } else {
                format!("entry_{i:04}.cst")
            };
            out.push(KifEntry {
                name,
                offset,
                size,
                file_key: Some(key_u32),
            });
        }
        Some(out)
    };

    let mut mt99 = Cs2Mt19937::new(seed);
    let key_mt99 = mt99.next_u32();
    let mut mt02 = Cs2Mt19937::new_mt2002(seed);
    let key_mt02 = mt02.next_u32();

    for &k in &[key_mt99, key_mt02] {
        for &pre_add in &[true, false] {
            if let Some(entries) = try_decode_kif_entries(k, pre_add) {
                return Ok(entries);
            }
        }
    }

    Err(ScanError::Parse(
        "encrypted KIF archive could not be decrypted".into(),
    ))
}

/// Read and (if encrypted) Blowfish-decrypt a KIF `.int` entry strictly in RAM.
pub fn read_kif_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &KifEntry,
) -> Result<Vec<u8>, ScanError> {
    if (entry.size as usize) > MAX_CST_BYTES {
        return Err(ScanError::Parse("KIF entry exceeds size cap".into()));
    }
    reader.seek(SeekFrom::Start(entry.offset))?;
    let mut data = vec![0u8; entry.size as usize];
    reader.read_exact(&mut data)?;

    if let Some(fk) = entry.file_key {
        let bf = Blowfish::new(&fk.to_le_bytes());
        bf.decrypt_le_bytes(&mut data);
    }

    Ok(data)
}

/// Decompress and parse a CatSystem2 `.cst` (`CatScene`) binary script in memory, returning
/// raw byte slices for `[0x01, 0x20]` dialogue/narration entries (skipping speakers & commands).
pub fn extract_cst_dialogue_bytes(cst: &[u8]) -> Result<Vec<Vec<u8>>, ScanError> {
    if cst.len() < 16 || &cst[0..8] != b"CatScene" {
        return Err(ScanError::Parse("not a CatScene .cst script".into()));
    }
    let comp_len = u32::from_le_bytes(cst[8..12].try_into().unwrap()) as usize;
    let uncomp_len = u32::from_le_bytes(cst[12..16].try_into().unwrap()) as usize;
    if comp_len == 0 || 16 + comp_len > cst.len() || uncomp_len > MAX_CST_BYTES {
        return Err(ScanError::Parse("invalid CatScene lengths".into()));
    }

    let mut dec = ZlibDecoder::new(&cst[16..16 + comp_len]);
    let mut raw = Vec::with_capacity(uncomp_len);
    dec.read_to_end(&mut raw)
        .map_err(|e| ScanError::Parse(format!("CatScene zlib error: {e}")))?;

    if raw.len() < 16 {
        return Ok(Vec::new());
    }
    let str_tbl = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
    let base = 16usize.saturating_add(str_tbl);
    if base >= raw.len() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut p = base;
    while p + 2 < raw.len() {
        let b0 = raw[p];
        let b1 = raw[p + 1];
        let Some(nul_rel) = memchr::memchr(0, &raw[p + 2..]) else {
            break;
        };
        let end = p + 2 + nul_rel;
        // `[0x01, 0x20]` = dialogue / narration text (skip `[0x01, 0x21]` speaker, `[0x01, 0x30]` commands)
        if b0 == 0x01 && b1 == 0x20 && nul_rel > 0 {
            out.push(raw[p + 2..end].to_vec());
        }
        p = end + 1;
    }

    Ok(out)
}

/// Strip CatSystem2 inline control codes (`\@`, `\n`, `\fn`, `\fc...`, `[base/ruby]`) and clean whitespace.
pub fn clean_cst_dialogue(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            match next {
                '@' | 'w' | 'W' => {
                    i += 2;
                    continue;
                }
                'p' | 'P' => {
                    // CatSystem2 alignment escapes: `\pc`, `\pl`, `\pr` (3 chars) or bare `\p` (2 chars)
                    if i + 2 < chars.len() && matches!(chars[i + 2], 'c' | 'l' | 'r' | 'C' | 'L' | 'R') {
                        i += 3;
                    } else {
                        i += 2;
                    }
                    continue;
                }
                'n' | 'N' | 'r' | 'R' => {
                    out.push(' ');
                    i += 2;
                    continue;
                }
                'f' | 'F' | 'c' | 'C' => {
                    // Font/color code like `\fn`, `\fr`, `\fc123` or `\f@...;`
                    i += 2;
                    while i < chars.len()
                        && (chars[i].is_ascii_alphanumeric() || chars[i] == '@' || chars[i] == ';')
                    {
                        let ch = chars[i];
                        i += 1;
                        if ch == ';' {
                            break;
                        }
                    }
                    continue;
                }
                _ => {
                    i += 2;
                    continue;
                }
            }
        }
        if c == '[' {
            // CatSystem2 ruby `[base/ruby]` or control tag `[...]`
            if let Some(rel_end) = chars[i + 1..].iter().position(|&ch| ch == ']') {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                if let Some((base, _ruby)) = inner.split_once('/').or_else(|| inner.split_once('|'))
                {
                    if base.chars().any(is_cjk) {
                        out.push_str(base);
                    }
                } else if inner.chars().any(is_cjk) {
                    out.push_str(&inner);
                }
                i += rel_end + 2;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }

    let cleaned = clean_dialogue_line(&out);
    if cleaned.chars().any(is_cjk) && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust Blowfish (Schneier standard P/S boxes + CS2 LE 32-bit block order)
// ---------------------------------------------------------------------------

pub struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    pub fn new(key: &[u8]) -> Self {
        let mut bf = Self {
            p: BF_INIT_P,
            s: BF_INIT_S,
        };
        if key.is_empty() {
            return bf;
        }
        let mut j = 0usize;
        for i in 0..18 {
            let mut data = 0u32;
            for _ in 0..4 {
                data = (data << 8) | (key[j] as u32);
                j = (j + 1) % key.len();
            }
            bf.p[i] ^= data;
        }
        let mut l = 0u32;
        let mut r = 0u32;
        for i in (0..18).step_by(2) {
            bf.encipher(&mut l, &mut r);
            bf.p[i] = l;
            bf.p[i + 1] = r;
        }
        for k in 0..4 {
            for i in (0..256).step_by(2) {
                bf.encipher(&mut l, &mut r);
                bf.s[k][i] = l;
                bf.s[k][i + 1] = r;
            }
        }
        bf
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let a = ((x >> 24) & 0xFF) as usize;
        let b = ((x >> 16) & 0xFF) as usize;
        let c = ((x >> 8) & 0xFF) as usize;
        let d = (x & 0xFF) as usize;
        (self.s[0][a].wrapping_add(self.s[1][b]) ^ self.s[2][c]).wrapping_add(self.s[3][d])
    }

    pub fn encipher(&self, xl: &mut u32, xr: &mut u32) {
        let mut l = *xl;
        let mut r = *xr;
        for i in 0..16 {
            l ^= self.p[i];
            r ^= self.f(l);
            std::mem::swap(&mut l, &mut r);
        }
        std::mem::swap(&mut l, &mut r);
        r ^= self.p[16];
        l ^= self.p[17];
        *xl = l;
        *xr = r;
    }

    pub fn decipher(&self, xl: &mut u32, xr: &mut u32) {
        let mut l = *xl;
        let mut r = *xr;
        for i in (2..18).rev() {
            l ^= self.p[i];
            r ^= self.f(l);
            std::mem::swap(&mut l, &mut r);
        }
        std::mem::swap(&mut l, &mut r);
        r ^= self.p[1];
        l ^= self.p[0];
        *xl = l;
        *xr = r;
    }

    /// Decrypt `data` in-place in 8-byte blocks using CatSystem2 `CBlowFish` little-endian DWORD order.
    pub fn decrypt_le_bytes(&self, data: &mut [u8]) {
        for chunk in data.chunks_exact_mut(8) {
            let mut xl = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let mut xr = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            self.decipher(&mut xl, &mut xr);
            chunk[0..4].copy_from_slice(&xl.to_le_bytes());
            chunk[4..8].copy_from_slice(&xr.to_le_bytes());
        }
    }

    /// Decrypt `data` in-place in 8-byte blocks using standard big-endian DWORD order.
    pub fn decrypt_be_bytes(&self, data: &mut [u8]) {
        for chunk in data.chunks_exact_mut(8) {
            let mut xl = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let mut xr = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            self.decipher(&mut xl, &mut xr);
            chunk[0..4].copy_from_slice(&xl.to_be_bytes());
            chunk[4..8].copy_from_slice(&xr.to_be_bytes());
        }
    }

    /// Encrypt `data` in-place in 8-byte blocks using CatSystem2 `CBlowFish` little-endian DWORD order.
    pub fn encrypt_le_bytes(&self, data: &mut [u8]) {
        for chunk in data.chunks_exact_mut(8) {
            let mut xl = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let mut xr = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            self.encipher(&mut xl, &mut xr);
            chunk[0..4].copy_from_slice(&xl.to_le_bytes());
            chunk[4..8].copy_from_slice(&xr.to_le_bytes());
        }
    }
}

const BF_INIT_P: [u32; 18] = [
    0x243F_6A88, 0x85A3_08D3, 0x1319_8A2E, 0x0370_7344, 0xA409_3822, 0x299F_31D0,
    0x082E_FA98, 0xEC4E_6C89, 0x4528_21E6, 0x38D0_1377, 0xBE54_66CF, 0x34E9_0C6C,
    0xC0AC_29B7, 0xC97C_50DD, 0x3F84_D5B5, 0xB547_0917, 0x9216_D5D9, 0x8979_FB1B,
];

#[rustfmt::skip]
const BF_INIT_S: [[u32; 256]; 4] = [
    [
        0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7, 0xB8E1AFED, 0x6A267E96, 0xBA7C9045, 0xF12C7F99,
        0x24A19947, 0xB3916CF7, 0x0801F2E2, 0x858EFC16, 0x636920D8, 0x71574E69, 0xA458FEA3, 0xF4933D7E,
        0x0D95748F, 0x728EB658, 0x718BCD58, 0x82154AEE, 0x7B54A41D, 0xC25A59B5, 0x9C30D539, 0x2AF26013,
        0xC5D1B023, 0x286085F0, 0xCA417918, 0xB8DB38EF, 0x8E79DCB0, 0x603A180E, 0x6C9E0E8B, 0xB01E8A3E,
        0xD71577C1, 0xBD314B27, 0x78AF2FDA, 0x55605C60, 0xE65525F3, 0xAA55AB94, 0x57489862, 0x63E81440,
        0x55CA396A, 0x2AAB10B6, 0xB4CC5C34, 0x1141E8CE, 0xA15486AF, 0x7C72E993, 0xB3EE1411, 0x636FBC2A,
        0x2BA9C55D, 0x741831F6, 0xCE5C3E16, 0x9B87931E, 0xAFD6BA33, 0x6C24CF5C, 0x7A325381, 0x28958677,
        0x3B8F4898, 0x6B4BB9AF, 0xC4BFE81B, 0x66282193, 0x61D809CC, 0xFB21A991, 0x487CAC60, 0x5DEC8032,
        0xEF845D5D, 0xE98575B1, 0xDC262302, 0xEB651B88, 0x23893E81, 0xD396ACC5, 0x0F6D6FF3, 0x83F44239,
        0x2E0B4482, 0xA4842004, 0x69C8F04A, 0x9E1F9B5E, 0x21C66842, 0xF6E96C9A, 0x670C9C61, 0xABD388F0,
        0x6A51A0D2, 0xD8542F68, 0x960FA728, 0xAB5133A3, 0x6EEF0B6C, 0x137A3BE4, 0xBA3BF050, 0x7EFB2A98,
        0xA1F1651D, 0x39AF0176, 0x66CA593E, 0x82430E88, 0x8CEE8619, 0x456F9FB4, 0x7D84A5C3, 0x3B8B5EBE,
        0xE06F75D8, 0x85C12073, 0x401A449F, 0x56C16AA6, 0x4ED3AA62, 0x363F7706, 0x1BFEDF72, 0x429B023D,
        0x37D0D724, 0xD00A1248, 0xDB0FEAD3, 0x49F1C09B, 0x075372C9, 0x80991B7B, 0x25D479D8, 0xF6E8DEF7,
        0xE3FE501A, 0xB6794C3B, 0x976CE0BD, 0x04C006BA, 0xC1A94FB6, 0x409F60C4, 0x5E5C9EC2, 0x196A2463,
        0x68FB6FAF, 0x3E6C53B5, 0x1339B2EB, 0x3B52EC6F, 0x6DFC511F, 0x9B30952C, 0xCC814544, 0xAF5EBD09,
        0xBEE3D004, 0xDE334AFD, 0x660F2807, 0x192E4BB3, 0xC0CBA857, 0x45C8740F, 0xD20B5F39, 0xB9D3FBDB,
        0x5579C0BD, 0x1A60320A, 0xD6A100C6, 0x402C7279, 0x679F25FE, 0xFB1FA3CC, 0x8EA5E9F8, 0xDB3222F8,
        0x3C7516DF, 0xFD616B15, 0x2F501EC8, 0xAD0552AB, 0x323DB5FA, 0xFD238760, 0x53317B48, 0x3E00DF82,
        0x9E5C57BB, 0xCA6F8CA0, 0x1A87562E, 0xDF1769DB, 0xD542A8F6, 0x287EFFC3, 0xAC6732C6, 0x8C4F5573,
        0x695B27B0, 0xBBCA58C8, 0xE1FFA35D, 0xB8F011A0, 0x10FA3D98, 0xFD2183B8, 0x4AFCB56C, 0x2DD1D35B,
        0x9A53E479, 0xB6F84565, 0xD28E49BC, 0x4BFB9790, 0xE1DDF2DA, 0xA4CB7E33, 0x62FB1341, 0xCEE4C6E8,
        0xEF20CADA, 0x36774C01, 0xD07E9EFE, 0x2BF11FB4, 0x95DBDA4D, 0xAE909198, 0xEAAD8E71, 0x6B93D5A0,
        0xD08ED1D0, 0xAFC725E0, 0x8E3C5B2F, 0x8E7594B7, 0x8FF6E2FB, 0xF2122B64, 0x8888B812, 0x900DF01C,
        0x4FAD5EA0, 0x688FC31C, 0xD1CFF191, 0xB3A8C1AD, 0x2F2F2218, 0xBE0E1777, 0xEA752DFE, 0x8B021FA1,
        0xE5A0CC0F, 0xB56F74E8, 0x18ACF3D6, 0xCE89E299, 0xB4A84FE0, 0xFD13E0B7, 0x7CC43B81, 0xD2ADA8D9,
        0x165FA266, 0x80957705, 0x93CC7314, 0x211A1477, 0xE6AD2065, 0x77B5FA86, 0xC75442F5, 0xFB9D35CF,
        0xEBCDAF0C, 0x7B3E89A0, 0xD6411BD3, 0xAE1E7E49, 0x00250E2D, 0x2071B35E, 0x226800BB, 0x57B8E0AF,
        0x2464369B, 0xF009B91E, 0x5563911D, 0x59DFA6AA, 0x78C14389, 0xD95A537F, 0x207D5BA2, 0x02E5B9C5,
        0x83260376, 0x6295CFA9, 0x11C81968, 0x4E734A41, 0xB3472DCA, 0x7B14A94A, 0x1B510052, 0x9A532915,
        0xD60F573F, 0xBC9BC6E4, 0x2B60A476, 0x81E67400, 0x08BA6FB5, 0x571BE91F, 0xF296EC6B, 0x2A0DD915,
        0xB6636521, 0xE7B9F9B6, 0xFF34052E, 0xC5855664, 0x53B02D5D, 0xA99F8FA1, 0x08BA4799, 0x6E85076A,
    ],
    [
        0x4B7A70E9, 0xB5B32944, 0xDB75092E, 0xC4192623, 0xAD6EA6B0, 0x49A7DF7D, 0x9CEE60B8, 0x8FEDB266,
        0xECAA8C71, 0x699A17FF, 0x5664526C, 0xC2B19EE1, 0x193602A5, 0x75094C29, 0xA0591340, 0xE4183A3E,
        0x3F54989A, 0x5B429D65, 0x6B8FE4D6, 0x99F73FD6, 0xA1D29C07, 0xEFE830F5, 0x4D2D38E6, 0xF0255DC1,
        0x4CDD2086, 0x8470EB26, 0x6382E9C6, 0x021ECC5E, 0x09686B3F, 0x3EBAEFC9, 0x3C971814, 0x6B6A70A1,
        0x687F3584, 0x52A0E286, 0xB79C5305, 0xAA500737, 0x3E07841C, 0x7FDEAE5C, 0x8E7D44EC, 0x5716F2B8,
        0xB03ADA37, 0xF0500C0D, 0xF01C1F04, 0x0200B3FF, 0xAE0CF51A, 0x3CB574B2, 0x25837A58, 0xDC0921BD,
        0xD19113F9, 0x7CA92FF6, 0x94324773, 0x22F54701, 0x3AE5E581, 0x37C2DADC, 0xC8B57634, 0x9AF3DDA7,
        0xA9446146, 0x0FD0030E, 0xECC8C73E, 0xA4751E41, 0xE238CD99, 0x3BEA0E2F, 0x3280BBA1, 0x183EB331,
        0x4E548B38, 0x4F6DB908, 0x6F420D03, 0xF60A04BF, 0x2CB81290, 0x24977C79, 0x5679B072, 0xBCAF89AF,
        0xDE9A771F, 0xD9930810, 0xB38BAE12, 0xDCCF3F2E, 0x5512721F, 0x2E6B7124, 0x501ADDE6, 0x9F84CD87,
        0x7A584718, 0x7408DA17, 0xBC9F9ABC, 0xE94B7D8C, 0xEC7AEC3A, 0xDB851DFA, 0x63094366, 0xC464C3D2,
        0xEF1C1847, 0x3215D908, 0xDD433B37, 0x24C2BA16, 0x12A14D43, 0x2A65C451, 0x50940002, 0x133AE4DD,
        0x71DFF89E, 0x10314E55, 0x81AC77D6, 0x5F11199B, 0x043556F1, 0xD7A3C76B, 0x3C11183B, 0x5924A509,
        0xF28FE6ED, 0x97F1FBFA, 0x9EBABF2C, 0x1E153C6E, 0x86E34570, 0xEAE96FB1, 0x860E5E0A, 0x5A3E2AB3,
        0x771FE71C, 0x4E3D06FA, 0x2965DCB9, 0x99E71D0F, 0x803E89D6, 0x5266C825, 0x2E4CC978, 0x9C10B36A,
        0xC6150EBA, 0x94E2EA78, 0xA5FC3C53, 0x1E0A2DF4, 0xF2F74EA7, 0x361D2B3D, 0x1939260F, 0x19C27960,
        0x5223A708, 0xF71312B6, 0xEBADFE6E, 0xEAC31F66, 0xE3BC4595, 0xA67BC883, 0xB17F37D1, 0x018CFF28,
        0xC332DDEF, 0xBE6C5AA5, 0x65582185, 0x68AB9802, 0xEECEA50F, 0xDB2F953B, 0x2AEF7DAD, 0x5B6E2F84,
        0x1521B628, 0x29076170, 0xECDD4775, 0x619F1510, 0x13CCA830, 0xEB61BD96, 0x0334FE1E, 0xAA0363CF,
        0xB5735C90, 0x4C70A239, 0xD59E9E0B, 0xCBAADE14, 0xEECC86BC, 0x60622CA7, 0x9CAB5CAB, 0xB2F3846E,
        0x648B1EAF, 0x19BDF0CA, 0xA02369B9, 0x655ABB50, 0x40685A32, 0x3C2AB4B3, 0x319EE9D5, 0xC021B8F7,
        0x9B540B19, 0x875FA099, 0x95F7997E, 0x623D7DA8, 0xF837889A, 0x97E32D77, 0x11ED935F, 0x16681281,
        0x0E358829, 0xC7E61FD6, 0x96DEDFA1, 0x7858BA99, 0x57F584A5, 0x1B227263, 0x9B83C3FF, 0x1AC24696,
        0xCDB30AEB, 0x532E3054, 0x8FD948E4, 0x6DBC3128, 0x58EBF2EF, 0x34C6FFEA, 0xFE28ED61, 0xEE7C3C73,
        0x5D4A14D9, 0xE864B7E3, 0x42105D14, 0x203E13E0, 0x45EEE2B6, 0xA3AAABEA, 0xDB6C4F15, 0xFACB4FD0,
        0xC742F442, 0xEF6ABBB5, 0x654F3B1D, 0x41CD2105, 0xD81E799E, 0x86854DC7, 0xE44B476A, 0x3D816250,
        0xCF62A1F2, 0x5B8D2646, 0xFC8883A0, 0xC1C7B6A3, 0x7F1524C3, 0x69CB7492, 0x47848A0B, 0x5692B285,
        0x095BBF00, 0xAD19489D, 0x1462B174, 0x23820E00, 0x58428D2A, 0x0C55F5EA, 0x1DADF43E, 0x233F7061,
        0x3372F092, 0x8D937E41, 0xD65FECF1, 0x6C223BDB, 0x7CDE3759, 0xCBEE7460, 0x4085F2A7, 0xCE77326E,
        0xA6078084, 0x19F8509E, 0xE8EFD855, 0x61D99735, 0xA969A7AA, 0xC50C06C2, 0x5A04ABFC, 0x800BCADC,
        0x9E447A2E, 0xC3453484, 0xFDD56705, 0x0E1E9EC9, 0xDB73DBD3, 0x105588CD, 0x675FDA79, 0xE3674340,
        0xC5C43465, 0x713E38D8, 0x3D28F89E, 0xF16DFF20, 0x153E21E7, 0x8FB03D4A, 0xE6E39F2B, 0xDB83ADF7,
    ],
    [
        0xE93D5A68, 0x948140F7, 0xF64C261C, 0x94692934, 0x411520F7, 0x7602D4F7, 0xBCF46B2E, 0xD4A20068,
        0xD4082471, 0x3320F46A, 0x43B7D4B7, 0x500061AF, 0x1E39F62E, 0x97244546, 0x14214F74, 0xBF8B8840,
        0x4D95FC1D, 0x96B591AF, 0x70F4DDD3, 0x66A02F45, 0xBFBC09EC, 0x03BD9785, 0x7FAC6DD0, 0x31CB8504,
        0x96EB27B3, 0x55FD3941, 0xDA2547E6, 0xABCA0A9A, 0x28507825, 0x530429F4, 0x0A2C86DA, 0xE9B66DFB,
        0x68DC1462, 0xD7486900, 0x680EC0A4, 0x27A18DEE, 0x4F3FFEA2, 0xE887AD8C, 0xB58CE006, 0x7AF4D6B6,
        0xAACE1E7C, 0xD3375FEC, 0xCE78A399, 0x406B2A42, 0x20FE9E35, 0xD9F385B9, 0xEE39D7AB, 0x3B124E8B,
        0x1DC9FAF7, 0x4B6D1856, 0x26A36631, 0xEAE397B2, 0x3A6EFA74, 0xDD5B4332, 0x6841E7F7, 0xCA7820FB,
        0xFB0AF54E, 0xD8FEB397, 0x454056AC, 0xBA489527, 0x55533A3A, 0x20838D87, 0xFE6BA9B7, 0xD096954B,
        0x55A867BC, 0xA1159A58, 0xCCA92963, 0x99E1DB33, 0xA62A4A56, 0x3F3125F9, 0x5EF47E1C, 0x9029317C,
        0xFDF8E802, 0x04272F70, 0x80BB155C, 0x05282CE3, 0x95C11548, 0xE4C66D22, 0x48C1133F, 0xC70F86DC,
        0x07F9C9EE, 0x41041F0F, 0x404779A4, 0x5D886E17, 0x325F51EB, 0xD59BC0D1, 0xF2BCC18F, 0x41113564,
        0x257B7834, 0x602A9C60, 0xDFF8E8A3, 0x1F636C1B, 0x0E12B4C2, 0x02E1329E, 0xAF664FD1, 0xCAD18115,
        0x6B2395E0, 0x333E92E1, 0x3B240B62, 0xEEBEB922, 0x85B2A20E, 0xE6BA0D99, 0xDE720C8C, 0x2DA2F728,
        0xD0127845, 0x95B794FD, 0x647D0862, 0xE7CCF5F0, 0x5449A36F, 0x877D48FA, 0xC39DFD27, 0xF33E8D1E,
        0x0A476341, 0x992EFF74, 0x3A6F6EAB, 0xF4F8FD37, 0xA812DC60, 0xA1EBDDF8, 0x991BE14C, 0xDB6E6B0D,
        0xC67B5510, 0x6D672C37, 0x2765D43B, 0xDCD0E804, 0xF1290DC7, 0xCC00FFA3, 0xB5390F92, 0x690FED0B,
        0x667B9FFB, 0xCEDB7D9C, 0xA091CF0B, 0xD9155EA3, 0xBB132F88, 0x515BAD24, 0x7B9479BF, 0x763BD6EB,
        0x37392EB3, 0xCC115979, 0x8026E297, 0xF42E312D, 0x6842ADA7, 0xC66A2B3B, 0x12754CCC, 0x782EF11C,
        0x6A124237, 0xB79251E7, 0x06A1BBE6, 0x4BFB6350, 0x1A6B1018, 0x11CAEDFA, 0x3D25BDD8, 0xE2E1C3C9,
        0x44421659, 0x0A121386, 0xD90CEC6E, 0xD5ABEA2A, 0x64AF674E, 0xDA86A85F, 0xBEBFE988, 0x64E4C3FE,
        0x9DBC8057, 0xF0F7C086, 0x60787BF8, 0x6003604D, 0xD1FD8346, 0xF6381FB0, 0x7745AE04, 0xD736FCCC,
        0x83426B33, 0xF01EAB71, 0xB0804187, 0x3C005E5F, 0x77A057BE, 0xBDE8AE24, 0x55464299, 0xBF582E61,
        0x4E58F48F, 0xF2DDFDA2, 0xF474EF38, 0x8789BDC2, 0x5366F9C3, 0xC8B38E74, 0xB475F255, 0x46FCD9B9,
        0x7AEB2661, 0x8B1DDF84, 0x846A0E79, 0x915F95E2, 0x466E598E, 0x20B45770, 0x8CD55591, 0xC902DE4C,
        0xB90BACE1, 0xBB8205D0, 0x11A86248, 0x7574A99E, 0xB77F19B6, 0xE0A9DC09, 0x662D09A1, 0xC4324633,
        0xE85A1F02, 0x09F0BE8C, 0x4A99A025, 0x1D6EFE10, 0x1AB93D1D, 0x0BA5A4DF, 0xA186F20F, 0x2868F169,
        0xDCB7DA83, 0x573906FE, 0xA1E2CE9B, 0x4FCD7F52, 0x50115E01, 0xA70683FA, 0xA002B5C4, 0x0DE6D027,
        0x9AF88C27, 0x773F8641, 0xC3604C06, 0x61A806B5, 0xF0177A28, 0xC0F586E0, 0x006058AA, 0x30DC7D62,
        0x11E69ED7, 0x2338EA63, 0x53C2DD94, 0xC2C21634, 0xBBCBEE56, 0x90BCB6DE, 0xEBFC7DA1, 0xCE591D76,
        0x6F05E409, 0x4B7C0188, 0x39720A3D, 0x7C927C24, 0x86E3725F, 0x724D9DB9, 0x1AC15BB4, 0xD39EB8FC,
        0xED545578, 0x08FCA5B5, 0xD83D7CD3, 0x4DAD0FC4, 0x1E50EF5E, 0xB161E6F8, 0xA28514D9, 0x6C51133C,
        0x6FD5C7E7, 0x56E14EC4, 0x362ABFCE, 0xDDC6C837, 0xD79A3234, 0x92638212, 0x670EFA8E, 0x406000E0,
    ],
    [
        0x3A39CE37, 0xD3FAF5CF, 0xABC27737, 0x5AC52D1B, 0x5CB0679E, 0x4FA33742, 0xD3822740, 0x99BC9BBE,
        0xD5118E9D, 0xBF0F7315, 0xD62D1C7E, 0xC700C47B, 0xB78C1B6B, 0x21A19045, 0xB26EB1BE, 0x6A366EB4,
        0x5748AB2F, 0xBC946E79, 0xC6A376D2, 0x6549C2C8, 0x530FF8EE, 0x468DDE7D, 0xD5730A1D, 0x4CD04DC6,
        0x2939BBDB, 0xA9BA4650, 0xAC9526E8, 0xBE5EE304, 0xA1FAD5F0, 0x6A2D519A, 0x63EF8CE2, 0x9A86EE22,
        0xC089C2B8, 0x43242EF6, 0xA51E03AA, 0x9CF2D0A4, 0x83C061BA, 0x9BE96A4D, 0x8FE51550, 0xBA645BD6,
        0x2826A2F9, 0xA73A3AE1, 0x4BA99586, 0xEF5562E9, 0xC72FEFD3, 0xF752F7DA, 0x3F046F69, 0x77FA0A59,
        0x80E4A915, 0x87B08601, 0x9B09E6AD, 0x3B3EE593, 0xE990FD5A, 0x9E34D797, 0x2CF0B7D9, 0x022B8B51,
        0x96D5AC3A, 0x017DA67D, 0xD1CF3ED6, 0x7C7D2D28, 0x1F9F25CF, 0xADF2B89B, 0x5AD6B472, 0x5A88F54C,
        0xE029AC71, 0xE019A5E6, 0x47B0ACFD, 0xED93FA9B, 0xE8D3C48D, 0x283B57CC, 0xF8D56629, 0x79132E28,
        0x785F0191, 0xED756055, 0xF7960E44, 0xE3D35E8C, 0x15056DD4, 0x88F46DBA, 0x03A16125, 0x0564F0BD,
        0xC3EB9E15, 0x3C9057A2, 0x97271AEC, 0xA93A072A, 0x1B3F6D9B, 0x1E6321F5, 0xF59C66FB, 0x26DCF319,
        0x7533D928, 0xB155FDF5, 0x03563482, 0x8ABA3CBB, 0x28517711, 0xC20AD9F8, 0xABCC5167, 0xCCAD925F,
        0x4DE81751, 0x3830DC8E, 0x379D5862, 0x9320F991, 0xEA7A90C2, 0xFB3E7BCE, 0x5121CE64, 0x774FBE32,
        0xA8B6E37E, 0xC3293D46, 0x48DE5369, 0x6413E680, 0xA2AE0810, 0xDD6DB224, 0x69852DFD, 0x09072166,
        0xB39A460A, 0x6445C0DD, 0x586CDECF, 0x1C20C8AE, 0x5BBEF7DD, 0x1B588D40, 0xCCD2017F, 0x6BB4E3BB,
        0xDDA26A7E, 0x3A59FF45, 0x3E350A44, 0xBCB4CDD5, 0x72EACEA8, 0xFA6484BB, 0x8D6612AE, 0xBF3C6F47,
        0xD29BE463, 0x542F5D9E, 0xAEC2771B, 0xF64E6370, 0x740E0D8D, 0xE75B1357, 0xF8721671, 0xAF537D5D,
        0x4040CB08, 0x4EB4E2CC, 0x34D2466A, 0x0115AF84, 0xE1B00428, 0x95983A1D, 0x06B89FB4, 0xCE6EA048,
        0x6F3F3B82, 0x3520AB82, 0x011A1D4B, 0x277227F8, 0x611560B1, 0xE7933FDC, 0xBB3A792B, 0x344525BD,
        0xA08839E1, 0x51CE794B, 0x2F32C9B7, 0xA01FBAC9, 0xE01CC87E, 0xBCC7D1F6, 0xCF0111C3, 0xA1E8AAC7,
        0x1A908749, 0xD44FBD9A, 0xD0DADECB, 0xD50ADA38, 0x0339C32A, 0xC6913667, 0x8DF9317C, 0xE0B12B4F,
        0xF79E59B7, 0x43F5BB3A, 0xF2D519FF, 0x27D9459C, 0xBF97222C, 0x15E6FC2A, 0x0F91FC71, 0x9B941525,
        0xFAE59361, 0xCEB69CEB, 0xC2A86459, 0x12BAA8D1, 0xB6C1075E, 0xE3056A0C, 0x10D25065, 0xCB03A442,
        0xE0EC6E0E, 0x1698DB3B, 0x4C98A0BE, 0x3278E964, 0x9F1F9532, 0xE0D392DF, 0xD3A0342B, 0x8971F21E,
        0x1B0A7441, 0x4BA3348C, 0xC5BE7120, 0xC37632D8, 0xDF359F8D, 0x9B992F2E, 0xE60B6F47, 0x0FE3F11D,
        0xE54CDA54, 0x1EDAD891, 0xCE6279CF, 0xCD3E7E6F, 0x1618B166, 0xFD2C1D05, 0x848FD2C5, 0xF6FB2299,
        0xF523F357, 0xA6327623, 0x93A83531, 0x56CCCD02, 0xACF08162, 0x5A75EBB5, 0x6E163697, 0x88D273CC,
        0xDE966292, 0x81B949D0, 0x4C50901B, 0x71C65614, 0xE6C6C7BD, 0x327A140A, 0x45E1D006, 0xC3F27B9A,
        0xC9AA53FD, 0x62A80F00, 0xBB25BFE2, 0x35BDD2F6, 0x71126905, 0xB2040222, 0xB6CBCF7C, 0xCD769C2B,
        0x53113EC0, 0x1640E3D3, 0x38ABBD60, 0x2547ADF0, 0xBA38209C, 0xF746CE76, 0x77AFA1C5, 0x20756060,
        0x85CBFE4E, 0x8AE88DD8, 0x7AAAF9B0, 0x4CF9AA7E, 0x1948C25C, 0x02FB8A8C, 0x01C36AE4, 0xD6EBE1F9,
        0x90D4F869, 0xA65CDEA0, 0x3F09252D, 0xC208E69F, 0xB74E6132, 0xCE77E25B, 0x578FDFE3, 0x3AC372E6,
    ],
];
