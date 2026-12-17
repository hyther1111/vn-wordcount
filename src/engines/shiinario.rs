//! Pure-Rust ShiinaRio (`WARC 1.2` / `1.5` / `1.6` / `1.7`) in-memory scanner.
//!
//! Zero hardcoded per-game external key tables:
//! - Detects `*.WAR` archives starting with `"WARC 1."` and `RIO.INI` configuration files.
//! - For `WARC 1.7` (`v2.50`), statically derives the `preTable` (`"Crypt Type ..."`),
//!   8-byte startup patch (`lstrcpyA(preTable + 11, key8)`), `S250` initial hash block, and
//!   48x48 embedded PNG `RegionImage` directly from the unpacked game PE executable in RAM.
//! - Decrypts `WARC 1.7` archive indices via the exact ShiinaRio `Si(a)` + `GammaRand(angle)`
//!   + LCG PRNG + zlib pipeline, and decrypts/decompresses script entries (`*.TXT`, `*.SCN`,
//!   `*.S25`, `*.SRC`) strictly in RAM.
//! - If a specific ShiinaRio executable is heavily packed/DRM-protected so static parameter
//!   derivation is impossible, returns `ScanStatus::EncryptedUnsupported` with a clear diagnostic.

use crate::count::{clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use flate2::read::ZlibDecoder;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct ShiinaRioScanner;

const WARC17_INDEX_OFFSET_XOR: u32 = 0xF182_AD82;
const WARC17_ENTRY_MAGIC_XOR: u32 = 0xFF82_AD82;
const WARC17_INDEX_BUF_SIZE: usize = 0x000E_0000;
const MAX_ENTRY_BYTES: usize = 32 * 1024 * 1024;
const MAX_EXE_BYTES: u64 = 64 * 1024 * 1024;

impl EngineScanner for ShiinaRioScanner {
    fn id(&self) -> &'static str {
        "shiinario"
    }

    fn display_name(&self) -> &'static str {
        "ShiinaRio"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let wars = discover_war_files(game_dir);
        if wars.iter().any(|p| read_war_version(p).is_some()) {
            return Some(EngineConfidence::Exact);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let wars = discover_war_files(game_dir);
        let mut versioned_wars: Vec<(u32, PathBuf)> = wars
            .into_iter()
            .filter_map(|p| read_war_version(&p).map(|v| (v, p)))
            .collect();
        if versioned_wars.is_empty() {
            let mut res = ScanResult::empty(
                game_dir,
                self.id(),
                self.display_name(),
                ScanStatus::EncryptedUnsupported,
            );
            res.notes
                .push("No valid WARC 1.x archives found in ShiinaRio directory".into());
            return Ok(res);
        }

        // Prioritize script/text archives (`*_T.WAR`, `*_S.WAR`, `SCRIPT.WAR`, `DATA.WAR`, or `Arc=` from RIO.INI)
        let rio_arc = read_rio_ini_arc(game_dir);
        versioned_wars.sort_by(|a, b| {
            war_priority(&a.1, rio_arc.as_deref())
                .cmp(&war_priority(&b.1, rio_arc.as_deref()))
                .then_with(|| a.1.cmp(&b.1))
        });

        let pe_params = extract_static_pe_params(game_dir);
        if let Some(ref pp) = pe_params {
            notes.push(format!(
                "Derived ShiinaRio static PE parameters from {} (preTable={}B, patched_key={}, s250_extra={})",
                pp.exe_name,
                pp.pre_table.len(),
                pp.key8_str.as_deref().unwrap_or("default"),
                pp.s250_extra.is_some()
            ));
        }

        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut files_encrypted_skipped = 0usize;
        let mut indices_decrypted = 0usize;
        let mut script_entries_found = 0usize;

        // Check if any archive has text scenario scripts (`.txt`/`.src`); if so, skip binary `.scn` VM archives
        let mut decoded_wars: Vec<(u32, String, PathBuf, Vec<WarcEntry>)> = Vec::new();
        for (ver, war_path) in &versioned_wars {
            let rel = war_path
                .strip_prefix(game_dir)
                .unwrap_or(war_path)
                .to_string_lossy()
                .into_owned();
            let Ok(mut f) = File::open(war_path) else {
                continue;
            };
            let entries = if *ver >= 170 {
                let Some(ref pp) = pe_params else {
                    files_encrypted_skipped += 1;
                    continue;
                };
                match read_warc17_index(&mut f, &pp.pre_table) {
                    Ok(e) => {
                        indices_decrypted += 1;
                        e
                    }
                    Err(_) => {
                        files_encrypted_skipped += 1;
                        continue;
                    }
                }
            } else {
                match read_warc_legacy_index(&mut f, *ver) {
                    Ok(e) => {
                        indices_decrypted += 1;
                        e
                    }
                    Err(_) => {
                        files_encrypted_skipped += 1;
                        continue;
                    }
                }
            };
            decoded_wars.push((*ver, rel, war_path.clone(), entries));
        }

        let any_text_scripts = decoded_wars
            .iter()
            .any(|(_, _, _, entries)| entries.iter().any(|e| is_shiina_text_script_name(&e.name)));

        for (ver, rel, war_path, entries) in &decoded_wars {
            let script_entries: Vec<&WarcEntry> = entries
                .iter()
                .filter(|e| {
                    if any_text_scripts {
                        is_shiina_text_script_name(&e.name)
                    } else {
                        is_shiina_script_name(&e.name)
                    }
                })
                .collect();
            if script_entries.is_empty() {
                continue;
            }

            let Ok(mut f) = File::open(war_path) else {
                continue;
            };

            script_entries_found += script_entries.len();
            let mut war_scanned = 0usize;

            for entry in script_entries {
                if entry.comp_size < 8 || (entry.comp_size as usize) > MAX_ENTRY_BYTES {
                    continue;
                }
                if f.seek(SeekFrom::Start(entry.offset as u64)).is_err() {
                    files_encrypted_skipped += 1;
                    continue;
                }
                let mut raw = vec![0u8; entry.comp_size as usize];
                if f.read_exact(&mut raw).is_err() {
                    files_encrypted_skipped += 1;
                    continue;
                }

                let decoded_bytes = if *ver >= 170 {
                    pe_params
                        .as_ref()
                        .and_then(|pp| decrypt_warc17_entry(&raw, entry, pp))
                } else {
                    decompress_warc_legacy_entry(&raw, entry)
                };

                let Some(payload) = decoded_bytes else {
                    // Tiny uncompressed stub scripts (< 128B without YPK1 compression) carry no dialogue
                    if entry.comp_size < 128 && entry.uncomp_size == entry.comp_size {
                        continue;
                    }
                    files_encrypted_skipped += 1;
                    continue;
                };

                // Reject compiled binary `.scn` files if text is mostly control/replacement bytes
                if entry.name.to_ascii_lowercase().ends_with(".scn")
                    && payload.iter().take(256).filter(|&&b| b == 0).count() > 8
                {
                    continue;
                }
                let text = decode_bytes(&payload, EncodingHint::Auto);
                let before = counter.line_count;
                parse_shiina_script(&entry.name, &text, &mut counter);
                if counter.line_count > before {
                    war_scanned += 1;
                    files_scanned += 1;
                }
            }

            if war_scanned > 0 {
                notes.push(format!(
                    "Parsed {war_scanned} script files from {rel} (WARC {}.{}) in memory",
                    ver / 100,
                    (ver % 100) / 10
                ));
            }
        }

        let status = if counter.total_chars_no_punct > 0 {
            if files_encrypted_skipped > 0 {
                ScanStatus::PartialEncrypted
            } else {
                ScanStatus::Supported
            }
        } else {
            if pe_params.is_none() {
                notes.push(
                    "ShiinaRio WARC archive requires static PE decryption parameters, but no unpacked ShiinaRio executable was found".into(),
                );
            } else if indices_decrypted > 0 && script_entries_found > 0 {
                notes.push(format!(
                    "Decrypted {indices_decrypted} WARC indices ({script_entries_found} script entries found), but entry payload uses per-title S250 ExtraCrypt/VM encryption unavailable statically"
                ));
            }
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

#[derive(Debug, Clone)]
pub struct WarcEntry {
    pub name: String,
    pub offset: u32,
    pub comp_size: u32,
    pub uncomp_size: u32,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct S250ShellcodeParams {
    pub seed: u32,
    pub seed_inc: bool,
    pub loop_len: usize,
    pub key_bytes: Vec<u8>,
    pub post_xor_off: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct S250ExtraParams {
    pub init_h: [u32; 5],
    pub png_rgba_48x48: Vec<u8>,
    pub ypk_xor16: u16,
    pub shellcode: Option<S250ShellcodeParams>,
}

#[derive(Debug, Clone)]
pub struct ShiinaPeParams {
    pub exe_name: String,
    pub pre_table: Vec<u8>,
    pub key8_str: Option<String>,
    pub s250_extra: Option<S250ExtraParams>,
}

fn discover_war_files(game_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("war"))
        {
            out.push(p);
        }
    }
    out.sort();
    out
}

fn read_war_version(path: &Path) -> Option<u32> {
    let mut f = File::open(path).ok()?;
    let mut hdr = [0u8; 8];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..5] != b"WARC " {
        return None;
    }
    let major = (hdr[5] as char).to_digit(10)?;
    if hdr[6] != b'.' {
        return None;
    }
    let minor = (hdr[7] as char).to_digit(10)?;
    Some(major * 100 + minor * 10)
}

fn read_rio_ini_arc(game_dir: &Path) -> Option<String> {
    for name in ["RIO.INI", "rio.ini", "Rio.ini"] {
        let p = game_dir.join(name);
        if let Ok(bytes) = std::fs::read(&p) {
            let text = decode_bytes(&bytes, EncodingHint::ShiftJis);
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("Arc=") {
                    return Some(rest.trim().to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn war_priority(path: &Path, rio_arc: Option<&str>) -> u8 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.ends_with("_t.war") || name.contains("text") || name.contains("script") {
        0
    } else if rio_arc.is_some_and(|a| a == name) || name.ends_with("_s.war") {
        1
    } else if name.ends_with("_d.war") || name == "data.war" {
        2
    } else {
        5
    }
}

fn is_shiina_text_script_name(name: &str) -> bool {
    // Skip deleted/corrupted WARC index slots (first byte 0xE5/0xFF or non-ASCII replacement)
    if name.starts_with('\u{FFFD}') || name.starts_with('?') {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower == "dummy.txt"
        || lower.contains("readme")
        || lower.contains("license")
        || lower.contains("ogg")
        || lower.starts_with("efclib")
        || lower.starts_with("launch")
        || lower.starts_with("plaunch")
        || lower.starts_with("topmenu")
        || lower.starts_with("test")
    {
        return false;
    }
    lower.ends_with(".txt") || lower.ends_with(".src")
}

fn is_shiina_script_name(name: &str) -> bool {
    if is_shiina_text_script_name(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".scn")
        && !lower.starts_with("autoexec")
        && !lower.starts_with("start")
        && !lower.starts_with("system")
}

// ---------------------------------------------------------------------------
// Static PE32 parameter extraction (zero hardcoded per-game keys)
// ---------------------------------------------------------------------------

struct PeSec {
    va: u32,
    raw_off: u32,
    raw_size: u32,
}

fn parse_pe32(pe: &[u8]) -> Option<(u32, Vec<PeSec>)> {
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
        secs.push(PeSec {
            va: u32::from_le_bytes(pe[so + 12..so + 16].try_into().ok()?),
            raw_size: u32::from_le_bytes(pe[so + 16..so + 20].try_into().ok()?),
            raw_off: u32::from_le_bytes(pe[so + 20..so + 24].try_into().ok()?),
        });
    }
    Some((img_base, secs))
}

fn file_off_to_va(img_base: u32, secs: &[PeSec], off: usize) -> Option<u32> {
    let off_u = off as u32;
    for s in secs {
        if off_u >= s.raw_off && off_u < s.raw_off.saturating_add(s.raw_size) {
            return Some(img_base.wrapping_add(s.va).wrapping_add(off_u - s.raw_off));
        }
    }
    None
}

fn va_to_file_off(img_base: u32, secs: &[PeSec], va: u32) -> Option<usize> {
    let rva = va.checked_sub(img_base)?;
    for s in secs {
        if rva >= s.va && rva < s.va.saturating_add(s.raw_size) {
            return Some((s.raw_off + (rva - s.va)) as usize);
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut start = 0usize;
    while start + needle.len() <= haystack.len() {
        let rel = memchr::memchr(needle[0], &haystack[start..=haystack.len() - needle.len()])?;
        let pos = start + rel;
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

/// Statically extract ShiinaRio `preTable`, startup `key8` patch, and optional `S250` ExtraCrypt
/// parameters from an unpacked ShiinaRio PE32 executable in RAM.
pub fn extract_static_pe_params(game_dir: &Path) -> Option<ShiinaPeParams> {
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
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                && std::fs::metadata(p).is_ok_and(|m| m.len() >= 4096 && m.len() <= MAX_EXE_BYTES)
        })
        .collect();
    exes.sort();

    for exe_path in exes {
        let name = exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("unins") || lower.starts_with("setup") {
            continue;
        }
        let Ok(pe) = std::fs::read(&exe_path) else {
            continue;
        };
        if let Some(params) = extract_shiina_params_from_pe(&pe, &name) {
            return Some(params);
        }
    }
    None
}

/// Extract ShiinaRio `WARC 1.7` decryption parameters from raw PE32 executable bytes in RAM.
pub fn extract_shiina_params_from_pe(pe: &[u8], exe_name: &str) -> Option<ShiinaPeParams> {
    let (img_base, secs) = parse_pe32(pe)?;
    let pt_off = find_subslice(pe, b"Crypt Type ")?;
    let nul_rel = memchr::memchr(0, &pe[pt_off..])?;
    if !(20..=256).contains(&nul_rel) {
        return None;
    }
    let mut pre_table = pe[pt_off..pt_off + nul_rel].to_vec();
    let pt_va = file_off_to_va(img_base, &secs, pt_off)?;

    // Look for startup `push <key_va>; push <pt_va + 11>; call lstrcpyA` (`68 XX XX XX XX 68 <pt+11>`)
    let mut key8_str = None;
    let dst_va_bytes = pt_va.wrapping_add(11).to_le_bytes();
    let mut search = 0usize;
    while let Some(rel) = find_subslice(&pe[search..], &dst_va_bytes) {
        let hit = search + rel;
        search = hit + 1;
        if hit >= 6 && pe[hit - 1] == 0x68 && pe[hit - 6] == 0x68 {
            let src_va = u32::from_le_bytes(pe[hit - 5..hit - 1].try_into().ok()?);
            if let Some(src_off) = va_to_file_off(img_base, &secs, src_va) {
                if let Some(klen) = memchr::memchr(0, &pe[src_off..pe.len().min(src_off + 32)]) {
                    if (4..=16).contains(&klen)
                        && pe[src_off..src_off + klen]
                            .iter()
                            .all(|&b| (0x20..=0x7E).contains(&b))
                    {
                        let copy_len = klen.min(pre_table.len().saturating_sub(11));
                        pre_table[11..11 + copy_len]
                            .copy_from_slice(&pe[src_off..src_off + copy_len]);
                        if 11 + copy_len < pre_table.len() {
                            pre_table[11 + copy_len] = b' ';
                        }
                        key8_str = Some(
                            String::from_utf8_lossy(&pe[src_off..src_off + klen]).into_owned(),
                        );
                        break;
                    }
                }
            }
        }
    }

    // Look for embedded 48x48 PNG + S250 struct (`ExtraCrypt` parameters) in `.data`
    let s250_extra = extract_s250_extra_from_pe(pe, img_base, &secs);

    Some(ShiinaPeParams {
        exe_name: exe_name.to_owned(),
        pre_table,
        key8_str,
        s250_extra,
    })
}

fn extract_s250_extra_from_pe(pe: &[u8], img_base: u32, secs: &[PeSec]) -> Option<S250ExtraParams> {
    // 1. Find embedded 48x48 RGBA PNG (`89 50 4E 47 ... IHDR 48x48`)
    const PNG_SIG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x30,
    ];
    let png_off = find_subslice(pe, PNG_SIG)?;
    let iend_rel = find_subslice(&pe[png_off..pe.len().min(png_off + 16_384)], b"IEND")?;
    let png_end = png_off + iend_rel + 8;
    if png_end > pe.len() {
        return None;
    }

    // 2. Locate the 20-byte `S250` initial hash block immediately after the 48x48 PNG
    //    (verify against `push <s250_va>` instruction in `.text` to skip any 4-byte NUL padding)
    let base_off = (png_end + 3) & !3;
    let mut s250_off = base_off;
    for delta in [0usize, 4, 8] {
        let cand = base_off + delta;
        if let Some(va) = file_off_to_va(img_base, secs, cand) {
            let b = va.to_le_bytes();
            let needle = [0x68, b[0], b[1], b[2], b[3]];
            if find_subslice(pe, &needle).is_some() {
                s250_off = cand;
                break;
            }
        }
    }
    if s250_off + 20 > pe.len() {
        return None;
    }
    let mut init_h = [0u32; 5];
    for (i, slot) in init_h.iter_mut().enumerate() {
        *slot = u32::from_le_bytes(pe[s250_off + i * 4..s250_off + i * 4 + 4].try_into().ok()?);
    }

    // 3. Read static 16-bit YPK1 XOR seed sitting 4 bytes before `"WARC 1.7"` in `.data` (default 0x4B4D -> ~0xB4B2)
    let ypk_xor16 = find_subslice(pe, b"WARC 1.7")
        .filter(|&o| o >= 4)
        .map(|o| !u16::from_le_bytes([pe[o - 4], pe[o - 3]]))
        .unwrap_or(0xB4B2);

    // 4. Decode 48x48 RGBA pixels once in RAM
    let png_rgba_48x48 = decode_png_48x48_rgba(&pe[png_off..png_end])?;

    // 5. Statically extract optional YPK1 shellcode (`mode 0x202` XorShift128 + `mode 0x204` dword XOR)
    let shellcode = extract_s250_shellcode_from_pe(pe);

    Some(S250ExtraParams {
        init_h,
        png_rgba_48x48,
        ypk_xor16,
        shellcode,
    })
}

/// Statically locate and parse the embedded ShiinaRio v2.49/v2.50 `YPK\x01` shellcode block in `.data`.
fn extract_s250_shellcode_from_pe(pe: &[u8]) -> Option<S250ShellcodeParams> {
    let mut search = 0usize;
    while let Some(rel) = find_subslice(&pe[search..], b"YPK\x01") {
        let pos = search + rel;
        search = pos + 4;
        if pos < 24 || pos + 16 > pe.len() {
            continue;
        }
        // Standard uncompressed YPK1 shellcode starts directly with zlib `78 DA` or `78 9C`
        if pe[pos + 8] != 0x78 || !matches!(pe[pos + 9], 0xDA | 0x9C | 0x01 | 0x5E) {
            continue;
        }
        let sc_seed = u32::from_le_bytes(pe[pos - 12..pos - 8].try_into().ok()?);
        let sc_comp = u32::from_le_bytes(pe[pos - 4..pos].try_into().ok()?) as usize;
        if !(16..=262_144).contains(&sc_comp) || pos + sc_comp > pe.len() {
            continue;
        }
        let mut dec = ZlibDecoder::new(&pe[pos + 8..pos + sc_comp]);
        let mut sc = Vec::new();
        if dec.read_to_end(&mut sc).is_err() || sc.len() < 0x40 {
            continue;
        }
        // Verify shellcode header jump (`E9 ...`) and hook1 offset at `+0x14`
        if sc[0] != 0xE9 {
            continue;
        }
        let off10 = u32::from_le_bytes(sc[0x10..0x14].try_into().ok()?) as usize;
        let off14 = u32::from_le_bytes(sc[0x14..0x18].try_into().ok()?) as usize;
        if off14 >= sc.len() || off10 >= off14 {
            continue;
        }
        let hook1 = &sc[off14..];

        // Detect `inc esi` (`0x46`) shortly after `mov esi, [reg+0x0C]` (`8B 71 0C` / `8B 72 0C`)
        let seed_inc = find_subslice(hook1, &[0x8B, 0x71, 0x0C])
            .or_else(|| find_subslice(hook1, &[0x8B, 0x72, 0x0C]))
            .is_some_and(|p| hook1[p + 3..(p + 12).min(hook1.len())].contains(&0x46));

        // Detect key slice layout:
        // - v2.50 (`lea edx, [edi + eax]` = `8D 14 07`): key = `sc[off10..off14]`
        // - v2.49 (`mov dl, [eax + edx + 0x10]` = `8A 54 10 10`): key = `sc[0x10..0x10 + off14]` (bounded)
        let key_bytes = if find_subslice(hook1, &[0x8D, 0x14, 0x07]).is_some() {
            sc[off10..off14].to_vec()
        } else {
            let end = (0x10 + off14).min(sc.len());
            sc[0x10..end].to_vec()
        };
        if key_bytes.is_empty() {
            continue;
        }

        // Detect loop bound (`inc edi; cmp edi, imm32` = `47 81 FF <u32>`)
        let loop_len = find_subslice(hook1, &[0x47, 0x81, 0xFF])
            .and_then(|p| hook1.get(p + 3..p + 7))
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
            .filter(|&n| (64..=1024).contains(&n))
            .unwrap_or(0x100);

        // Detect post-inflate dword XOR offset (`xor [eax+off], reg` = `31 88/90 <u32>` near `0x200..0x208`)
        let post_xor_off = find_subslice(hook1, &[0x31, 0x88])
            .or_else(|| find_subslice(hook1, &[0x31, 0x90]))
            .and_then(|p| hook1.get(p + 2..p + 6))
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
            .filter(|&off| (0x100..=0x400).contains(&off));

        return Some(S250ShellcodeParams {
            seed: sc_seed,
            seed_inc,
            loop_len,
            key_bytes,
            post_xor_off,
        });
    }
    None
}

/// Minimal pure-Rust 48x48 8-bit RGB/RGBA PNG decoder (uses `flate2`) returning `48 * 48 * 4` RGBA bytes.
fn decode_png_48x48_rgba(png: &[u8]) -> Option<Vec<u8>> {
    if png.len() < 33 || &png[0..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let width = u32::from_be_bytes(png[16..20].try_into().ok()?) as usize;
    let height = u32::from_be_bytes(png[20..24].try_into().ok()?) as usize;
    let bit_depth = png[24];
    let color_type = png[25];
    if width != 48 || height != 48 || bit_depth != 8 || (color_type != 2 && color_type != 6) {
        return None;
    }
    let bpp = if color_type == 6 { 4 } else { 3 };

    let mut idat = Vec::new();
    let mut pos = 8usize;
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes(png[pos..pos + 4].try_into().ok()?) as usize;
        let ctype = &png[pos + 4..pos + 8];
        let dstart = pos + 8;
        let dend = dstart.saturating_add(len);
        if dend + 4 > png.len() {
            break;
        }
        if ctype == b"IDAT" {
            idat.extend_from_slice(&png[dstart..dend]);
        } else if ctype == b"IEND" {
            break;
        }
        pos = dend + 4;
    }

    let mut dec = ZlibDecoder::new(&idat[..]);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw).ok()?;
    let stride = width * bpp;
    if raw.len() < height * (stride + 1) {
        return None;
    }

    let mut recon = vec![0u8; height * stride];
    for y in 0..height {
        let filter = raw[y * (stride + 1)];
        let row_src = &raw[y * (stride + 1) + 1..y * (stride + 1) + 1 + stride];
        let row_off = y * stride;
        for x in 0..stride {
            let a = if x >= bpp { recon[row_off + x - bpp] } else { 0 };
            let b = if y > 0 { recon[row_off - stride + x] } else { 0 };
            let c = if x >= bpp && y > 0 {
                recon[row_off - stride + x - bpp]
            } else {
                0
            };
            let v = match filter {
                0 => row_src[x],
                1 => row_src[x].wrapping_add(a),
                2 => row_src[x].wrapping_add(b),
                3 => row_src[x].wrapping_add(((a as u16 + b as u16) / 2) as u8),
                4 => row_src[x].wrapping_add(paeth_predictor(a, b, c)),
                _ => return None,
            };
            recon[row_off + x] = v;
        }
    }

    let mut rgba = Vec::with_capacity(48 * 48 * 4);
    for px in recon.chunks_exact(bpp) {
        rgba.push(px[0]);
        rgba.push(px[1]);
        rgba.push(px[2]);
        rgba.push(if bpp == 4 { px[3] } else { 255 });
    }
    Some(rgba)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// ShiinaRio WARC 1.7 exact cryptographic primitives (Si, GammaRand, Decrypt)
// ---------------------------------------------------------------------------

fn sine_integral(x: f64) -> f64 {
    if x < 0.0 {
        return -sine_integral(-x);
    }
    if x <= 18.0 {
        let mut term = x;
        let mut sum = x;
        let x2 = x * x;
        for k in (3..1000).step_by(2) {
            term = -term * x2 / ((k - 1) * k) as f64;
            let prev = sum;
            sum += term / (k as f64);
            if sum == prev {
                break;
            }
        }
        sum
    } else {
        // Optimal-truncation asymptotic series matching ShiinaRio's `0x74E20`
        let mut f = 0.0f64;
        let mut g = 0.0f64;
        let mut fmin = 2.0f64;
        let mut gmin = 2.0f64;
        let mut t = 1.0 / x;
        let mut flag = 0u8;
        let mut k = 1usize;
        while flag != 3 && k < 200 {
            if (flag & 1) == 0 {
                if t.abs() < fmin {
                    fmin = t.abs();
                    f += t;
                } else {
                    flag |= 1;
                }
            }
            t = t * (k as f64) / x;
            if (flag & 2) == 0 {
                if t.abs() < gmin {
                    gmin = t.abs();
                    g += t;
                } else {
                    flag |= 2;
                }
            }
            t = -t * ((k + 1) as f64) / x;
            k += 2;
        }
        std::f64::consts::FRAC_PI_2 - f * x.cos() - g * x.sin()
    }
}

#[inline]
fn lcg_next(seed: &mut u32) -> u32 {
    *seed = seed.wrapping_mul(0x5D58_8B65).wrapping_add(1);
    *seed
}

fn gamma_rand(a: f64, seed: &mut u32) -> i32 {
    let val = if a > 1.0 {
        let s = (2.0 * a - 1.0).sqrt();
        loop {
            let y = loop {
                let x1 = 1.0 - (lcg_next(seed) as f64) * 2.3283064365386963e-10;
                let y1 = (lcg_next(seed) as f64) * 4.6566128730773926e-10 - 1.0;
                if x1 * x1 + y1 * y1 <= 1.0 {
                    break y1 / x1;
                }
            };
            let x = y * s + a - 1.0;
            if x <= 0.0 {
                continue;
            }
            let e_arg = (a - 1.0) * (x / (a - 1.0)).ln() - y * s;
            if e_arg < -50.0 {
                continue;
            }
            let u = (lcg_next(seed) as f64) * 2.3283064365386963e-10;
            if u <= (1.0 + y * y) * e_arg.exp() {
                break x;
            }
        }
    } else {
        let e = std::f64::consts::E;
        let t = e / (a + e);
        loop {
            let u = (lcg_next(seed) as f64) * 2.3283064365386963e-10;
            let (x, p) = if u < t {
                let u2 = (lcg_next(seed) as f64) * 2.3283064365386963e-10;
                let x = u2.powf(1.0 / a);
                (x, (-x).exp())
            } else {
                let u2 = (lcg_next(seed) as f64) * 2.3283064365386963e-10;
                let x = 1.0 - u2.ln();
                (x, x.powf(a - 1.0))
            };
            let u3 = (lcg_next(seed) as f64) * 2.3283064365386963e-10;
            if u3 <= p {
                break x;
            }
        }
    };
    (val * 256.0) as i32
}

/// Core ShiinaRio `WARC 1.7` PRNG decryption.
///
/// When `extra_offset == 0` (index / small entries), computes `(a, b)` from `buf[0..2]` and
/// decrypts `buf[2..buf.len().min(0x400)]`.
/// When `extra_offset == 128` (after S250 `ExtraCrypt`), computes `(a, b)` from `buf[0..2]`,
/// advances the target slice by 128 bytes (`buf[128..]`), and decrypts `buf[130..buf.len().min(0x400)]`.
pub fn warc17_decrypt_block(
    buf: &mut [u8],
    orig_len: u32,
    pre_table: &[u8],
    pre_step_seed: bool,
    key_offset: usize,
    extra_offset: usize,
) {
    if buf.len() < extra_offset + 3 || pre_table.is_empty() {
        return;
    }
    let a = ((buf[0] as i8) ^ (orig_len as i8)) as i32;
    let b = ((buf[1] as i8) ^ ((orig_len >> 1) as i8)) as i32;
    let mut seed = if pre_step_seed {
        orig_len.wrapping_mul(0x5D58_8B65).wrapping_add(1)
    } else {
        orig_len
    };
    seed ^= (sine_integral(a as f64) * 1.0e8) as i32 as u32;

    let mut angle = 0.0f64;
    if (a | b) != 0 {
        let r = ((a * a + b * b) as f64).sqrt();
        angle = ((a as f64) / r).acos() * std::f64::consts::FRAC_1_PI * 180.0;
        if b < 0 {
            angle = 360.0 - angle;
        }
    }
    let g = gamma_rand(angle, &mut seed);
    let mut key_idx = ((g & 0xFF) as usize + key_offset) % pre_table.len();
    let mut idx2 = 0usize;
    let total_limit = (orig_len as usize).min(0x400).min(buf.len());
    let start = extra_offset + 2;
    if start >= total_limit {
        return;
    }

    for slot in &mut buf[start..total_limit] {
        let prev_key = pre_table[key_idx];
        let s = lcg_next(&mut seed);
        let rnd = ((s as f64) * 5.9604644775390625e-8) as i32 as u8;
        let mut v = *slot ^ rnd;
        v = v.rotate_right(1);
        v ^= pre_table[idx2] ^ prev_key;
        *slot = v;
        key_idx = (v as usize) % pre_table.len();
        idx2 += 1;
        if idx2 >= pre_table.len() {
            idx2 = 0;
        }
    }
}

/// Decrypt and parse a `WARC 1.7` archive index table strictly in RAM.
pub fn read_warc17_index<R: Read + Seek>(
    reader: &mut R,
    pre_table: &[u8],
) -> Result<Vec<WarcEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 20 {
        return Err(ScanError::Parse("WARC 1.7 file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 12];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..8] != b"WARC 1.7" {
        return Err(ScanError::Parse("not a WARC 1.7 archive".into()));
    }

    let idx_off = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) ^ WARC17_INDEX_OFFSET_XOR;
    if (idx_off as u64) >= file_len {
        return Err(ScanError::Parse("WARC 1.7 index offset out of bounds".into()));
    }
    let tail_len = (file_len - idx_off as u64).min(WARC17_INDEX_BUF_SIZE as u64) as usize;
    if tail_len <= 10 {
        return Err(ScanError::Parse("WARC 1.7 index tail too small".into()));
    }

    reader.seek(SeekFrom::Start(idx_off as u64))?;
    let mut buf = vec![0u8; WARC17_INDEX_BUF_SIZE];
    reader.read_exact(&mut buf[..tail_len])?;

    warc17_decrypt_block(
        &mut buf,
        WARC17_INDEX_BUF_SIZE as u32,
        pre_table,
        false,
        0,
        0,
    );

    let idx_bytes = idx_off.to_le_bytes();
    for (i, b) in buf[..tail_len].iter_mut().enumerate() {
        *b ^= idx_bytes[i & 3];
    }

    let mut zbuf = vec![0u8; tail_len - 8];
    for (i, b) in zbuf.iter_mut().enumerate() {
        *b = buf[8 + i] ^ 0x55;
    }

    let mut dec = ZlibDecoder::new(&zbuf[..]);
    let mut raw_idx = Vec::new();
    dec.read_to_end(&mut raw_idx)
        .map_err(|e| ScanError::Parse(format!("WARC 1.7 index inflate failed: {e}")))?;

    let mut entries = Vec::with_capacity(raw_idx.len() / 56);
    for rec in raw_idx.chunks_exact(56) {
        // Deleted or decoy WARC 1.7 slots have non-ASCII high bytes (0xE5/0xFF or 0xA0..=0xDF) at byte 0
        if rec[0] == 0 || rec[0] == 0xE5 || rec[0] == 0xFF || (0xA0..=0xDF).contains(&rec[0]) {
            continue;
        }
        let name_end = rec[0..32].iter().position(|&b| b == 0).unwrap_or(32);
        // Reject entries whose raw filename contains non-printable control bytes
        if rec[0..name_end].iter().any(|&b| b < 0x20 || b == 0x7F) {
            continue;
        }
        let name = decode_bytes(&rec[0..name_end], EncodingHint::ShiftJis);
        let offset = u32::from_le_bytes(rec[32..36].try_into().unwrap());
        let comp_size = u32::from_le_bytes(rec[36..40].try_into().unwrap());
        let uncomp_size = u32::from_le_bytes(rec[40..44].try_into().unwrap());
        let flags = u32::from_le_bytes(rec[52..56].try_into().unwrap());
        if !name.is_empty() && (offset as u64).saturating_add(comp_size as u64) <= file_len {
            entries.push(WarcEntry {
                name,
                offset,
                comp_size,
                uncomp_size,
                flags,
            });
        }
    }

    Ok(entries)
}

/// Parse legacy `WARC 1.2` / `1.5` / `1.6` unencrypted or lightly obfuscated archive index.
fn read_warc_legacy_index<R: Read + Seek>(
    reader: &mut R,
    ver: u32,
) -> Result<Vec<WarcEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 16 {
        return Err(ScanError::Parse("WARC file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 16];
    reader.read_exact(&mut hdr)?;

    let raw_off = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let idx_off = if ver >= 150 {
        raw_off ^ WARC17_INDEX_OFFSET_XOR
    } else {
        raw_off
    };
    if (idx_off as u64) >= file_len {
        return Err(ScanError::Parse("legacy WARC index offset out of bounds".into()));
    }
    let tail_len = (file_len - idx_off as u64) as usize;
    if tail_len < 40 || tail_len > 32 * 1024 * 1024 {
        return Err(ScanError::Parse("invalid legacy WARC index length".into()));
    }
    reader.seek(SeekFrom::Start(idx_off as u64))?;
    let mut raw_idx = vec![0u8; tail_len];
    reader.read_exact(&mut raw_idx)?;

    // Legacy WARC 1.2/1.3/1.5 entries: 40 bytes (`16B name + u32 off + u32 comp + u32 uncomp + u64 ts + u32 flags`)
    // or 56 bytes (`32B name + ...`).
    let stride = if raw_idx.len() % 56 == 0 {
        56
    } else if raw_idx.len() % 40 == 0 {
        40
    } else {
        return Err(ScanError::Parse("encrypted or unknown legacy WARC index layout".into()));
    };
    let name_len = if stride == 56 { 32 } else { 16 };

    let mut entries = Vec::new();
    for rec in raw_idx.chunks_exact(stride) {
        let end = rec[0..name_len].iter().position(|&b| b == 0).unwrap_or(name_len);
        let name = decode_bytes(&rec[0..end], EncodingHint::ShiftJis);
        let offset = u32::from_le_bytes(rec[name_len..name_len + 4].try_into().unwrap());
        let comp_size = u32::from_le_bytes(rec[name_len + 4..name_len + 8].try_into().unwrap());
        let uncomp_size = u32::from_le_bytes(rec[name_len + 8..name_len + 12].try_into().unwrap());
        let flags = u32::from_le_bytes(rec[stride - 4..stride].try_into().unwrap());
        if !name.is_empty() && (offset as u64).saturating_add(comp_size as u64) <= file_len {
            entries.push(WarcEntry {
                name,
                offset,
                comp_size,
                uncomp_size,
                flags,
            });
        }
    }
    Ok(entries)
}

fn decrypt_warc17_entry(raw: &[u8], entry: &WarcEntry, pp: &ShiinaPeParams) -> Option<Vec<u8>> {
    if raw.len() < 12 {
        return None;
    }
    let uncomp = u32::from_le_bytes(raw[4..8].try_into().ok()?);
    let magic = u32::from_le_bytes(raw[0..4].try_into().ok()?)
        ^ ((uncomp ^ WARC17_ENTRY_MAGIC_XOR) & 0x00FF_FFFF);
    let magic_bytes = magic.to_le_bytes();

    // Unencrypted raw entry
    if (entry.flags & 0x8000_0000) == 0 && (entry.flags & 0x03) == 0 {
        return Some(raw.to_vec());
    }

    // Standard YPK\x01 zlib-compressed entry
    if &magic_bytes[0..3] == b"YPK" {
        let payload = &raw[8..];
        let is_encrypted = (entry.flags & 0x8000_0000) != 0;

        if !is_encrypted {
            return try_inflate_ypk(payload, uncomp as usize, None);
        }

        // Case A: Small encrypted entries (<= 128 bytes) or WARC 1.7 without S250 ExtraCrypt
        if payload.len() <= 128 || pp.s250_extra.is_none() {
            let xor16 = pp.s250_extra.as_ref().map(|e| e.ypk_xor16);
            for pre_step in [true, false] {
                for k_off in 0..pp.pre_table.len() {
                    let mut buf = payload.to_vec();
                    warc17_decrypt_block(
                        &mut buf,
                        payload.len() as u32,
                        &pp.pre_table,
                        pre_step,
                        k_off,
                        0,
                    );
                    if let Some(out) = try_inflate_ypk(&buf, uncomp as usize, xor16) {
                        return Some(out);
                    }
                }
            }
        }

        // Case B: S250 ExtraCrypt (`payload.len() > 128` and static S250 params extracted from PE):
        //   1. `ExtraCrypt` XORs `payload[4..44]` (40 bytes) using `payload[44..108]` + S250 H[0..5]
        //      + dynamically tinted/alpha-scaled 48x48 BGR PNG CRC32.
        //   2. `warc17_decrypt_block` computes `(a, b)` from `payload[0..2]` and decrypts `payload[130..1024]`.
        //   3. Optional `YPK1` shellcode (`mode 0x202`) XorShift128-XORs `payload[0..loop_len]` when `len >= 0x400`.
        //   4. `YPK1` XORs with `ypk_xor16` (`~0x4B4D = 0xB4B2`) and inflates zlib.
        //   5. Optional `YPK1` shellcode (`mode 0x204`) XORs `out[post_xor_off..+4]` with `sc.seed`.
        if payload.len() > 128 {
            if let Some(ref extra) = pp.s250_extra {
                for swap_flip_hv in [false, true] {
                    let mut base_buf = payload.to_vec();
                    apply_s250_extra_crypt(
                        &mut base_buf[4..],
                        &extra.init_h,
                        &extra.png_rgba_48x48,
                        swap_flip_hv,
                    );
                    for k_off in 0..pp.pre_table.len() {
                        let mut work = base_buf.clone();
                        warc17_decrypt_block(
                            &mut work,
                            payload.len() as u32,
                            &pp.pre_table,
                            true,
                            k_off,
                            128,
                        );
                        if let Some(ref sc) = extra.shellcode {
                            apply_s250_shellcode_202(&mut work, sc);
                        }
                        if let Some(mut out) =
                            try_inflate_ypk(&work, uncomp as usize, Some(extra.ypk_xor16))
                        {
                            if let Some(ref sc) = extra.shellcode {
                                apply_s250_shellcode_204(&mut out, sc);
                            }
                            return Some(out);
                        }
                    }
                }
            }
        }
    }

    None
}

fn apply_s250_shellcode_202(buf: &mut [u8], sc: &S250ShellcodeParams) {
    if buf.len() < 0x400 || sc.key_bytes.is_empty() {
        return;
    }
    let s = if sc.seed_inc {
        sc.seed.wrapping_add(1)
    } else {
        sc.seed
    };
    let mut x = s;
    let mut y = s.wrapping_add(1);
    let mut z = s.wrapping_add(2);
    let mut w = s.wrapping_add(3);
    let key_len = sc.key_bytes.len() as u32;
    let limit = sc.loop_len.min(buf.len());
    for slot in &mut buf[..limit] {
        let t = x ^ (x << 11);
        x = y;
        y = z;
        z = w;
        w = (((w >> 11) ^ t) >> 8) ^ w ^ t;
        *slot ^= sc.key_bytes[(w % key_len) as usize];
    }
}

fn apply_s250_shellcode_204(out: &mut [u8], sc: &S250ShellcodeParams) {
    if out.len() < 0x400 {
        return;
    }
    if let Some(off) = sc.post_xor_off {
        if off + 4 <= out.len() {
            let cur = u32::from_le_bytes(out[off..off + 4].try_into().unwrap());
            out[off..off + 4].copy_from_slice(&(cur ^ sc.seed).to_le_bytes());
        }
    }
}

/// Pure-Rust port of ShiinaRio `0x0F5CF` 48x48 RGBA -> 24-bit BGR tinted/alpha-scaled renderer + IEEE CRC32.
fn render_s250_png_crc32(rgba: &[u8], arg6: u32, arg7: u32, swap_flip_hv: bool) -> u32 {
    let tint_amt = if (arg6 & 0x1000_0000) != 0 {
        (arg6 >> 12) & 0x1FF
    } else {
        0
    };
    let alpha_scale = if (arg6 & 0x0800_0000) != 0 {
        arg6 & 0x1FF
    } else {
        256
    };
    let (t0, t1, t2) = if (arg6 & 0x1000_0000) != 0 {
        ((arg7 >> 16) & 0xFF, (arg7 >> 8) & 0xFF, arg7 & 0xFF)
    } else {
        (0, 0, 0)
    };
    let raw_h = (arg6 & 0x4000_0000) != 0;
    let raw_v = (arg6 & 0x2000_0000) != 0;
    let (flip_h, flip_v) = if swap_flip_hv {
        (raw_v, raw_h)
    } else {
        (raw_h, raw_v)
    };

    let mut dst = [0u8; 48 * 48 * 3];
    for y in 0..48usize {
        let sy = if flip_v { 47 - y } else { y };
        for x in 0..48usize {
            let sx = if flip_h { 47 - x } else { x };
            let si = (sy * 48 + sx) * 4;
            // libpng outputs BGR order (`png_set_bgr`): c0=B, c1=G, c2=R
            let c0 = rgba[si + 2] as u32;
            let c1 = rgba[si + 1] as u32;
            let c2 = rgba[si] as u32;
            let a = rgba[si + 3] as u32;
            let eff_a = (a * alpha_scale) >> 8;

            let blend = |c: u32, t: u32| -> u8 {
                let tinted = ((t.wrapping_sub(c).wrapping_mul(tint_amt) >> 8) as u8)
                    .wrapping_add(c as u8) as u32;
                ((tinted * eff_a) >> 8) as u8
            };

            let di = (y * 48 + x) * 3;
            dst[di] = blend(c0, t0);
            dst[di + 1] = blend(c1, t1);
            dst[di + 2] = blend(c2, t2);
        }
    }
    crc32_ieee(&dst)
}

/// Pure-Rust port of ShiinaRio v2.49/v2.50 `S250` `ExtraCrypt` (`buf` starts at `payload + 4`).
/// Computes the 80-round SHA-1/RIPEMD hybrid over `buf[0x28..0x68]`, combines with Windows
/// FILETIME-to-SYSTEMTIME conversion and the dynamically rendered 48x48 PNG CRC32, and XORs `buf[0..40]`.
fn apply_s250_extra_crypt(buf: &mut [u8], init_h: &[u32; 5], png_rgba: &[u8], swap_flip_hv: bool) {
    if buf.len() < 0x68 || png_rgba.len() < 48 * 48 * 4 {
        return;
    }
    let mut w = [0u32; 80];
    for i in 0..16 {
        let p = 0x28 + i * 4;
        w[i] = u32::from_be_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let mut a = init_h[0];
    let mut b = init_h[1];
    let mut c = init_h[2];
    let mut d = init_h[3];
    let mut e = init_h[4];

    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=15 => (b ^ c ^ d, 0x0000_0000u32),
            16..=31 => ((b & c) | (!b & d), 0x5A82_7999u32),
            32..=47 => ((b | !c) ^ d, 0x6ED9_EBA1u32),
            48..=63 => ((b & d) | (c & !d), 0x8F1B_BCDC),
            _ => (b ^ (c | !d), 0xA953_FD4E),
        };
        let tmp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(wi)
            .wrapping_add(k);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = tmp;
    }

    let h0 = init_h[0].wrapping_add(a);
    let h1 = init_h[1].wrapping_add(b);
    let h2 = init_h[2].wrapping_add(c);
    let h3 = init_h[3].wrapping_add(d);
    let h4 = init_h[4].wrapping_add(e);

    // Compute dynamic 48x48 PNG render CRC32 from `buf[0x28..0x30]`
    let mut arg6 = u32::from_le_bytes(buf[0x28..0x2C].try_into().unwrap()) | 0x8000_0000;
    if (arg6 & 0x7800_0000) == 0 {
        arg6 |= 0x9800_0000;
    }
    let arg7 = u32::from_le_bytes(buf[0x2C..0x30].try_into().unwrap()) & 0x00FF_FFFF;
    let png_crc = render_s250_png_crc32(png_rgba, arg6, arg7, swap_flip_hv);

    // Compute Windows FileTimeToSystemTime purely in RAM (epoch 1601-01-01, 100ns ticks)
    // Exact ShiinaRio mapping: `dwLowDateTime = h1`, `dwHighDateTime = h0 & 0x7FFF_FFFF`
    let ft_lo = h1;
    let ft_hi = h0 & 0x7FFF_FFFF;
    let st = filetime_to_systemtime_words(((ft_hi as u64) << 32) | (ft_lo as u64));
    let st_d0 = (st[0] as u32) | ((st[1] as u32) << 16);
    let st_d2 = (st[4] as u32) | ((st[5] as u32) << 16);
    let st_d3 = (st[6] as u32) | ((st[7] as u32) << 16);

    let prod_hi = (((h3 as i32 as i64).wrapping_mul(h2 as i32 as i64)) >> 8) as u32;
    let d6 = png_crc.wrapping_add(prod_hi);

    let key_dwords: [u32; 10] = [h0, h1, h2, h3, h4, st_d0, d6, st_d2, st_d3, prod_hi];
    for (i, &kd) in key_dwords.iter().enumerate() {
        let off = i * 4;
        let cur = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        buf[off..off + 4].copy_from_slice(&(cur ^ kd).to_le_bytes());
    }
}

/// Pure-Rust equivalent of Win32 `FileTimeToSystemTime` returning `[year, month, dow, day, hour, min, sec, ms]`.
fn filetime_to_systemtime_words(ft: u64) -> [u16; 8] {
    let total_ms = ft / 10_000;
    let ms = (total_ms % 1000) as u16;
    let total_sec = total_ms / 1000;
    let sec = (total_sec % 60) as u16;
    let total_min = total_sec / 60;
    let min = (total_min % 60) as u16;
    let total_hr = total_min / 60;
    let hour = (total_hr % 24) as u16;
    let mut days = (total_hr / 24) as i64;
    let dow = ((days + 1) % 7) as u16; // 1601-01-01 was Monday (1)

    // Civil date from days since 1601-01-01 (Howard Hinnant's exact algorithm shifted to 1601)
    // Days from 0000-03-01 to 1601-01-01 = 4 * 146_097 + 306 = 584_694
    days += 584_694;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u16;
    if month <= 2 {
        year += 1;
    }
    [year as u16, month, dow, day, hour, min, sec, ms]
}

fn xor_ypk1_bytes(buf: &[u8], x0: u8, x1: u8) -> Vec<u8> {
    // Exact match to ShiinaRio `0x75FF0` YPK1 XOR loop:
    // XORs full 4-byte dwords with `[x0, x1, x0, x1]`, then XORs any remaining 1..3 tail bytes with `x0`!
    let mut out = vec![0u8; buf.len()];
    let full = buf.len() & !3;
    for i in (0..full).step_by(4) {
        out[i] = buf[i] ^ x0;
        out[i + 1] = buf[i + 1] ^ x1;
        out[i + 2] = buf[i + 2] ^ x0;
        out[i + 3] = buf[i + 3] ^ x1;
    }
    for i in full..buf.len() {
        out[i] = buf[i] ^ x0;
    }
    out
}

fn try_inflate_ypk(buf: &[u8], expected_uncomp: usize, known_xor16: Option<u16>) -> Option<Vec<u8>> {
    if buf.len() < 6 {
        return None;
    }
    // 1. Direct zlib
    if buf[0] == 0x78 && matches!(buf[1], 0xDA | 0x9C | 0x01 | 0x5E) {
        let mut dec = ZlibDecoder::new(buf);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && (expected_uncomp == 0 || out.len() == expected_uncomp) {
            return Some(out);
        }
    }
    // 2. Known static 16-bit YPK1 XOR key (`~[0x4D452C]`, e.g. 0xB4B2) — fast path
    if let Some(xk) = known_xor16 {
        let [x0, x1] = xk.to_le_bytes();
        let z0 = buf[0] ^ x0;
        let z1 = buf[1] ^ x1;
        if z0 == 0x78 && matches!(z1, 0xDA | 0x9C | 0x01 | 0x5E) {
            let xored = xor_ypk1_bytes(buf, x0, x1);
            let mut dec = ZlibDecoder::new(&xored[..]);
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_ok()
                && (expected_uncomp == 0 || out.len() == expected_uncomp)
            {
                return Some(out);
            }
        }
        return None;
    }
    // 3. Fallback: derive 16-bit XOR from standard zlib headers when no static key was found
    for &[z0, z1] in &[[0x78u8, 0xDA], [0x78, 0x9C], [0x78, 0x01], [0x78, 0x5E]] {
        let x0 = buf[0] ^ z0;
        let x1 = buf[1] ^ z1;
        let xored = xor_ypk1_bytes(buf, x0, x1);
        let mut dec = ZlibDecoder::new(&xored[..]);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && (expected_uncomp == 0 || out.len() == expected_uncomp) {
            return Some(out);
        }
    }
    None
}

fn decompress_warc_legacy_entry(raw: &[u8], entry: &WarcEntry) -> Option<Vec<u8>> {
    if (entry.flags & 0x8000_0000) != 0 {
        return None;
    }
    if raw.len() >= 8 && &raw[0..3] == b"YPK" {
        let uncomp = u32::from_le_bytes(raw[4..8].try_into().ok()?) as usize;
        return try_inflate_ypk(&raw[8..], uncomp, None);
    }
    if entry.comp_size == entry.uncomp_size {
        return Some(raw.to_vec());
    }
    None
}

/// Extract clean dialogue and narration from ShiinaRio `.TXT` / `.SRC` / `.SCN` script text.
pub fn parse_shiina_script(_name: &str, text: &str, counter: &mut TextCounter) {
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Skip ShiinaRio script directives, comments, labels, and commands
        if trimmed.starts_with(';')
            || trimmed.starts_with("//")
            || trimmed.starts_with('$')
            || trimmed.starts_with(':')
            || trimmed.starts_with('*')
            || trimmed.starts_with('#')
            || trimmed.starts_with('@')
            || trimmed.starts_with('[')
        {
            continue;
        }
        // Strip leading speaker tag `【Speaker】「Dialogue」`
        let mut line = trimmed;
        if let Some(after) = line.strip_prefix('【') {
            if let Some((speaker, rest)) = after.split_once('】') {
                if speaker.chars().count() <= 12 {
                    line = rest.trim();
                }
            }
        }
        if line.is_empty() {
            continue;
        }
        let cleaned = clean_dialogue_line(line);
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.chars().any(is_cjk) {
            if is_likely_dialogue(&cleaned) {
                counter.push_line(&cleaned);
            }
        } else if cleaned.split_whitespace().count() >= 3 && is_likely_dialogue(&cleaned) {
            counter.push_line(&cleaned);
        }
    }
}
