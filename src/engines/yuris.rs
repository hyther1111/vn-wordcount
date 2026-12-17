//! Pure-Rust YU-RIS (`.ypf` archives + `YSTB` bytecode & `scenario/*.txt`) scanner.
//!
//! Features:
//! - In-memory `.ypf` archive parser supporting standard (`v473`/`v480`/`v488`) and `v500`
//!   filename length swap tables, 32-bit and 64-bit offsets, dynamic filename XOR key recovery,
//!   and zlib decompression.
//! - Multi-archive overlay priority (`data.ypf` / `bn.ypf` / `sc.ypf` < `update*.ypf` < `upchs*`/`*patch*.ypf`).
//! - `YSTB` compiled script parser (`ysbin/yst*.ybn`) with automatic 4-byte XOR key recovery via
//!   known-plaintext frequency analysis across bytecode/argument/offset sections (zero external key DB).
//! - Plaintext YU-RIS `scenario/*.txt` parser when uncompiled/patched scenario scripts are present.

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

pub struct YurisScanner;

const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCRIPT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct YpfEntry {
    pub name: String,
    pub file_type: u8,
    pub packed: bool,
    pub uncomp_size: u32,
    pub comp_size: u32,
    pub offset: u64,
}

impl EngineScanner for YurisScanner {
    fn id(&self) -> &'static str {
        "yuris"
    }

    fn display_name(&self) -> &'static str {
        "YU-RIS"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let ypfs = find_ypf_files(game_dir);
        for p in &ypfs {
            if is_valid_ypf_magic(p) {
                return Some(EngineConfidence::Exact);
            }
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut ypf_paths = find_ypf_files(game_dir);
        ypf_paths.sort_by(|a, b| {
            ypf_overlay_priority(a)
                .cmp(&ypf_overlay_priority(b))
                .then_with(|| a.cmp(b))
        });

        let mut winning_ybn: BTreeMap<String, (PathBuf, YpfEntry)> = BTreeMap::new();
        let mut winning_txt: BTreeMap<String, (PathBuf, YpfEntry)> = BTreeMap::new();

        for ypf_path in &ypf_paths {
            if !is_valid_ypf_magic(ypf_path) {
                continue;
            }
            let Ok(mut f) = File::open(ypf_path) else {
                continue;
            };
            let Ok((ver, entries)) = read_ypf_index(&mut f) else {
                continue;
            };
            let mut ybn_cnt = 0usize;
            let mut txt_cnt = 0usize;
            for e in entries {
                let norm = normalize_ypf_path(&e.name);
                if is_story_ybn_path(&norm) {
                    winning_ybn.insert(norm, (ypf_path.clone(), e));
                    ybn_cnt += 1;
                } else if is_story_scenario_txt_path(&norm) {
                    winning_txt.insert(norm, (ypf_path.clone(), e));
                    txt_cnt += 1;
                }
            }
            if ybn_cnt > 0 || txt_cnt > 0 {
                let rel = ypf_path
                    .strip_prefix(game_dir)
                    .unwrap_or(ypf_path)
                    .to_string_lossy()
                    .into_owned();
                notes.push(format!("{rel} (v{ver}): {ybn_cnt} .ybn, {txt_cnt} scenario .txt"));
            }
        }

        let mut open_files: BTreeMap<PathBuf, File> = BTreeMap::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;

        // If the game packs `scenario/*.txt` scripts (e.g., YU-RIS games with loose/patched text scenarios
        // like `候鸟的梦` `sc.ypf` + `upchs.ypf`), prefer `scenario/*.txt` over compiled `ysbin/yst*.ybn`
        // to avoid double-counting and to pick up Chinese text patches cleanly.
        if winning_txt.len() >= 5 {
            let mut raw_txts: Vec<Vec<u8>> = Vec::new();
            for (_key, (ypf_path, entry)) in &winning_txt {
                if let Some(blob) = read_cached_entry(&mut open_files, ypf_path, entry) {
                    raw_txts.push(blob);
                }
            }
            if !raw_txts.is_empty() {
                let sample_refs: Vec<&[u8]> = raw_txts
                    .iter()
                    .take(40)
                    .map(|v| {
                        let n = v.len().min(4096);
                        &v[..n]
                    })
                    .collect();
                let enc = detect_legacy_encoding_for_corpus(&sample_refs);
                notes.push(format!(
                    "Scanned {} YU-RIS scenario .txt scripts ({})",
                    raw_txts.len(),
                    enc.name()
                ));
                for blob in &raw_txts {
                    let decoded = decode_yuris_bytes(blob, enc);
                    for line in extract_yuris_txt_dialogue(&decoded) {
                        counter.push_line(&line);
                    }
                    files_scanned += 1;
                }
            }
        }

        // Otherwise (standard YU-RIS games with compiled `ysbin/yst*.ybn` bytecode), scan YSTB scripts.
        if counter.total_chars_no_punct == 0 && !winning_ybn.is_empty() {
            let mut ybn_blobs: Vec<(String, Vec<u8>)> = Vec::new();
            for (name, (ypf_path, entry)) in &winning_ybn {
                if let Some(blob) = read_cached_entry(&mut open_files, ypf_path, entry) {
                    if blob.starts_with(b"YSTB") {
                        ybn_blobs.push((name.clone(), blob));
                    }
                }
            }

            if !ybn_blobs.is_empty() {
                // Recover a global consensus 4-byte XOR key across all YSTB scripts in this game,
                // while still allowing per-file override if a patch archive uses a different key.
                let global_key = recover_corpus_ystb_xor_key(&ybn_blobs);
                notes.push(format!(
                    "YSTB recovered XOR key: {:02X} {:02X} {:02X} {:02X}",
                    global_key[0], global_key[1], global_key[2], global_key[3]
                ));

                let mut per_file_raw: Vec<Vec<Vec<u8>>> = Vec::with_capacity(ybn_blobs.len());
                let mut enc_samples: Vec<Vec<u8>> = Vec::new();

                for (_name, blob) in &ybn_blobs {
                    let key = choose_ystb_key_for_file(blob, global_key);
                    let raw_lines = extract_ystb_raw_dialogue_bytes(blob, key);
                    if !raw_lines.is_empty() {
                        for s in raw_lines.iter().take(6) {
                            if enc_samples.len() < 400 {
                                enc_samples.push(s.clone());
                            }
                        }
                        per_file_raw.push(raw_lines);
                        files_scanned += 1;
                    }
                }

                let sample_refs: Vec<&[u8]> = enc_samples.iter().map(|v| v.as_slice()).collect();
                let enc = detect_legacy_encoding_for_corpus(&sample_refs);
                notes.push(format!(
                    "Scanned {files_scanned} YU-RIS YSTB scripts ({})",
                    enc.name()
                ));

                for lines in &per_file_raw {
                    for raw in lines {
                        let decoded = decode_yuris_bytes(raw, enc);
                        let cleaned = clean_yuris_dialogue(&decoded);
                        if !cleaned.is_empty() {
                            counter.push_line(&cleaned);
                        }
                    }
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

fn find_ypf_files(game_dir: &Path) -> Vec<PathBuf> {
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
                .is_some_and(|s| s.eq_ignore_ascii_case("ypf"))
        {
            out.push(entry.into_path());
        }
    }
    out.sort();
    out
}

fn is_valid_ypf_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut m = [0u8; 4];
    f.read_exact(&mut m).is_ok() && &m == b"YPF\0"
}

fn ypf_overlay_priority(path: &Path) -> u32 {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.contains("upchs")
        || name.contains("upcht")
        || name.contains("_cn")
        || name.contains("chs")
        || name.contains("cht")
        || name.contains("patch")
    {
        100
    } else if let Some(rest) = name.strip_prefix("update") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let n = digits.parse::<u32>().unwrap_or(1);
        10 + n
    } else {
        0
    }
}

fn normalize_ypf_path(name: &str) -> String {
    name.replace('\\', "/").to_ascii_lowercase()
}

fn is_story_ybn_path(norm: &str) -> bool {
    if !norm.ends_with(".ybn") {
        return false;
    }
    let fname = norm.rsplit('/').next().unwrap_or(norm);
    // Story scripts are `ystNNNNN.ybn` (skip system tables `yscfg.ybn`, `ysl.ybn`, `ysv.ybn`, `yst_list.ybn`, `yscm.ybn`)
    fname.starts_with("yst") && !fname.contains("list") && fname.len() >= 8
}

fn is_story_scenario_txt_path(norm: &str) -> bool {
    norm.ends_with(".txt") && (norm.starts_with("scenario/") || norm.contains("/scenario/"))
}

fn build_swap_table(pairs: &[(u8, u8)]) -> [u8; 256] {
    let mut t = [0u8; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for &(a, b) in pairs {
        t[a as usize] = b;
        t[b as usize] = a;
    }
    t
}

fn swap_table_standard() -> [u8; 256] {
    build_swap_table(&[
        (0x03, 0x48),
        (0x06, 0x35),
        (0x09, 0x0B),
        (0x0C, 0x10),
        (0x0D, 0x13),
        (0x11, 0x19),
        (0x15, 0x1B),
        (0x1C, 0x1E),
        (0x20, 0x23),
        (0x26, 0x29),
        (0x2C, 0x2F),
        (0x2E, 0x32),
    ])
}

fn swap_table_v500() -> [u8; 256] {
    build_swap_table(&[
        (0x03, 0x48),
        (0x06, 0x35),
        (0x09, 0x0B),
        (0x0C, 0x10),
        (0x0D, 0x13),
        (0x11, 0x18),
        (0x14, 0x2E),
        (0x15, 0x1B),
        (0x1C, 0x1E),
        (0x20, 0x23),
        (0x26, 0x29),
        (0x2C, 0x2F),
    ])
}

fn swap_table_identity() -> [u8; 256] {
    build_swap_table(&[])
}

/// Parse a YU-RIS `.ypf` archive header and entry index in memory.
pub fn read_ypf_index<R: Read + Seek>(reader: &mut R) -> Result<(u32, Vec<YpfEntry>), ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 0x20 {
        return Err(ScanError::Parse("YPF file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 0x20];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..4] != b"YPF\0" {
        return Err(ScanError::Parse("not a YPF archive".into()));
    }
    let version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let count = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    let index_end = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;

    if count == 0 || count > 200_000 || index_end <= 0x20 || index_end as u64 > file_len {
        return Err(ScanError::Parse("invalid YPF header counts/index size".into()));
    }
    let idx_len = index_end - 0x20;
    if idx_len > MAX_INDEX_BYTES {
        return Err(ScanError::Parse("YPF index exceeds safety cap".into()));
    }

    let mut idx = vec![0u8; idx_len];
    reader.read_exact(&mut idx)?;

    let tables: [[u8; 256]; 3] = if version >= 0x1F4 {
        [
            swap_table_v500(),
            swap_table_standard(),
            swap_table_identity(),
        ]
    } else {
        [
            swap_table_standard(),
            swap_table_v500(),
            swap_table_identity(),
        ]
    };

    let tail_sizes: [usize; 2] = if version >= 0x1DE { [22, 18] } else { [18, 22] };

    for tbl in &tables {
        for &tail_sz in &tail_sizes {
            if let Some(entries) = try_parse_ypf_index(&idx, count, file_len, tbl, tail_sz) {
                return Ok((version, entries));
            }
        }
    }

    Err(ScanError::Parse(format!(
        "failed to parse YPF v{version} index ({count} entries)"
    )))
}

fn try_parse_ypf_index(
    idx: &[u8],
    count: usize,
    file_len: u64,
    tbl: &[u8; 256],
    tail_sz: usize,
) -> Option<Vec<YpfEntry>> {
    if idx.len() < 6 {
        return None;
    }
    let nl0 = tbl[(idx[4] ^ 0xFF) as usize] as usize;
    if nl0 < 3 || 5 + nl0 + tail_sz > idx.len() {
        return None;
    }

    // Collect candidate filename XOR keys (inferred from '.' at nl0-4 / nl0-5 plus common YU-RIS keys)
    let mut key_cands = Vec::with_capacity(6);
    if nl0 >= 5 {
        key_cands.push(idx[5 + nl0 - 4] ^ b'.');
    }
    if nl0 >= 6 {
        key_cands.push(idx[5 + nl0 - 5] ^ b'.');
    }
    for &k in &[0xFFu8, 0xC9, 0x40, 0x36, 0x00] {
        if !key_cands.contains(&k) {
            key_cands.push(k);
        }
    }

    for &key in &key_cands {
        let mut pos = 0usize;
        let mut entries = Vec::with_capacity(count);
        let mut ok = true;

        for _ in 0..count {
            if pos + 5 >= idx.len() {
                ok = false;
                break;
            }
            let nl = tbl[(idx[pos + 4] ^ 0xFF) as usize] as usize;
            if nl == 0 || pos + 5 + nl + tail_sz > idx.len() {
                ok = false;
                break;
            }
            let raw_name = &idx[pos + 5..pos + 5 + nl];
            let mut dec_name = Vec::with_capacity(nl);
            for &b in raw_name {
                let d = b ^ key;
                if d < 0x20 {
                    ok = false;
                    break;
                }
                dec_name.push(d);
            }
            if !ok {
                break;
            }

            let tpos = pos + 5 + nl;
            let file_type = idx[tpos];
            let packed_byte = idx[tpos + 1];
            if packed_byte > 1 {
                ok = false;
                break;
            }
            let uncomp_size = u32::from_le_bytes(idx[tpos + 2..tpos + 6].try_into().unwrap());
            let comp_size = u32::from_le_bytes(idx[tpos + 6..tpos + 10].try_into().unwrap());
            let offset = if tail_sz == 22 {
                u64::from_le_bytes(idx[tpos + 10..tpos + 18].try_into().unwrap())
            } else {
                u32::from_le_bytes(idx[tpos + 10..tpos + 14].try_into().unwrap()) as u64
            };
            if offset.saturating_add(comp_size as u64) > file_len {
                ok = false;
                break;
            }

            let name = encoding_rs::SHIFT_JIS.decode(&dec_name).0.into_owned();
            entries.push(YpfEntry {
                name,
                file_type,
                packed: packed_byte != 0,
                uncomp_size,
                comp_size,
                offset,
            });
            pos = tpos + tail_sz;
        }

        if ok && entries.len() == count && pos == idx.len() {
            return Some(entries);
        }
    }

    None
}

/// Read and (if packed) zlib-decompress a single YPF entry strictly in memory.
pub fn read_ypf_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &YpfEntry,
) -> Result<Vec<u8>, ScanError> {
    if (entry.comp_size as usize) > MAX_SCRIPT_BYTES
        || (entry.uncomp_size as usize) > MAX_SCRIPT_BYTES
    {
        return Err(ScanError::Parse("YPF entry exceeds size cap".into()));
    }
    reader.seek(SeekFrom::Start(entry.offset))?;
    let mut raw = vec![0u8; entry.comp_size as usize];
    reader.read_exact(&mut raw)?;

    if !entry.packed {
        return Ok(raw);
    }

    let mut dec = ZlibDecoder::new(raw.as_slice());
    let mut out = Vec::with_capacity(entry.uncomp_size as usize);
    dec.read_to_end(&mut out)
        .map_err(|e| ScanError::Parse(format!("YPF zlib inflate error: {e}")))?;
    Ok(out)
}

fn read_cached_entry(
    open_files: &mut BTreeMap<PathBuf, File>,
    ypf_path: &Path,
    entry: &YpfEntry,
) -> Option<Vec<u8>> {
    if !open_files.contains_key(ypf_path) {
        let f = File::open(ypf_path).ok()?;
        open_files.insert(ypf_path.to_path_buf(), f);
    }
    let f = open_files.get_mut(ypf_path)?;
    read_ypf_entry_bytes(f, entry).ok()
}

/// Parsed YSTB section slices inside a `.ybn` buffer.
struct YstbLayout<'a> {
    code: &'a [u8],
    args: &'a [u8],
    res: &'a [u8],
    offs: &'a [u8],
}

fn parse_ystb_layout(data: &[u8]) -> Option<YstbLayout<'_>> {
    if data.len() < 32 || &data[0..4] != b"YSTB" {
        return None;
    }
    let _ver = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let inst_count = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let code_sz = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let arg_sz = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    let res_sz = u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize;
    let off_sz = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;

    // Standard YSTB v5 (32-byte header + 4 contiguous sections)
    let total = 32usize
        .checked_add(code_sz)?
        .checked_add(arg_sz)?
        .checked_add(res_sz)?
        .checked_add(off_sz)?;
    if total <= data.len() && inst_count > 0 && code_sz > 0 {
        let c_start = 32;
        let a_start = c_start + code_sz;
        let r_start = a_start + arg_sz;
        let o_start = r_start + res_sz;
        return Some(YstbLayout {
            code: &data[c_start..a_start],
            args: &data[a_start..r_start],
            res: &data[r_start..o_start],
            offs: &data[o_start..o_start + off_sz],
        });
    }

    // Legacy YSTB v2/v3/v4 fallback: header[8..12] = code_size, header[12..16] = res_size (no separate arg/off)
    None
}

/// Recover the 4-byte repeating XOR key for a single YSTB file using known-plaintext
/// frequency analysis across its zero-padded `code`, `args`, and `offs` sections.
pub fn recover_ystb_xor_key(data: &[u8]) -> [u8; 4] {
    let Some(layout) = parse_ystb_layout(data) else {
        return [0; 4];
    };
    let mut freq = [[0u32; 256]; 4];
    accumulate_ystb_key_votes(&layout, &mut freq);
    extract_best_key(&freq)
}

fn recover_corpus_ystb_xor_key(files: &[(String, Vec<u8>)]) -> [u8; 4] {
    let mut freq = [[0u32; 256]; 4];
    for (_name, blob) in files {
        if let Some(layout) = parse_ystb_layout(blob) {
            accumulate_ystb_key_votes(&layout, &mut freq);
        }
    }
    extract_best_key(&freq)
}

fn accumulate_ystb_key_votes(layout: &YstbLayout<'_>, freq: &mut [[u32; 256]; 4]) {
    // 1. `code` entries (4 bytes each): bytes 2..3 (upper 16 bits) are almost always 0x00,
    //    and byte 1 (arg_count) is frequently small (0..4).
    for chunk in layout.code.chunks_exact(4) {
        freq[2][chunk[2] as usize] += 4;
        freq[3][chunk[3] as usize] += 4;
    }

    // 2. `args` entries (12 bytes each = 3 dwords: [id:u16, type:u16, res_len:u32, res_off:u32]):
    //    - Bytes 6..7 (high 16 bits of res_len) are ALWAYS 0x0000 for scripts < 64KB
    //    - Bytes 10..11 (high 16 bits of res_off) are almost always 0x0000
    //    - Byte 1 (high byte of arg id) and Byte 3 (high byte of arg type) are almost always 0x00
    //    - The very first arg with res_off == 0 gives ALL 4 bytes of the key directly at [8..12]!
    if layout.args.len() >= 12 {
        let first_off = &layout.args[8..12];
        for lane in 0..4 {
            freq[lane][first_off[lane] as usize] += 25;
        }
    }
    for chunk in layout.args.chunks_exact(12) {
        freq[1][chunk[1] as usize] += 2;
        freq[3][chunk[3] as usize] += 3;
        freq[2][chunk[6] as usize] += 4;
        freq[3][chunk[7] as usize] += 4;
        freq[2][chunk[10] as usize] += 4;
        freq[3][chunk[11] as usize] += 4;
        // Also cast weaker votes on lane 0 (res_len == 0 or res_off == 0 or id == 0)
        freq[0][chunk[0] as usize] += 1;
        freq[0][chunk[4] as usize] += 1;
        freq[0][chunk[8] as usize] += 1;
    }

    // 3. `offs` entries (4-byte line numbers): upper 2 bytes are always 0x0000
    for chunk in layout.offs.chunks_exact(4) {
        freq[2][chunk[2] as usize] += 2;
        freq[3][chunk[3] as usize] += 2;
    }
}

fn extract_best_key(freq: &[[u32; 256]; 4]) -> [u8; 4] {
    let mut key = [0u8; 4];
    for lane in 0..4 {
        let mut best_b = 0u8;
        let mut best_cnt = 0u32;
        for (v, &c) in freq[lane].iter().enumerate() {
            if c > best_cnt {
                best_cnt = c;
                best_b = v as u8;
            }
        }
        key[lane] = best_b;
    }
    key
}

fn choose_ystb_key_for_file(blob: &[u8], global_key: [u8; 4]) -> [u8; 4] {
    let Some(layout) = parse_ystb_layout(blob) else {
        return global_key;
    };
    let local_key = recover_ystb_xor_key(blob);
    let score_global = score_ystb_key(&layout, global_key);
    let score_local = score_ystb_key(&layout, local_key);
    let score_zero = score_ystb_key(&layout, [0; 4]);

    if score_zero > score_global && score_zero >= score_local {
        [0; 4]
    } else if score_local > score_global + 4 {
        local_key
    } else {
        global_key
    }
}

fn score_ystb_key(layout: &YstbLayout<'_>, key: [u8; 4]) -> i64 {
    let mut score = 0i64;
    let res_len = layout.res.len();
    for chunk in layout.args.chunks_exact(12).take(64) {
        let rlen = u32::from_le_bytes([
            chunk[4] ^ key[0],
            chunk[5] ^ key[1],
            chunk[6] ^ key[2],
            chunk[7] ^ key[3],
        ]) as usize;
        let roff = u32::from_le_bytes([
            chunk[8] ^ key[0],
            chunk[9] ^ key[1],
            chunk[10] ^ key[2],
            chunk[11] ^ key[3],
        ]) as usize;
        if rlen <= res_len && roff.saturating_add(rlen) <= res_len {
            score += 2;
            if rlen >= 5 && roff + rlen <= res_len {
                // Check for YU-RIS string expression marker `0x4D <u16_le slen> 0x22`
                let b0 = layout.res[roff] ^ key[roff & 3];
                let b1 = layout.res[roff + 1] ^ key[(roff + 1) & 3];
                let b2 = layout.res[roff + 2] ^ key[(roff + 2) & 3];
                let b3 = layout.res[roff + 3] ^ key[(roff + 3) & 3];
                if b0 == 0x4D && b2 == 0x00 && (b3 == b'"' || b3 == b'\'') && (b1 as usize) + 3 <= rlen
                {
                    score += 6;
                }
            }
        } else {
            score -= 4;
        }
    }
    score
}

/// Decrypt a `YSTB` script's argument & resource sections in RAM and extract raw dialogue byte slices.
pub fn extract_ystb_raw_dialogue_bytes(data: &[u8], key: [u8; 4]) -> Vec<Vec<u8>> {
    let Some(layout) = parse_ystb_layout(data) else {
        return Vec::new();
    };

    // Decrypt `args` and `res` in memory
    let mut args = layout.args.to_vec();
    for (i, b) in args.iter_mut().enumerate() {
        *b ^= key[i & 3];
    }
    let mut res = layout.res.to_vec();
    for (i, b) in res.iter_mut().enumerate() {
        *b ^= key[i & 3];
    }

    let mut out = Vec::new();
    let mut seen_ranges: Vec<(usize, usize)> = Vec::new();

    for chunk in args.chunks_exact(12) {
        let rlen = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
        let roff = u32::from_le_bytes(chunk[8..12].try_into().unwrap()) as usize;
        if rlen < 2 || rlen > 4096 || roff.saturating_add(rlen) > res.len() {
            continue;
        }
        if seen_ranges.last().copied() == Some((roff, rlen)) {
            continue;
        }
        seen_ranges.push((roff, rlen));

        let slice = &res[roff..roff + rlen];
        // Skip YU-RIS bytecode expressions (`M <len> "..."`, `H`, `V`, `B`, `W`, `R`, `L`, `F`, `I`, etc.)
        if is_yuris_expression_arg(slice) {
            continue;
        }
        // Raw text argument: must contain valid multi-byte CJK bytes and no embedded NUL/control noise
        if looks_like_raw_cjk_dialogue_bytes(slice) {
            out.push(slice.to_vec());
        }
    }

    out
}

/// Returns `true` if `slice` is a compiled YU-RIS expression (string literal `0x4D <len> "..."`,
/// integer/float/variable/operator expression) rather than raw dialogue text.
fn is_yuris_expression_arg(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return true;
    }
    // Check `0x4D <u16_le str_len> <quote>` expression string literal
    if slice.len() >= 3 && slice[0] == 0x4D {
        let slen = u16::from_le_bytes([slice[1], slice[2]]) as usize;
        if 3 + slen <= slice.len()
            && (slen == 0
                || (3 < slice.len() && matches!(slice[3], b'"' | b'\'')))
        {
            return true;
        }
    }
    // Common YU-RIS expression opcodes: `B`(0x42)=byte, `W`(0x57)=word, `I`(0x49)=int, `F`(0x46)=float,
    // `H`(0x48)=var, `V`(0x56)=var, `L`(0x4C)=long, `R`(0x52)=ret, `C`(0x43), `S`(0x53)
    if slice.len() >= 3
        && matches!(
            slice[0],
            0x42 | 0x46 | 0x48 | 0x49 | 0x4C | 0x52 | 0x56 | 0x57
        )
    {
        let sub_len = u16::from_le_bytes([slice[1], slice[2]]) as usize;
        if sub_len <= 16 && 3 + sub_len <= slice.len() {
            return true;
        }
    }
    false
}

fn looks_like_raw_cjk_dialogue_bytes(slice: &[u8]) -> bool {
    let mut has_high = false;
    let mut ctrl = 0usize;
    for &b in slice {
        if b >= 0x81 {
            has_high = true;
        } else if b < 0x20 && b != b'\r' && b != b'\n' && b != b'\t' {
            ctrl += 1;
        }
    }
    has_high && ctrl == 0
}

fn decode_yuris_bytes(raw: &[u8], fallback_enc: &'static encoding_rs::Encoding) -> String {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&raw[3..]).into_owned();
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_owned();
    }
    fallback_enc.decode(raw).0.into_owned()
}

/// Extract clean dialogue lines from a plaintext YU-RIS `scenario/*.txt` script.
pub fn extract_yuris_txt_dialogue(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('\\')
            || trimmed.starts_with('@')
            || trimmed.starts_with(';')
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            continue;
        }
        let cleaned = clean_yuris_dialogue(trimmed);
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    out
}

/// Clean YU-RIS inline control tags (`\n`, `<ruby|base>`, `@...`, leading `【Speaker】` or `Speaker「`)
/// and validate with `is_likely_dialogue`.
pub fn clean_yuris_dialogue(raw: &str) -> String {
    let mut s = raw.trim();

    // Strip leading `【Speaker】` tag when followed by spoken text (e.g. `【燕】「不妙...」`)
    if let Some(rest) = s.strip_prefix('【') {
        if let Some(end_idx) = rest.find('】') {
            let after = rest[end_idx + '】'.len_utf8()..].trim();
            if !after.is_empty() {
                s = after;
            } else {
                // Bare speaker tag line like `【燕】`
                return String::new();
            }
        }
    }

    // Strip leading short speaker name immediately before `「` / `『` (e.g. `徹「呼，...」`)
    if let Some(q_idx) = s.find('「').or_else(|| s.find('『')) {
        if q_idx > 0 {
            let prefix = s[..q_idx].trim();
            let prefix_chars = prefix.chars().count();
            let prefix_is_name = prefix_chars <= 10
                && !prefix.chars().any(|c| {
                    matches!(
                        c,
                        '。' | '、' | '，' | '！' | '？' | '…' | '「' | '」' | '『' | '』'
                    )
                });
            if prefix_is_name {
                s = &s[q_idx..];
            }
        }
    }

    // Strip inline YU-RIS control codes: `\n`, `<...>` (keep ruby base if `<base/ruby>` or `<base|ruby>`), `@x`
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if matches!(next, 'n' | 'N' | 'r' | 'R') {
                out.push(' ');
                i += 2;
                continue;
            }
        }
        if c == '<' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&ch| ch == '>') {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                if let Some((base, _ruby)) = inner.split_once('/').or_else(|| inner.split_once('|'))
                {
                    if base.chars().any(is_cjk) {
                        out.push_str(base);
                    }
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
