//! Pure-Rust Entis GLS (`.noa` / `.csx` / `.srcxml`) in-memory scanner.
//!
//! Zero external dependencies or per-game key tables:
//! - Parses Entis GLS `ERISA-Archive file` (`.noa`) `DirEntry` directory trees strictly in RAM.
//! - Decompresses uncompressed (`enc == 0`) and `ERISAN` (`enc == 0x80000010`, Nemesis order-4
//!   arithmetic-coded LZSS) entries in memory.
//! - Parses Cotopha `.csx` (`Cotopha Image file`) `conststr` UTF-16LE string tables (preferring
//!   loose patch overrides such as `mai/sc/script.csx` over archived `script.noa/script.csx`
//!   without double-counting).
//! - Extracts clean story dialogue and narration from Entis `.srcxml` XML scenario scripts.

use crate::count::{clean_dialogue_line, decode_bytes, is_cjk, is_likely_dialogue, EncodingHint, TextCounter};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct EntisScanner;

const ENTIS_MAGIC: &[u8; 8] = b"Entis\x1A\x00\x00";
const MAX_ENTRY_BYTES: usize = 64 * 1024 * 1024;
const MAX_CSX_BYTES: u64 = 128 * 1024 * 1024;

impl EngineScanner for EntisScanner {
    fn id(&self) -> &'static str {
        "entis"
    }

    fn display_name(&self) -> &'static str {
        "Entis GLS"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        let noas = discover_noa_files(game_dir);
        if noas.iter().any(|p| is_entis_noa_file(p)) {
            return Some(EngineConfidence::Exact);
        }
        let csxs = discover_loose_csx_files(game_dir);
        if csxs.iter().any(|p| is_entis_csx_file(p)) {
            return Some(EngineConfidence::Exact);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut files_encrypted_skipped = 0usize;

        // 1. Check loose `.csx` scripts first (e.g. `mai/sc/script.csx` translation patch overrides)
        let loose_csxs: Vec<PathBuf> = discover_loose_csx_files(game_dir)
            .into_iter()
            .filter(|p| is_entis_csx_file(p))
            .collect();

        if !loose_csxs.is_empty() {
            for csx_path in &loose_csxs {
                let len = std::fs::metadata(csx_path).map(|m| m.len()).unwrap_or(0);
                if len == 0 || len > MAX_CSX_BYTES {
                    continue;
                }
                let Ok(bytes) = std::fs::read(csx_path) else {
                    continue;
                };
                let rel = csx_path
                    .strip_prefix(game_dir)
                    .unwrap_or(csx_path)
                    .to_string_lossy()
                    .into_owned();
                if let Some(strings) = parse_csx_conststr(&bytes) {
                    let before = counter.line_count;
                    feed_csx_strings(&strings, &mut counter);
                    if counter.line_count > before {
                        files_scanned += 1;
                        notes.push(format!(
                            "Parsed loose Cotopha script {rel} ({} conststr entries)",
                            strings.len()
                        ));
                    }
                }
            }
        }

        // 2. If no loose `.csx` yielded dialogue, scan `.noa` archives (prioritizing `script.noa` / `patch*.noa`)
        if counter.total_chars_no_punct == 0 {
            let noas = discover_noa_files(game_dir);
            let mut script_noas: Vec<(u8, PathBuf)> = Vec::new();
            for p in noas {
                if !is_entis_noa_file(&p) {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                // Prioritize patch archives (so R18/translation `.srcxml` patches override base scripts
                // without double-counting), then dedicated script/scenario archives, then system.noa.
                let prio = if name.contains("patch") {
                    0
                } else if name == "script.noa" || name.contains("script") || name.contains("scenario") {
                    1
                } else if name == "system.noa" || name.ends_with("sys.noa") {
                    2
                } else {
                    continue;
                };
                script_noas.push((prio, p));
            }
            script_noas.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

            let mut seen_script_names: HashSet<String> = HashSet::new();

            for (_prio, noa_path) in &script_noas {
                let Ok(mut f) = File::open(noa_path) else {
                    continue;
                };
                let Ok(entries) = read_noa_entries(&mut f) else {
                    continue;
                };
                let rel = noa_path
                    .strip_prefix(game_dir)
                    .unwrap_or(noa_path)
                    .to_string_lossy()
                    .into_owned();
                let mut noa_scanned = 0usize;

                // If structured `.srcxml` source scripts are present in this archive, prefer them over
                // compiled `script.csx` so we never double-count compiled + source scripts.
                let has_srcxml = entries
                    .iter()
                    .any(|e| e.name.to_ascii_lowercase().ends_with(".srcxml"));

                // Sort entries by offset to determine compressed byte spans cleanly
                let mut sorted_by_off = entries.clone();
                sorted_by_off.sort_by_key(|e| e.data_offset);
                let file_len = f.seek(SeekFrom::End(0)).unwrap_or(0);

                for idx in 0..sorted_by_off.len() {
                    let entry = &sorted_by_off[idx];
                    let lower_name = entry.name.to_ascii_lowercase();
                    let is_csx = !has_srcxml && lower_name.ends_with(".csx");
                    let is_srcxml = lower_name.ends_with(".srcxml") || lower_name.ends_with(".xml");
                    let is_txt = lower_name.ends_with(".txt") && !lower_name.contains("readme");
                    if !(is_csx || is_srcxml || is_txt) {
                        continue;
                    }
                    if entry.uncompressed_size == 0 || entry.uncompressed_size > MAX_ENTRY_BYTES as u64 {
                        continue;
                    }

                    // Deduplicate by basename so patch `.noa` scripts override base `script.noa`
                    let dedup_key = lower_name
                        .rsplit('/')
                        .next()
                        .unwrap_or(&lower_name)
                        .to_owned();
                    if !seen_script_names.insert(dedup_key) {
                        continue;
                    }

                    let next_off = sorted_by_off
                        .get(idx + 1)
                        .map(|n| n.data_offset)
                        .unwrap_or(file_len)
                        .min(file_len);
                    let comp_span = next_off.saturating_sub(entry.data_offset);

                    let Some(payload) = read_noa_entry_bytes(&mut f, entry, comp_span) else {
                        files_encrypted_skipped += 1;
                        continue;
                    };

                    if is_csx {
                        if let Some(strings) = parse_csx_conststr(&payload) {
                            let before = counter.line_count;
                            feed_csx_strings(&strings, &mut counter);
                            if counter.line_count > before {
                                noa_scanned += 1;
                                files_scanned += 1;
                            }
                        }
                    } else if is_srcxml {
                        let text = decode_bytes(&payload, EncodingHint::Auto);
                        let before = counter.line_count;
                        extract_srcxml_dialogue(&text, &mut counter);
                        if counter.line_count > before {
                            noa_scanned += 1;
                            files_scanned += 1;
                        }
                    } else if is_txt {
                        let text = decode_bytes(&payload, EncodingHint::Auto);
                        let before = counter.line_count;
                        for line in text.lines() {
                            let cleaned = clean_entis_line(line);
                            if !cleaned.is_empty() {
                                counter.push_line(&cleaned);
                            }
                        }
                        if counter.line_count > before {
                            noa_scanned += 1;
                            files_scanned += 1;
                        }
                    }
                }

                if noa_scanned > 0 {
                    notes.push(format!(
                        "Parsed {noa_scanned} script entries from {rel} in memory"
                    ));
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

#[derive(Debug, Clone)]
pub struct NoaEntry {
    pub name: String,
    pub uncompressed_size: u64,
    pub attr: u32,
    pub encode_type: u32,
    pub data_offset: u64,
}

fn discover_noa_files(game_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("noa"))
        {
            out.push(p);
        }
    }
    out.sort();
    out
}

fn discover_loose_csx_files(game_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in WalkDir::new(game_dir)
        .max_depth(4)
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
            .is_some_and(|ext| ext.eq_ignore_ascii_case("csx"))
        {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out
}

fn is_entis_noa_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 64];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    &hdr[0..8] == ENTIS_MAGIC && hdr[16..].starts_with(b"ERISA-Archive")
}

fn is_entis_csx_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 64];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    &hdr[0..8] == ENTIS_MAGIC && hdr[16..].starts_with(b"Cotopha Image")
}

/// Parse an Entis GLS `.noa` (`ERISA-Archive file`) `DirEntry` index in memory.
pub fn read_noa_entries<R: Read + Seek>(reader: &mut R) -> Result<Vec<NoaEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 80 {
        return Err(ScanError::Parse("NOA file too small".into()));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; 64];
    reader.read_exact(&mut hdr)?;
    if &hdr[0..8] != ENTIS_MAGIC || !hdr[16..].starts_with(b"ERISA-Archive") {
        return Err(ScanError::Parse("not an Entis ERISA-Archive .noa".into()));
    }

    let mut out = Vec::new();
    read_noa_dir_at(reader, 64, file_len, "", 0, &mut out)?;
    Ok(out)
}

fn read_noa_dir_at<R: Read + Seek>(
    reader: &mut R,
    dir_rec_off: u64,
    file_len: u64,
    prefix: &str,
    depth: usize,
    out: &mut Vec<NoaEntry>,
) -> Result<(), ScanError> {
    if depth > 8 || dir_rec_off + 16 > file_len {
        return Ok(());
    }
    reader.seek(SeekFrom::Start(dir_rec_off))?;
    let mut rec_hdr = [0u8; 16];
    reader.read_exact(&mut rec_hdr)?;
    if &rec_hdr[0..8] != b"DirEntry" {
        return Err(ScanError::Parse("expected NOA DirEntry record".into()));
    }
    let dir_size = u64::from_le_bytes(rec_hdr[8..16].try_into().unwrap());
    if dir_size < 4 || dir_size > 32 * 1024 * 1024 || dir_rec_off + 16 + dir_size > file_len {
        return Err(ScanError::Parse("invalid NOA DirEntry size".into()));
    }

    let base_off = dir_rec_off + 16;
    let mut buf = vec![0u8; dir_size as usize];
    reader.read_exact(&mut buf)?;

    let count = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;

    for _ in 0..count {
        if pos + 36 > buf.len() {
            break;
        }
        let uncomp_size = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        let attr = u32::from_le_bytes(buf[pos + 8..pos + 12].try_into().unwrap());
        let encode_type = u32::from_le_bytes(buf[pos + 12..pos + 16].try_into().unwrap());
        let rel_off = u64::from_le_bytes(buf[pos + 16..pos + 24].try_into().unwrap());
        // 8 bytes timestamp at pos+24..pos+32
        let extra_len = u32::from_le_bytes(buf[pos + 32..pos + 36].try_into().unwrap()) as usize;
        pos += 36;
        if pos + extra_len + 4 > buf.len() {
            break;
        }
        pos += extra_len;
        let name_len = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + name_len > buf.len() {
            break;
        }
        let raw_name = &buf[pos..pos + name_len];
        pos += name_len;
        let trimmed_raw = match raw_name.iter().position(|&b| b == 0) {
            Some(z) => &raw_name[..z],
            None => raw_name,
        };
        let entry_name = decode_bytes(trimmed_raw, EncodingHint::ShiftJis);
        let full_name = if prefix.is_empty() {
            entry_name
        } else {
            format!("{prefix}/{entry_name}")
        };

        let abs_rec_off = base_off.saturating_add(rel_off);
        if (attr & 0x10) != 0 {
            // Subdirectory: recurse into nested DirEntry
            let _ = read_noa_dir_at(reader, abs_rec_off, file_len, &full_name, depth + 1, out);
        } else {
            // File entry: `abs_rec_off` points to a 16-byte `filedata` record header followed by data
            let data_offset = if abs_rec_off + 16 <= file_len {
                let mut fhdr = [0u8; 8];
                if reader.seek(SeekFrom::Start(abs_rec_off)).is_ok()
                    && reader.read_exact(&mut fhdr).is_ok()
                    && &fhdr == b"filedata"
                {
                    abs_rec_off + 16
                } else {
                    abs_rec_off
                }
            } else {
                abs_rec_off
            };
            out.push(NoaEntry {
                name: full_name,
                uncompressed_size: uncomp_size,
                attr,
                encode_type,
                data_offset,
            });
        }
    }

    Ok(())
}

fn read_noa_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &NoaEntry,
    comp_span: u64,
) -> Option<Vec<u8>> {
    let uncomp = entry.uncompressed_size as usize;
    if uncomp == 0 || uncomp > MAX_ENTRY_BYTES {
        return None;
    }

    match entry.encode_type {
        // Uncompressed raw payload
        0x0000_0000 => {
            reader.seek(SeekFrom::Start(entry.data_offset)).ok()?;
            let mut out = vec![0u8; uncomp];
            reader.read_exact(&mut out).ok()?;
            Some(out)
        }
        // ERISAN (Nemesis arithmetic-coded LZSS, unencrypted)
        0x8000_0010 => {
            // Check if a `filedata` record header sits 16 bytes before `data_offset` for exact comp size
            let comp_len = if entry.data_offset >= 16 {
                let mut fhdr = [0u8; 16];
                if reader.seek(SeekFrom::Start(entry.data_offset - 16)).is_ok()
                    && reader.read_exact(&mut fhdr).is_ok()
                    && &fhdr[0..8] == b"filedata"
                {
                    u64::from_le_bytes(fhdr[8..16].try_into().unwrap())
                } else {
                    comp_span
                }
            } else {
                comp_span
            };
            if comp_len == 0 || comp_len > MAX_ENTRY_BYTES as u64 {
                return None;
            }
            reader.seek(SeekFrom::Start(entry.data_offset)).ok()?;
            let mut comp = vec![0u8; comp_len as usize];
            reader.read_exact(&mut comp).ok()?;
            erisan_decompress(&comp, uncomp)
        }
        // Encrypted (`0xC0000010`) or unsupported codec
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Entis GLS ERISAN (`0x80000010` / Nemesis) Arithmetic-LZSS Decoder
// Ported from the open-source Entis GLS `ERISADecodeContext::DecodeERISANCodeBytes`
// ---------------------------------------------------------------------------

const ERISAN_ESC_CODE: i16 = -1;
const ERISAN_TOTAL_LIMIT: u32 = 0x2000;
const NEMESIS_RING_SIZE: usize = 0x10000;
const NEMESIS_RING_MASK: usize = 0xFFFF;
const NEMESIS_SHIFT_BITS: [u8; 4] = [1, 3, 4, 5];
const NEMESIS_SUB_THRESH: [u16; 4] = [1, 8, 16, 32];
const NEMESIS_MAX_MODELS: usize = 0x800;

#[derive(Clone)]
struct ErisaProbModel {
    total_count: u32,
    symbol_sorts: usize,
    sym: Vec<i16>,
    occur: Vec<u16>,
    sub_occur: [u16; 128],
    sub_model: [i16; 128],
}

impl ErisaProbModel {
    /// Standard `ERISA_PROB_MODEL::Initialize()` (`0..=255` + `ESC (-1)`, each occur=1, total=257).
    fn new_full_257() -> Self {
        let mut sym = Vec::with_capacity(260);
        let mut occur = Vec::with_capacity(260);
        for i in 0..256i16 {
            sym.push(i);
            occur.push(1);
        }
        sym.push(ERISAN_ESC_CODE);
        occur.push(1);
        Self {
            total_count: 257,
            symbol_sorts: 257,
            sym,
            occur,
            sub_occur: [0u16; 128],
            sub_model: [-1i16; 128],
        }
    }

    /// Child context model spawned from `parent`: copies symbols with `(occur >> 4) > 0`
    /// plus `ESC (-1)` with occur=1.
    fn new_child_from(parent: &ErisaProbModel) -> Self {
        let mut sym = Vec::with_capacity(64);
        let mut occur = Vec::with_capacity(64);
        let mut total = 0u32;
        for i in 0..parent.symbol_sorts {
            let s = parent.sym[i];
            let o = parent.occur[i] >> 4;
            if o > 0 && s != ERISAN_ESC_CODE {
                sym.push(s);
                occur.push(o);
                total += o as u32;
            }
        }
        sym.push(ERISAN_ESC_CODE);
        occur.push(1);
        total += 1;
        let sorts = sym.len();
        Self {
            total_count: total,
            symbol_sorts: sorts,
            sym,
            occur,
            sub_occur: [0u16; 128],
            sub_model: [-1i16; 128],
        }
    }

    fn increase_symbol(&mut self, mut idx: usize) {
        self.occur[idx] = self.occur[idx].saturating_add(1);
        self.total_count += 1;
        while idx > 0 && self.occur[idx] > self.occur[idx - 1] {
            self.sym.swap(idx, idx - 1);
            self.occur.swap(idx, idx - 1);
            idx -= 1;
        }
        if self.total_count >= ERISAN_TOTAL_LIMIT {
            self.halve_occur_count();
        }
    }

    fn halve_occur_count(&mut self) {
        let mut total = 0u32;
        for i in 0..self.symbol_sorts {
            let o = (self.occur[i] + 1) >> 1;
            self.occur[i] = o;
            total += o as u32;
        }
        self.total_count = total;
        for sub in &mut self.sub_occur {
            *sub >>= 1;
        }
    }

    fn add_symbol(&mut self, s: i16) {
        if self.symbol_sorts >= 260 {
            return;
        }
        self.sym.push(s);
        self.occur.push(1);
        self.symbol_sorts += 1;
        self.total_count += 1;
    }
}

struct ErisanBitReader<'a> {
    src: &'a [u8],
    pos: usize,
    bit_buf: u8,
    bit_cnt: u8,
    code_reg: u32,
    augend: u32,
}

impl<'a> ErisanBitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        let mut r = Self {
            src,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
            code_reg: 0,
            augend: 0xFFFF,
        };
        // `PrepareToDecodeERISANCode` initializes 32-bit `code_reg` via `GetNBits(32)`
        r.code_reg = r.get_nbits(32);
        r
    }

    #[inline]
    fn get_bit(&mut self) -> u32 {
        if self.bit_cnt == 0 {
            self.bit_buf = if self.pos < self.src.len() {
                let b = self.src[self.pos];
                self.pos += 1;
                b
            } else {
                0
            };
            self.bit_cnt = 8;
        }
        self.bit_cnt -= 1;
        ((self.bit_buf >> self.bit_cnt) & 1) as u32
    }

    #[inline]
    fn get_nbits(&mut self, n: usize) -> u32 {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.get_bit();
        }
        v
    }

    /// Exact port of `ERISADecodeContext::DecodeERISACodeIndex` + symbol update.
    fn decode_symbol(&mut self, model: &mut ErisaProbModel) -> Option<i16> {
        let total = model.total_count;
        if total == 0 || self.augend == 0 {
            return None;
        }
        let acc = (((self.code_reg as u64) * (total as u64)) / (self.augend as u64)) as u32;
        let mut idx = 0usize;
        let mut fs = 0u32;
        while idx < model.symbol_sorts {
            let occ = model.occur[idx] as u32;
            if acc < fs + occ {
                break;
            }
            fs += occ;
            idx += 1;
        }
        if idx >= model.symbol_sorts {
            return None;
        }
        let sym = model.sym[idx];
        let f = model.occur[idx] as u32;

        let sub = (((fs as u64) * (self.augend as u64) + (total as u64 - 1)) / (total as u64)) as u32;
        self.code_reg = self.code_reg.wrapping_sub(sub);
        self.augend = (((f as u64) * (self.augend as u64)) / (total as u64)) as u32;
        if self.augend == 0 {
            return None;
        }
        while (self.augend & 0x8000) == 0 {
            self.code_reg = (self.code_reg << 1) | self.get_bit();
            self.augend <<= 1;
        }

        model.increase_symbol(idx);
        Some(sym)
    }
}

/// Decompress an Entis GLS `ERISAN` (`0x80000010`) Nemesis stream strictly in RAM.
pub fn erisan_decompress(src: &[u8], expected_uncomp: usize) -> Option<Vec<u8>> {
    if src.len() < 4 || expected_uncomp == 0 || expected_uncomp > MAX_ENTRY_BYTES {
        return None;
    }

    let mut br = ErisanBitReader::new(src);

    // Order-4 context tree pool (root = index 0)
    let mut tree: Vec<ErisaProbModel> = Vec::with_capacity(256);
    tree.push(ErisaProbModel::new_full_257());

    let mut phrase_len_model = ErisaProbModel::new_full_257();
    let mut phrase_idx_model = ErisaProbModel::new_full_257();
    let mut run_len_model = ErisaProbModel::new_full_257();

    // 64 KB sliding ring buffer + 4-byte circular history (`hist_idx` = ring pointer mod 4)
    let mut ring = vec![0u8; NEMESIS_RING_SIZE];
    let mut ring_pos = 0usize;
    let mut hist = [0u8; 4];
    let mut hist_pos = 0usize;

    // 256-bucket recent position lookup (256 positions per byte value)
    let mut lookup_pos: Vec<[u32; 256]> = vec![[0u32; 256]; 256];
    let mut lookup_idx = [0usize; 256];

    let mut out = Vec::with_capacity(expected_uncomp);

    let push_byte = |b: u8,
                     out: &mut Vec<u8>,
                     ring: &mut [u8],
                     ring_pos: &mut usize,
                     hist: &mut [u8; 4],
                     hist_pos: &mut usize,
                     lookup_pos: &mut [[u32; 256]],
                     lookup_idx: &mut [usize; 256]| {
        out.push(b);
        hist[*hist_pos & 3] = b;
        *hist_pos = (*hist_pos + 1) & 3;
        let li = lookup_idx[b as usize];
        lookup_pos[b as usize][li] = *ring_pos as u32;
        lookup_idx[b as usize] = (li + 1) & 0xFF;
        ring[*ring_pos] = b;
        *ring_pos = (*ring_pos + 1) & NEMESIS_RING_MASK;
    };

    while out.len() < expected_uncomp {
        // Walk down the context tree using the last up to 4 bytes shifted by NEMESIS_SHIFT_BITS
        let mut cur_node = 0usize;
        let mut depth = 0usize;
        let mut hp = hist_pos;
        while depth < 4 {
            hp = hp.wrapping_sub(1) & 3;
            let key = (hist[hp] >> NEMESIS_SHIFT_BITS[depth]) as usize;
            let next = tree[cur_node].sub_model[key];
            if next < 0 {
                break;
            }
            cur_node = next as usize;
            depth += 1;
        }

        // Decode from `cur_node`; on ESC (-1), fall back directly to root (`tree[0]`)
        let mut sym = br.decode_symbol(&mut tree[cur_node])?;
        if sym == ERISAN_ESC_CODE {
            if cur_node != 0 {
                sym = br.decode_symbol(&mut tree[0])?;
                if sym >= 0 {
                    tree[cur_node].add_symbol(sym);
                }
            }
            if sym == ERISAN_ESC_CODE {
                // Root escaped -> LZSS phrase match or RLE run (or EOF on -1)
                let phrase_idx = br.decode_symbol(&mut phrase_idx_model)?;
                if phrase_idx < 0 {
                    break;
                }
                let (copy_len, mut src_ring_pos) = if phrase_idx == 0 {
                    let rlen = br.decode_symbol(&mut run_len_model)?;
                    if rlen < 0 {
                        break;
                    }
                    (rlen as usize, -1i32)
                } else {
                    let plen = br.decode_symbol(&mut phrase_len_model)?;
                    if plen < 0 {
                        break;
                    }
                    let last_b = ring[ring_pos.wrapping_sub(1) & NEMESIS_RING_MASK] as usize;
                    let slot = lookup_idx[last_b].wrapping_sub(phrase_idx as usize) & 0xFF;
                    let sp = (lookup_pos[last_b][slot].wrapping_add(1)) & (NEMESIS_RING_MASK as u32);
                    (plen as usize, sp as i32)
                };

                let last_byte = ring[ring_pos.wrapping_sub(1) & NEMESIS_RING_MASK];
                for _ in 0..copy_len {
                    if out.len() >= expected_uncomp {
                        break;
                    }
                    let b = if src_ring_pos < 0 {
                        last_byte
                    } else {
                        let c = ring[src_ring_pos as usize];
                        src_ring_pos = ((src_ring_pos as usize + 1) & NEMESIS_RING_MASK) as i32;
                        c
                    };
                    push_byte(
                        b,
                        &mut out,
                        &mut ring,
                        &mut ring_pos,
                        &mut hist,
                        &mut hist_pos,
                        &mut lookup_pos,
                        &mut lookup_idx,
                    );
                }
                continue;
            }
        }

        if !(0..=255).contains(&sym) {
            break;
        }
        let b = sym as u8;
        push_byte(
            b,
            &mut out,
            &mut ring,
            &mut ring_pos,
            &mut hist,
            &mut hist_pos,
            &mut lookup_pos,
            &mut lookup_idx,
        );

        // Opportunistically spawn a child context model (exact Entis GLS Nemesis rule):
        // increment `tree[cur_node].sub_occur[b >> shifts[depth]]`, then re-walk from root up to
        // `depth` and attach `ChildFrom(tree[cur_node])` at the first missing link.
        if tree.len() < NEMESIS_MAX_MODELS && depth < 4 {
            let key = (b >> NEMESIS_SHIFT_BITS[depth]) as usize;
            tree[cur_node].sub_occur[key] = tree[cur_node].sub_occur[key].saturating_add(1);
            if tree[cur_node].sub_occur[key] >= NEMESIS_SUB_THRESH[depth] {
                let mut attach = 0usize;
                let mut d = 0usize;
                let mut p_hp = hist_pos;
                while d <= depth {
                    p_hp = p_hp.wrapping_sub(1) & 3;
                    let k = (hist[p_hp] >> NEMESIS_SHIFT_BITS[d]) as usize;
                    let nxt = tree[attach].sub_model[k];
                    if nxt < 0 {
                        if tree.len() < NEMESIS_MAX_MODELS {
                            let new_id = tree.len() as i16;
                            let child = ErisaProbModel::new_child_from(&tree[cur_node]);
                            tree.push(child);
                            tree[attach].sub_model[k] = new_id;
                        }
                        break;
                    }
                    attach = nxt as usize;
                    d += 1;
                }
            }
        }
    }

    if out.len() == expected_uncomp {
        Some(out)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Cotopha `.csx` (`Cotopha Image file`) `conststr` UTF-16LE parser
// ---------------------------------------------------------------------------

/// Parse the `conststr` UTF-16LE string table from an Entis GLS Cotopha `.csx` image in RAM.
pub fn parse_csx_conststr(csx: &[u8]) -> Option<Vec<String>> {
    if csx.len() < 80 || &csx[0..8] != ENTIS_MAGIC || !csx[16..].starts_with(b"Cotopha Image") {
        return None;
    }

    let mut pos = 64usize;
    while pos + 16 <= csx.len() {
        let rec_id = &csx[pos..pos + 8];
        let rec_size = u64::from_le_bytes(csx[pos + 8..pos + 16].try_into().ok()?) as usize;
        let payload_start = pos + 16;
        let payload_end = payload_start.saturating_add(rec_size);
        if payload_end > csx.len() {
            break;
        }

        if rec_id == b"conststr" {
            return decode_conststr_section(&csx[payload_start..payload_end]);
        }

        pos = payload_end;
    }

    None
}

fn decode_conststr_section(sec: &[u8]) -> Option<Vec<String>> {
    if sec.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes(sec[0..4].try_into().ok()?) as usize;
    if count == 0 || count > 2_000_000 {
        return None;
    }

    let mut out = Vec::with_capacity(count.min(65_536));
    let mut p = 4usize;
    let mut u16_buf = Vec::new();

    for _ in 0..count {
        if p + 4 > sec.len() {
            break;
        }
        let char_len = u32::from_le_bytes(sec[p..p + 4].try_into().ok()?) as usize;
        p += 4;
        let byte_len = char_len.saturating_mul(2);
        if p + byte_len + 4 > sec.len() {
            break;
        }
        if char_len > 0 && char_len <= 32_768 {
            u16_buf.clear();
            u16_buf.reserve(char_len);
            for chunk in sec[p..p + byte_len].chunks_exact(2) {
                u16_buf.push(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
            out.push(String::from_utf16_lossy(&u16_buf));
        } else {
            out.push(String::new());
        }
        p += byte_len;
        let ref_count = u32::from_le_bytes(sec[p..p + 4].try_into().ok()?) as usize;
        p += 4;
        let refs_bytes = ref_count.saturating_mul(4);
        if p + refs_bytes > sec.len() {
            break;
        }
        p += refs_bytes;
    }

    Some(out)
}

fn feed_csx_strings(strings: &[String], counter: &mut TextCounter) {
    for raw in strings {
        let cleaned = clean_entis_line(raw);
        if !cleaned.is_empty() {
            counter.push_line(&cleaned);
        }
    }
}

/// Extract dialogue/narration text from Entis GLS `.srcxml` XML scripts.
pub fn extract_srcxml_dialogue(xml: &str, counter: &mut TextCounter) {
    // Entis `.srcxml` scripts store dialogue in `<msg ... text="..." />` or multilingual
    // `<msg ... text_JA="..." text_ZHTW="..." text_ZHCN="..." text_EN="..." />` attributes,
    // as well as inner text nodes of `<msg>` / `<text>` / `<line>` / `<select>` tags.
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(close_rel) = memchr::memchr(b'>', &bytes[i + 1..]) else {
                break;
            };
            let tag = &xml[i + 1..i + 1 + close_rel];
            let lower_tag = tag.to_ascii_lowercase();
            if lower_tag.starts_with("msg")
                || lower_tag.starts_with("text")
                || lower_tag.starts_with("talk")
                || lower_tag.starts_with("select")
                || lower_tag.starts_with("choice")
                || lower_tag.starts_with("line")
                || lower_tag.starts_with("item")
            {
                let ja = extract_xml_attr(tag, &lower_tag, "text_ja")
                    .or_else(|| extract_xml_attr(tag, &lower_tag, "text_jp"))
                    .map(|v| clean_entis_line(&v))
                    .filter(|s| !s.is_empty());
                let cn = extract_xml_attr(tag, &lower_tag, "text_zhcn")
                    .or_else(|| extract_xml_attr(tag, &lower_tag, "text_zhtw"))
                    .or_else(|| extract_xml_attr(tag, &lower_tag, "text_zh"))
                    .or_else(|| extract_xml_attr(tag, &lower_tag, "text_cn"))
                    .map(|v| clean_entis_line(&v))
                    .filter(|s| !s.is_empty());

                match (ja, cn) {
                    (Some(jp_line), Some(cn_line)) => {
                        counter.push_line(&format!("{cn_line}\n{jp_line}"));
                    }
                    (Some(jp_line), None) => {
                        counter.push_line(&jp_line);
                    }
                    (None, Some(cn_line)) => {
                        counter.push_line(&cn_line);
                    }
                    (None, None) => {
                        let mut matched_any = false;
                        for attr in ["text", "msg", "caption", "str"] {
                            if let Some(val) = extract_xml_attr(tag, &lower_tag, attr) {
                                let cleaned = clean_entis_line(&val);
                                if !cleaned.is_empty() {
                                    counter.push_line(&cleaned);
                                    matched_any = true;
                                }
                            }
                        }
                        if !matched_any {
                            if let Some(en) = extract_xml_attr(tag, &lower_tag, "text_en") {
                                let cleaned = clean_entis_line(&en);
                                if !cleaned.is_empty() {
                                    counter.push_line(&cleaned);
                                }
                            }
                        }
                    }
                }
            }
            i += close_rel + 2;
        } else {
            let next_lt = memchr::memchr(b'<', &bytes[i..])
                .map(|r| i + r)
                .unwrap_or(bytes.len());
            let node_text = xml[i..next_lt].trim();
            if !node_text.is_empty() {
                for line in node_text.lines() {
                    let unesc = unescape_xml(line);
                    let cleaned = clean_entis_line(&unesc);
                    if !cleaned.is_empty() {
                        counter.push_line(&cleaned);
                    }
                }
            }
            i = next_lt;
        }
    }
}

fn extract_xml_attr(tag: &str, lower_tag: &str, attr_name: &str) -> Option<String> {
    let needle = format!("{attr_name}=\"");
    let mut start = 0usize;
    while let Some(rel) = lower_tag[start..].find(&needle) {
        let pos = start + rel;
        // Require whitespace boundary before attribute name so `text="` doesn't match `context="`
        if pos == 0 || lower_tag.as_bytes()[pos - 1].is_ascii_whitespace() {
            let vstart = pos + needle.len();
            let vend = tag[vstart..].find('"')?;
            return Some(unescape_xml(&tag[vstart..vstart + vend]));
        }
        start = pos + 1;
    }
    None
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&#32;", " ")
        .replace("&#10;", " ")
        .replace("&#13;", " ")
        .replace("&#9;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn clean_entis_line(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Reject Entis/Cotopha engine internal markers, compiler messages, and XML parser errors
    if trimmed.starts_with('@')
        || trimmed.starts_with('#')
        || trimmed.starts_with("<!--")
        || trimmed.starts_with("<!ENTITY")
        || trimmed.starts_with("<![CDATA[")
        || trimmed.starts_with("<?")
        || trimmed.starts_with("Label_")
        || trimmed.starts_with("label_")
        || trimmed.contains("@共通")
        || trimmed.contains("で閉じられていません")
        || trimmed.contains("は書庫ファイルではありません")
        || trimmed.contains("を開けませんでした")
        || trimmed.contains("が見つかりません")
        || trimmed.contains("を発見しました")
        || trimmed.contains("に対応しない")
        || trimmed.contains("が定義されていません")
        || trimmed.contains("Initialize ")
        || trimmed.ends_with("おまけH")
        || trimmed.ends_with("おまけh")
    {
        return String::new();
    }

    let stripped = strip_entis_inline_tags(trimmed);
    let cleaned = clean_dialogue_line(&stripped);
    if cleaned.is_empty() {
        return String::new();
    }

    // Reject bare speaker tags (`【キャラ名】` or short unpunctuated single tokens <= 5 chars)
    if let Some(inner) = cleaned.strip_prefix('【').and_then(|s| s.strip_suffix('】')) {
        if inner.chars().count() <= 12 {
            return String::new();
        }
    }

    if cleaned.chars().any(is_cjk) {
        if is_likely_dialogue(&cleaned) {
            cleaned
        } else {
            String::new()
        }
    } else if cleaned.split_whitespace().count() >= 4 && is_likely_dialogue(&cleaned) {
        cleaned
    } else {
        String::new()
    }
}

/// Strip Entis / Cotopha inline dialogue control tags like `\n:`, `\x;heart:`, `\x;heart2:`,
/// `\r;ruby;`, `\c;...;`, etc.
fn strip_entis_inline_tags(s: &str) -> String {
    if !s.contains('\\') && !s.contains(';') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        // Entis `.srcxml` ruby syntax: `;base;reading:` -> keep `base` only
        if chars[i] == ';' {
            if let Some(mid_rel) = chars[i + 1..].iter().position(|&c| c == ';') {
                let mid = i + 1 + mid_rel;
                if let Some(end_rel) = chars[mid + 1..].iter().position(|&c| c == ':') {
                    let end = mid + 1 + end_rel;
                    if mid > i + 1 && end > mid + 1 && (end - i) <= 32 {
                        for &c in &chars[i + 1..mid] {
                            out.push(c);
                        }
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        if chars[i] == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if next == 'n' || next == 'r' {
                // `\n:` or `\n` -> space
                out.push(' ');
                i += 2;
                if i < chars.len() && chars[i] == ':' {
                    i += 1;
                }
                continue;
            }
            if matches!(next, 'x' | 'c' | 's' | 'f' | 'w' | 'v' | 'p' | 'h')
                && i + 2 < chars.len()
                && chars[i + 2] == ';'
            {
                if let Some(end_rel) = chars[i + 3..].iter().position(|&c| c == ':' || c == ';') {
                    i = i + 3 + end_rel + 1;
                    continue;
                }
            }
            if matches!(next, 's' | 'h' | 'c' | 'f' | 'p' | 'w' | 'v' | 'x')
                && i + 2 < chars.len()
                && chars[i + 2] == ':'
            {
                i += 3;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}
