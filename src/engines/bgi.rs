//! Pure-Rust BGI / Ethornell (`.arc` `PackFile    ` / `BURIKO ARC20` + `DSC FORMAT 1.00`
//! Huffman/LZSS decompression + `BurikoCompiledScriptVer1.00` string extraction) scanner.

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MAGIC_ARC_V1: &[u8; 12] = b"PackFile    ";
const MAGIC_ARC_V2: &[u8; 12] = b"BURIKO ARC20";
const MAGIC_DSC: &[u8; 16] = b"DSC FORMAT 1.00\0";
const MAGIC_BGI_SCRIPT: &[u8; 28] = b"BurikoCompiledScriptVer1.00\0";

pub struct BgiScanner;

#[derive(Debug, Clone)]
pub struct BgiArcEntry {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

impl EngineScanner for BgiScanner {
    fn id(&self) -> &'static str {
        "bgi"
    }

    fn display_name(&self) -> &'static str {
        "BGI / Ethornell"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if bgi_files(game_dir).any(|path| is_arc_path(&path) && is_bgi_arc(&path)) {
            return Some(EngineConfidence::Exact);
        }
        std::fs::read_dir(game_dir)
            .ok()?
            .flatten()
            .any(|e| e.path().is_file() && has_bgi_script_or_dsc_magic(&e.path()))
            .then_some(EngineConfidence::High)
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut arc_files = Vec::new();
        let mut loose_scripts = Vec::new();

        for path in bgi_files(game_dir) {
            if is_arc_path(&path) {
                if is_bgi_arc(&path) {
                    arc_files.push(path);
                }
            } else if has_bgi_script_or_dsc_magic(&path) {
                loose_scripts.push(path);
            }
        }
        // Base packs may live one level down. Root patch archives win on name collisions.
        arc_files.sort_by(|a, b| {
            (a.parent() == Some(game_dir), a).cmp(&(b.parent() == Some(game_dir), b))
        });
        loose_scripts.sort();

        // Deduplicate BGI scripts by lowercased stem across `.arc` archives and loose files
        // so patch `.arc` files and loose patch scripts cleanly override base `.arc` scripts.
        let mut per_script_raw_strings: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
        let mut sample_slices: Vec<Vec<u8>> = Vec::new();
        let mut dsc_decompressed = 0usize;
        let mut superseded = 0usize;

        // Only read script entries, skipping media archives quickly.
        for arc_path in &arc_files {
            let Ok(mut f) = File::open(arc_path) else {
                continue;
            };
            let Ok(entries) = read_bgi_arc_entries(&mut f) else {
                continue;
            };
            if entries.is_empty() {
                continue;
            }

            // Skip obvious media-only archives quickly: if we decompress >3 DSC entries
            // that are NOT BurikoCompiledScriptVer1.00 (e.g. CompressedBG images), abort this arc.
            let mut arc_script_hits = 0usize;
            let mut non_script_dsc_misses = 0usize;
            let mut non_script_peek_misses = 0usize;
            for entry in &entries {
                if !is_candidate_bgi_script_entry(&entry.name, entry.size) {
                    continue;
                }
                if arc_script_hits == 0 && (non_script_dsc_misses >= 3 || non_script_peek_misses >= 24) {
                    break;
                }
                // Peek first 28 bytes to verify DSC or BurikoCompiledScript
                if f.seek(SeekFrom::Start(entry.offset)).is_err() {
                    continue;
                }
                let mut peek = [0u8; 28];
                let peek_len = (entry.size as usize).min(28);
                if f.read_exact(&mut peek[..peek_len]).is_err() {
                    continue;
                }
                let is_dsc = peek_len >= 16 && &peek[..16] == MAGIC_DSC;
                let is_script = peek_len >= 28 && &peek[..28] == MAGIC_BGI_SCRIPT;
                if !is_dsc && !is_script {
                    non_script_peek_misses += 1;
                    continue;
                }

                // Read entire entry in memory
                if f.seek(SeekFrom::Start(entry.offset)).is_err() {
                    continue;
                }
                let mut raw = vec![0u8; entry.size as usize];
                if f.read_exact(&mut raw).is_err() {
                    continue;
                }

                let script_bytes = if is_dsc {
                    match decompress_dsc(&raw) {
                        Ok(dec) => {
                            dsc_decompressed += 1;
                            dec
                        }
                        Err(_) => {
                            non_script_dsc_misses += 1;
                            continue;
                        }
                    }
                } else {
                    raw
                };

                if !script_bytes.starts_with(MAGIC_BGI_SCRIPT) {
                    non_script_dsc_misses += 1;
                    continue;
                }

                let strings = extract_bgi_script_raw_strings(&script_bytes);
                let key = entry.name.to_ascii_lowercase();
                if per_script_raw_strings.insert(key, strings).is_some() {
                    superseded += 1;
                }
                arc_script_hits += 1;
            }

            if arc_script_hits > 0 {
                if let Some(name) = arc_path.file_name().and_then(|s| s.to_str()) {
                    notes.push(format!("{name}: {arc_script_hits} compiled scripts"));
                }
            }
        }

        // Scan loose BGI scripts (highest priority: override packed .arc entries with same name)
        for lp in &loose_scripts {
            let Ok(raw) = std::fs::read(lp) else {
                continue;
            };
            let script_bytes = if raw.starts_with(MAGIC_DSC) {
                match decompress_dsc(&raw) {
                    Ok(dec) => {
                        dsc_decompressed += 1;
                        dec
                    }
                    Err(_) => continue,
                }
            } else {
                raw
            };
            if !script_bytes.starts_with(MAGIC_BGI_SCRIPT) {
                continue;
            }
            let strings = extract_bgi_script_raw_strings(&script_bytes);
            let key = lp
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if per_script_raw_strings.insert(key, strings).is_some() {
                superseded += 1;
            }
        }

        // Check Enigma Virtual Box (`EVB\0`) containers (e.g. `BGI_CHS.exe`) for virtual compiled
        // BGI scripts that override base `.arc` scripts cleanly by lowercase stem.
        let mut evb_scripts: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
        for evb_path in crate::engines::evb::find_evb_containers(game_dir, 1) {
            let Ok(mut ef) = File::open(&evb_path) else {
                continue;
            };
            let Some(entries) = crate::engines::evb::read_evb_entries(&mut ef) else {
                continue;
            };
            let mut evb_hits = 0usize;
            for entry in entries {
                let fname = entry.file_name();
                if !is_candidate_bgi_script_entry(fname, entry.orig_size) {
                    continue;
                }
                // Fast prefix check (decompresses at most chunk 0) to skip BMP/media entries
                let Some(peek) = crate::engines::evb::read_evb_entry_prefix(&mut ef, &entry, 32)
                else {
                    continue;
                };
                if !peek.starts_with(MAGIC_BGI_SCRIPT) && !peek.starts_with(MAGIC_DSC) {
                    continue;
                }
                let Some(raw) = crate::engines::evb::read_evb_entry_bytes(&mut ef, &entry) else {
                    continue;
                };
                let script_bytes = if raw.starts_with(MAGIC_DSC) {
                    match decompress_dsc(&raw) {
                        Ok(dec) => {
                            dsc_decompressed += 1;
                            dec
                        }
                        Err(_) => continue,
                    }
                } else {
                    raw
                };
                if !script_bytes.starts_with(MAGIC_BGI_SCRIPT) {
                    continue;
                }
                let strings = extract_bgi_script_raw_strings(&script_bytes);
                let key = fname.to_ascii_lowercase();
                evb_scripts.insert(key, strings);
                evb_hits += 1;
            }
            if evb_hits > 0 {
                if let Some(name) = evb_path.file_name().and_then(|s| s.to_str()) {
                    notes.push(format!("{name} (EVB): {evb_hits} virtual compiled scripts"));
                }
            }
        }

        let base_scripts_snapshot = if !evb_scripts.is_empty() && !per_script_raw_strings.is_empty()
        {
            Some(per_script_raw_strings.clone())
        } else {
            None
        };
        for (key, strings) in evb_scripts {
            if per_script_raw_strings.insert(key, strings).is_some() {
                superseded += 1;
            }
        }

        // Collect encoding detection samples from the final winning scripts AFTER all overlays
        for strings in per_script_raw_strings.values() {
            for s in strings.iter().take(6) {
                if sample_slices.len() < 400 {
                    sample_slices.push(s.clone());
                }
            }
            if sample_slices.len() >= 400 {
                break;
            }
        }

        let files_scanned = per_script_raw_strings.len();
        if superseded > 0 {
            notes.push(format!(
                "Patch overlay deduplicated {superseded} superseded BGI scripts"
            ));
        }
        if dsc_decompressed > 0 {
            notes.push(format!("Decompressed {dsc_decompressed} DSC 1.00 scripts in memory"));
        }

        let refs: Vec<&[u8]> = sample_slices.iter().map(|v| v.as_slice()).collect();
        let enc = detect_legacy_encoding_for_corpus(&refs);
        if files_scanned > 0 {
            notes.push(format!("Detected BGI script encoding: {}", enc.name()));
        }

        let mut counter = TextCounter::new();
        for script_strs in per_script_raw_strings.values() {
            for raw in script_strs {
                let (decoded, _, _) = enc.decode(raw);
                let cleaned = clean_bgi_text(&decoded);
                if !cleaned.is_empty() && is_bgi_dialogue(&cleaned) {
                    counter.push_line(&cleaned);
                }
            }
        }

        let status = if counter.total_chars_no_punct > 0 {
            ScanStatus::Supported
        } else if !arc_files.is_empty() {
            ScanStatus::EncryptedUnsupported
        } else {
            ScanStatus::Unknown
        };

        let mut res = ScanResult::from_counter(
            game_dir,
            self.id(),
            self.display_name(),
            status,
            files_scanned,
            0,
            &counter,
            opts,
            notes,
        );

        if let Some(base_scripts) = base_scripts_snapshot {
            let mut base_samples: Vec<&[u8]> = Vec::new();
            for strings in base_scripts.values() {
                for s in strings.iter().take(6) {
                    if base_samples.len() < 400 {
                        base_samples.push(s.as_slice());
                    }
                }
                if base_samples.len() >= 400 {
                    break;
                }
            }
            let base_enc = detect_legacy_encoding_for_corpus(&base_samples);
            let mut base_counter = TextCounter::new();
            for script_strs in base_scripts.values() {
                for raw in script_strs {
                    let (decoded, _, _) = base_enc.decode(raw);
                    let cleaned = clean_bgi_text(&decoded);
                    if !cleaned.is_empty() && is_bgi_dialogue(&cleaned) {
                        base_counter.push_line(&cleaned);
                    }
                }
            }
            crate::apply_base_jp_companion(&mut res, &base_counter, "base .arc");
        }

        Ok(res)
    }
}

fn bgi_files(game_dir: &Path) -> impl Iterator<Item = PathBuf> {
    WalkDir::new(game_dir)
        .min_depth(1)
        .max_depth(2)
        .into_iter()
        .filter_entry(|e| !e.file_type().is_dir() || !is_ignored_dir_name(e.path()))
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
}

fn is_arc_path(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("arc"))
}

fn is_bgi_arc(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 12];
    f.read_exact(&mut magic).is_ok() && (&magic == MAGIC_ARC_V1 || &magic == MAGIC_ARC_V2)
}

fn has_bgi_script_or_dsc_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 28];
    let Ok(n) = f.read(&mut buf) else {
        return false;
    };
    (n >= 16 && &buf[..16] == MAGIC_DSC) || (n >= 28 && &buf[..28] == MAGIC_BGI_SCRIPT)
}

fn is_candidate_bgi_script_entry(name: &str, size: u64) -> bool {
    if size < 32 || size > 16 * 1024 * 1024 {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    // Skip obvious system/debug scripts and media extensions
    if matches!(
        lower.as_str(),
        "effect"
            | "flagchk"
            | "flagdebug"
            | "function"
            | "sysprg"
            | "system"
            | "init"
            | "macro"
            | "makerlogo"
            | "titlemovie"
            | "main"
            | "main_test"
    ) || lower.starts_with("sys_")
        || lower.starts_with("setupfor")
        || lower.starts_with("debug")
        || lower.starts_with("_")
    {
        return false;
    }
    if let Some((_, ext)) = lower.rsplit_once('.') {
        if matches!(
            ext,
            "ogg" | "wav" | "png" | "jpg" | "bmp" | "mpg" | "wmv" | "mp4" | "tga" | "psd"
                | "ttf" | "otf" | "dat" | "dll" | "exe" | "ini" | "cfg" | "sav" | "gdb" | "cpk"
                | "sud" | "hvl"
        ) {
            return false;
        }
    }
    true
}

/// Read the entry directory of a BGI `.arc` (`PackFile    ` or `BURIKO ARC20`).
pub fn read_bgi_arc_entries<R: Read + Seek>(reader: &mut R) -> Result<Vec<BgiArcEntry>, ScanError> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < 16 {
        return Ok(Vec::new());
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut hdr = [0u8; 16];
    reader.read_exact(&mut hdr)?;
    let magic = &hdr[0..12];
    let (entry_size, name_len) = if magic == MAGIC_ARC_V1 {
        (32usize, 16usize)
    } else if magic == MAGIC_ARC_V2 {
        (128usize, 96usize)
    } else {
        return Err(ScanError::Parse("not a BGI ARC archive".into()));
    };

    let count = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if count > 200_000 {
        return Err(ScanError::Parse("implausible BGI ARC entry count".into()));
    }

    let table_bytes = count.saturating_mul(entry_size);
    let data_base = 16u64 + table_bytes as u64;
    if data_base > file_len {
        return Err(ScanError::Parse("BGI ARC entry table exceeds file size".into()));
    }

    let mut raw_table = vec![0u8; table_bytes];
    reader.read_exact(&mut raw_table)?;

    let mut entries = Vec::with_capacity(count);
    for chunk in raw_table.chunks_exact(entry_size) {
        let nul = memchr::memchr(0, &chunk[..name_len]).unwrap_or(name_len);
        let name = String::from_utf8_lossy(&chunk[..nul]).into_owned();
        let rel_off = u32::from_le_bytes(chunk[name_len..name_len + 4].try_into().unwrap()) as u64;
        let size =
            u32::from_le_bytes(chunk[name_len + 4..name_len + 8].try_into().unwrap()) as u64;
        let abs_off = data_base.saturating_add(rel_off);
        if abs_off.saturating_add(size) <= file_len {
            entries.push(BgiArcEntry {
                name,
                offset: abs_off,
                size,
            });
        }
    }

    Ok(entries)
}

/// Pure-Rust decompressor for BGI `DSC FORMAT 1.00` (Borland-LCG encrypted Huffman + LZSS).
pub fn decompress_dsc(input: &[u8]) -> Result<Vec<u8>, ScanError> {
    if input.len() < 544 || &input[..16] != MAGIC_DSC {
        return Err(ScanError::Parse("invalid DSC FORMAT 1.00 header".into()));
    }

    let mut key = u32::from_le_bytes(input[16..20].try_into().unwrap());
    let unpacked_size = u32::from_le_bytes(input[20..24].try_into().unwrap()) as usize;
    let dec_count = u32::from_le_bytes(input[24..28].try_into().unwrap()) as usize;

    if unpacked_size > 64 * 1024 * 1024 || dec_count > 64 * 1024 * 1024 {
        return Err(ScanError::Parse("DSC unpacked size exceeds limit".into()));
    }

    // Decrypt 512 symbol code-lengths
    let mut symbols: Vec<(u8, u16)> = Vec::new();
    for sym in 0..512usize {
        let k = dsc_next_key(&mut key);
        let depth = input[32 + sym].wrapping_sub(k);
        if depth != 0 {
            if depth > 31 {
                return Err(ScanError::Parse("invalid DSC Huffman depth".into()));
            }
            symbols.push((depth, sym as u16));
        }
    }

    if symbols.is_empty() {
        return Err(ScanError::Parse("empty DSC Huffman table".into()));
    }

    symbols.sort_unstable();

    // Build canonical MSB-first Huffman binary trie
    #[derive(Default, Clone, Copy)]
    struct Node {
        left: i32,
        right: i32,
        sym: i32,
    }

    let mut tree: Vec<Node> = vec![Node {
        left: -1,
        right: -1,
        sym: -1,
    }];

    let mut code: u32 = 0;
    let mut prev_depth: u8 = 0;
    for &(depth, sym) in &symbols {
        if prev_depth == 0 {
            code = 0;
        } else {
            code = (code + 1) << (depth - prev_depth);
        }
        prev_depth = depth;

        let mut cur = 0usize;
        for bit_idx in (0..depth).rev() {
            let bit = (code >> bit_idx) & 1;
            let next = if bit == 0 {
                if tree[cur].left < 0 {
                    let idx = tree.len() as i32;
                    tree.push(Node {
                        left: -1,
                        right: -1,
                        sym: -1,
                    });
                    tree[cur].left = idx;
                }
                tree[cur].left as usize
            } else {
                if tree[cur].right < 0 {
                    let idx = tree.len() as i32;
                    tree.push(Node {
                        left: -1,
                        right: -1,
                        sym: -1,
                    });
                    tree[cur].right = idx;
                }
                tree[cur].right as usize
            };
            cur = next;
        }
        tree[cur].sym = sym as i32;
    }

    // Decode MSB-first bitstream starting at offset 544
    let mut bits = MsbBitReader::new(&input[544..]);
    let mut out = Vec::with_capacity(unpacked_size);

    for _ in 0..dec_count {
        let mut cur = 0usize;
        while tree[cur].sym < 0 {
            let Some(b) = bits.read_bit() else {
                return Err(ScanError::Parse("unexpected EOF in DSC bitstream".into()));
            };
            let next = if b == 0 {
                tree[cur].left
            } else {
                tree[cur].right
            };
            if next < 0 {
                return Err(ScanError::Parse("invalid DSC Huffman code".into()));
            }
            cur = next as usize;
        }

        let sym = tree[cur].sym as usize;
        if sym < 256 {
            out.push(sym as u8);
        } else {
            let copy_len = (sym - 256) + 2;
            let Some(dist_raw) = bits.read_bits(12) else {
                return Err(ScanError::Parse("unexpected EOF in DSC LZSS distance".into()));
            };
            let dist = (dist_raw as usize) + 2;
            if dist > out.len() {
                return Err(ScanError::Parse("DSC LZSS distance out of bounds".into()));
            }
            for _ in 0..copy_len {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }

    Ok(out)
}

#[inline]
fn dsc_next_key(key: &mut u32) -> u8 {
    // Borland C++ LCG used by BGI DSC 1.00: key = key * 0x015A4E35 + 1
    *key = key.wrapping_mul(0x015A_4E35).wrapping_add(1);
    ((*key >> 16) & 0x7FFF) as u8
}

struct MsbBitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> MsbBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_pos: 0,
        }
    }

    #[inline]
    fn read_bit(&mut self) -> Option<u32> {
        if self.byte_pos >= self.data.len() {
            return None;
        }
        let bit = ((self.data[self.byte_pos] >> (7 - self.bit_pos)) & 1) as u32;
        self.bit_pos += 1;
        if self.bit_pos == 8 {
            self.bit_pos = 0;
            self.byte_pos += 1;
        }
        Some(bit)
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 1) | self.read_bit()?;
        }
        Some(val)
    }
}

/// Extract string-table entries from a `BurikoCompiledScriptVer1.00` binary script.
///
/// Uses both `PushString` (`0x00000003 <offset>`) bytecode references into the string-table tail
/// (to preserve reading order) and direct NUL-terminated string-table tail extraction when needed.
pub fn extract_bgi_script_raw_strings(script: &[u8]) -> Vec<Vec<u8>> {
    if script.len() < 36 || !script.starts_with(MAGIC_BGI_SCRIPT) {
        return Vec::new();
    }

    let extra_hdr = u32::from_le_bytes(script[28..32].try_into().unwrap()) as usize;
    let code_start = 28usize.saturating_add(extra_hdr);
    if code_start + 8 >= script.len() {
        return Vec::new();
    }

    // Step 1: Walk 4-byte aligned bytecode from `code_start` looking for `PushString`
    // (`0x00000003 <rel_off>`) whose target `abs_off = code_start + rel_off` lands strictly
    // after `pos` at a NUL-terminated string boundary (`script[abs_off - 1] == 0`).
    // Because bytecode precedes the string pool, tightening `code_end = code_end.min(abs_off)`
    // converges cleanly to the true bytecode/string-table boundary even when repacked Chinese
    // patches append translated strings past non-text padding bytes near EOF.
    let mut pushes = Vec::new();
    let mut traced_speakers = std::collections::HashSet::new();
    let mut code_end = script.len();
    let mut pos = code_start;
    while pos + 8 <= code_end {
        let word = u32::from_le_bytes(script[pos..pos + 4].try_into().unwrap());
        if word == 0x0000_0003 {
            let rel_off = u32::from_le_bytes(script[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let abs_off = code_start.saturating_add(rel_off);
            if abs_off > pos + 8
                && abs_off < script.len()
                && script[abs_off] != 0
                && script[abs_off - 1] == 0
            {
                let end = memchr::memchr(0, &script[abs_off..])
                    .map(|k| abs_off + k)
                    .unwrap_or(script.len());
                let slice = &script[abs_off..end];
                if slice.len() <= 2048
                    && !slice.is_empty()
                    && slice
                        .iter()
                        .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || b >= 0x20)
                {
                    code_end = code_end.min(abs_off);
                    // Debug builds push both source locations and tracing strings
                    // through the same string pool as the message arguments.
                    let source_path = matches!(
                        slice, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()
                    );
                    let trace = slice.strip_prefix(b"PrintMessage ").filter(|_| {
                        script[pos + 8..].starts_with(&[0x3f, 0, 0, 0, 1, 0, 0, 0, 0xfb, 0, 0, 0])
                    });
                    if let Some(name) = trace {
                        traced_speakers.insert(name);
                    } else if !source_path && is_bgi_text_slice(slice) {
                        pushes.push((slice, pos));
                    }
                    pos += 8;
                    continue;
                }
            }
        }
        pos += 4;
    }

    let mut out = Vec::new();
    if code_end < script.len() {
        for (slice, pos) in pushes {
            // A trace confirms the first argument of a two-string 0x140
            // instruction is a speaker. Keep the same text in message position.
            if traced_speakers.contains(slice)
                && script[pos + 8..].starts_with(&3u32.to_le_bytes())
                && script.get(pos + 16..pos + 20) == Some(&0x140u32.to_le_bytes())
            {
                continue;
            }
            out.push(slice.to_vec());
        }
        return out;
    }

    // Fallback: locate contiguous NUL-terminated string-table tail backwards from EOF
    let mut str_table_start = script.len();
    let mut i = script.len();
    while i > code_start {
        let b = script[i - 1];
        if b == 0 || b == b'\n' || b == b'\r' || b == b'\t' || b >= 0x20 {
            i -= 1;
            str_table_start = i;
        } else {
            break;
        }
    }
    if str_table_start > code_start {
        if let Some(nul) = memchr::memchr(0, &script[str_table_start..]) {
            let candidate = str_table_start + nul + 1;
            if candidate < script.len() {
                str_table_start = candidate;
            }
        }
    }
    let mut cur = str_table_start;
    while cur < script.len() {
        if script[cur] == 0 {
            cur += 1;
            continue;
        }
        let end = memchr::memchr(0, &script[cur..])
            .map(|k| cur + k)
            .unwrap_or(script.len());
        let slice = &script[cur..end];
        if is_bgi_text_slice(slice) {
            out.push(slice.to_vec());
        }
        cur = end + 1;
    }

    out
}

fn is_bgi_text_slice(slice: &[u8]) -> bool {
    if slice.len() < 2 || slice.len() > 4096 {
        return false;
    }
    if slice
        .iter()
        .any(|&b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
    {
        return false;
    }
    // Exclude BGI's built-in Shift-JIS engine error message (`指定されたラベルは見つかりませんでした。`)
    // embedded at the end of compiled scripts even in Chinese-patched builds.
    const BGI_MISSING_LABEL_ERR: &[u8] = &[
        0x8E, 0x77, 0x92, 0xE8, 0x82, 0xB3, 0x82, 0xEA, 0x82, 0xBD, 0x83, 0x89, 0x83, 0x78, 0x83,
        0x8B,
    ];
    if slice.starts_with(BGI_MISSING_LABEL_ERR) {
        return false;
    }
    // Keep strings containing non-ASCII CJK bytes, or multi-word ASCII English sentences
    if slice.iter().any(|&b| b >= 0x80) {
        return true;
    }
    slice.len() >= 12 && slice.contains(&b' ') && slice.iter().all(|&b| b >= 0x20 && b < 0x7F)
}

fn clean_bgi_text(decoded: &str) -> String {
    // Strip BGI inline ruby `<ruby,base>` or `<r...>` / `\n` control sequences
    let mut out = String::with_capacity(decoded.len());
    let chars: Vec<char> = decoded.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && (chars[i + 1] == 'n' || chars[i + 1] == 'r') {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            i += 2;
            continue;
        }
        // BGI ruby syntax `<rb:base|ruby>` or `<r base,ruby>` -> keep base
        if chars[i] == '<' {
            if let Some(close) = chars[i + 1..].iter().position(|&c| c == '>') {
                let inner: String = chars[i + 1..i + 1 + close].iter().collect();
                if inner.starts_with("rb:") {
                    let rest = &inner[3..];
                    if let Some(bar) = rest.find('|') {
                        out.push_str(&rest[..bar]);
                    }
                    i += close + 2;
                    continue;
                }
                if inner.starts_with('/')
                    || inner.starts_with("f:")
                    || inner.starts_with("c:")
                    || inner.starts_with('r')
                    || inner.starts_with('R')
                {
                    i += close + 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    clean_dialogue_line(&out)
}

fn is_bgi_dialogue(cleaned: &str) -> bool {
    if !cleaned.chars().any(is_cjk) {
        return crate::count::is_likely_dialogue(cleaned);
    }
    // Reject BGI engine/font metadata strings like "ＭＳ ゴシック", "游ゴシック", file paths, etc.
    if cleaned.contains("ゴシック")
        || cleaned.contains("明朝")
        || cleaned.contains("メイリオ")
        || cleaned.contains("微软雅黑")
        || cleaned.contains("黑体")
        || cleaned.contains("宋体")
        || cleaned.starts_with('_')
    {
        return false;
    }
    // BGI pushes both speaker names (short bare names without punctuation) and dialogue lines.
    // Keep dialogue/narration lines and natural short interjections.
    let has_punct = cleaned.chars().any(|c| {
        matches!(
            c,
            '「' | '」' | '『' | '』' | '（' | '）' | '。' | '、' | '，' | '！' | '？' | '…' | '―'
                | '～'
        )
    });
    if !has_punct {
        let len = cleaned.chars().count();
        if len <= 4 {
            return cleaned.chars().all(|c| {
                matches!(c, '\u{3040}'..='\u{309F}' | '嗯' | '啊' | '哦' | '唔' | '喂' | '是' | '好' | '不')
            });
        }
        // Reject bare Katakana speaker names / UI labels (e.g. `アリアンナ`, `ロゴクリック`)
        if len <= 8
            && cleaned
                .chars()
                .all(|c| matches!(c, '\u{30A0}'..='\u{30FF}' | '　' | ' '))
        {
            return false;
        }
        // Reject dual-speaker labels like `つかさ／悠馬`
        if len <= 10 && (cleaned.contains('／') || cleaned.contains('/')) {
            return false;
        }
    }
    true
}
