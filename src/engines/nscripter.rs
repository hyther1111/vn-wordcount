//! Pure-Rust NScripter / ONScripter / Ponscripter (`nscript.dat` `0x84` XOR + `0.txt` / `00.txt`)
//! scanner.

use crate::count::{
    clean_dialogue_line, detect_legacy_encoding_for_corpus, is_cjk, TextCounter,
};
use crate::engines::EngineScanner;
use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::path::{Path, PathBuf};

pub struct NscripterScanner;

/// Known NScripter / ONScripter built-in commands (lowercase) that are never dialogue lines.
const NSCRIPTER_COMMANDS: &[&str] = &[
    "abssetcursor",
    "add",
    "addkinsoku",
    "addnsadir",
    "allsp2hide",
    "allsp2resume",
    "amsp",
    "amsp2",
    "arc",
    "atoi",
    "automode",
    "automode_time",
    "autosave",
    "avi",
    "bar",
    "barclear",
    "bg",
    "bgalia",
    "bgcopy",
    "bgm",
    "bgmonce",
    "bgmstop",
    "bgmvol",
    "blt",
    "br",
    "btn",
    "btndef",
    "btndown",
    "btntime",
    "btntime2",
    "btnwait",
    "btnwait2",
    "caption",
    "cell",
    "cellcheckspbtn",
    "checkkey",
    "checkpage",
    "chkcolor",
    "chvol",
    "cl",
    "click",
    "clickstr",
    "clickvoice",
    "cmp",
    "cos",
    "csel",
    "cselbtn",
    "cselgoto",
    "csp",
    "csp2",
    "date",
    "dec",
    "definereset",
    "defmp3vol",
    "defsevol",
    "defsub",
    "defvoicevol",
    "delay",
    "deletescreenshot",
    "dim",
    "div",
    "drawbg",
    "drawbg2",
    "drawclear",
    "drawfill",
    "drawsp",
    "drawsp2",
    "drawsp3",
    "drawtext",
    "dwave",
    "dwaveload",
    "dwaveloop",
    "dwaveplay",
    "dwaveplayloop",
    "dwavestop",
    "effect",
    "effectblank",
    "effectcut",
    "effectskip",
    "end",
    "english",
    "erasetextwindow",
    "exbtn",
    "exbtn_d",
    "exec_dll",
    "fileexist",
    "filelog",
    "font",
    "for",
    "game",
    "getbgmvol",
    "getbtntimer",
    "getcursor",
    "getenter",
    "getfunction",
    "getini",
    "getinsert",
    "getlog",
    "getlogtext",
    "getmousepos",
    "getmp3vol",
    "getparam",
    "getret",
    "getscreenshot",
    "getsevol",
    "getspsize",
    "getspalpha",
    "getsppos",
    "gettab",
    "gettag",
    "gettimer",
    "getvoicevol",
    "getzorder",
    "globalon",
    "gosub",
    "goto",
    "humanz",
    "if",
    "inc",
    "inputnum",
    "inputstr",
    "intlimit",
    "isdown",
    "isfull",
    "isskip",
    "itoa",
    "jumpb",
    "jumpf",
    "kidokumode",
    "kidokuskip",
    "kinsoku",
    "labellog",
    "ld",
    "len",
    "loadgame",
    "loadgosub",
    "locate",
    "logsp",
    "logsp2",
    "lookbackbutton",
    "lookbackcolor",
    "lookbackflush",
    "lookbacksp",
    "lookbackvoice",
    "lr_trap",
    "lsp",
    "lsp2",
    "lsp2add",
    "lsp2sub",
    "lsph",
    "lsph2",
    "lsph2add",
    "lsph2sub",
    "maxkaisoupage",
    "menuselectcolor",
    "menuselectvoice",
    "menusetwindow",
    "mesbox",
    "mid",
    "mod",
    "mode_ext",
    "mode_lgo",
    "mode_saya",
    "mode_wave_demo",
    "monocro",
    "mov",
    "mov10",
    "mov3",
    "mov4",
    "mov5",
    "mov6",
    "mov7",
    "mov8",
    "mov9",
    "movemousecursor",
    "movie",
    "mp3",
    "mp3fadein",
    "mp3fadeout",
    "mp3loop",
    "mp3save",
    "mp3vol",
    "mpegplay",
    "msp",
    "msp2",
    "mul",
    "name",
    "nega",
    "next",
    "notif",
    "ns2",
    "ns3",
    "nsa",
    "nsadir",
    "numalias",
    "ofscpy",
    "okcancelbox",
    "pagetag",
    "play",
    "playonce",
    "playstop",
    "pretextgosub",
    "print",
    "prnum",
    "prnumclear",
    "puttext",
    "quake",
    "quakex",
    "quakey",
    "readfile",
    "reset",
    "resettimer",
    "return",
    "rmenu",
    "rmode",
    "rnd",
    "rnd2",
    "rubyoff",
    "rubyon",
    "savefileexist",
    "savegame",
    "savegame2",
    "savename",
    "savenumber",
    "saveoff",
    "saveon",
    "savescreenshot",
    "savescreenshot2",
    "savetime",
    "select",
    "selectcolor",
    "selectvoice",
    "selgosub",
    "selnum",
    "setcursor",
    "setfont",
    "setkinsoku",
    "setlayer",
    "setwindow",
    "setwindow2",
    "sevol",
    "shadedistance",
    "sin",
    "skip",
    "spbtn",
    "split",
    "spstr",
    "stop",
    "stralias",
    "strsp",
    "strsph",
    "sub",
    "systemcall",
    "tablegoto",
    "tagstring",
    "tan",
    "tateyoko",
    "texec",
    "text",
    "textbtnwait",
    "textclear",
    "textgosub",
    "textoff",
    "texton",
    "textspeed",
    "time",
    "transsp",
    "trap",
    "underline",
    "useescspc",
    "usewheel",
    "versionstr",
    "voicevol",
    "vsp",
    "vsp2",
    "wait",
    "waittimer",
    "wav",
    "wave",
    "waveloop",
    "wavestop",
    "windowback",
    "windoweffect",
    "writefile",
    "yesnobox",
    "zenkakko",
];

impl EngineScanner for NscripterScanner {
    fn id(&self) -> &'static str {
        "nscripter"
    }

    fn display_name(&self) -> &'static str {
        "NScripter"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        if find_nscript_dat(game_dir).is_some() {
            return Some(EngineConfidence::Exact);
        }
        let loose_txts = find_loose_nscript_txts(game_dir);
        let has_nsa_or_exe = has_nscripter_companion_files(game_dir);
        if !loose_txts.is_empty() {
            if has_nsa_or_exe || loose_txts.iter().any(|p| file_looks_like_nscripter(p)) {
                return Some(EngineConfidence::Exact);
            }
        }
        if has_nsa_or_exe {
            return Some(EngineConfidence::High);
        }
        None
    }

    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        let mut notes = Vec::new();
        let mut raw_scripts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut encrypted_skipped = 0usize;

        // 1. Prefer loose 0.txt / 00.txt..99.txt if present and valid NScripter scripts
        let loose_txts = find_loose_nscript_txts(game_dir);
        for p in &loose_txts {
            if let Ok(bytes) = std::fs::read(p) {
                if looks_like_nscripter_script(&bytes) {
                    let name = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("0.txt")
                        .to_owned();
                    raw_scripts.push((name, bytes));
                }
            }
        }

        // 2. Otherwise read nscript.dat / nscript.___ and decrypt with standard 0x84 XOR in memory
        if raw_scripts.is_empty() {
            if let Some(dat_path) = find_nscript_dat(game_dir) {
                let fname = dat_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("nscript.dat")
                    .to_owned();
                let bytes = std::fs::read(&dat_path)?;
                if looks_like_nscripter_script(&bytes) {
                    notes.push(format!("{fname}: plaintext NScripter script"));
                    raw_scripts.push((fname, bytes));
                } else {
                    let decrypted = decrypt_nscript_dat(&bytes);
                    if looks_like_nscripter_script(&decrypted) {
                        notes.push(format!("{fname}: decrypted in memory via standard 0x84 XOR"));
                        raw_scripts.push((fname, decrypted));
                    } else {
                        encrypted_skipped += 1;
                        notes.push(format!(
                            "{fname}: non-standard NScripter encryption (e.g., NT2/NT3)"
                        ));
                    }
                }
            }
        }

        if raw_scripts.is_empty() {
            let status = if encrypted_skipped > 0 || has_nscripter_companion_files(game_dir) {
                if encrypted_skipped == 0 {
                    notes.push("NScripter archive/executable found without readable script file".into());
                }
                ScanStatus::EncryptedUnsupported
            } else {
                ScanStatus::Unknown
            };
            let mut res = ScanResult::empty(game_dir, self.id(), self.display_name(), status);
            res.files_encrypted_skipped = encrypted_skipped;
            res.notes = notes;
            return Ok(res);
        }

        let mut counter = TextCounter::new();
        let files_scanned = raw_scripts.len();

        for (fname, bytes) in &raw_scripts {
            let text = decode_nscripter_bytes(bytes, &mut notes, fname);
            parse_nscripter_script(&text, &mut counter);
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

/// Standard NScripter `nscript.dat` in-memory `0x84` XOR decryption.
pub fn decrypt_nscript_dat(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|&b| b ^ 0x84).collect()
}

/// Check whether a byte buffer looks like decoded NScripter script text rather than encrypted binary.
pub fn looks_like_nscripter_script(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    let ctrl = sample
        .iter()
        .filter(|&&b| b < 0x20 && b != b'\r' && b != b'\n' && b != b'\t')
        .count();
    if ctrl * 20 > sample.len() {
        return false;
    }
    if sample.len() >= 128 && !sample.contains(&b'\n') && !sample.contains(&b'\r') {
        return false;
    }

    // Look for unmistakable NScripter markers in ASCII lines (comments, labels, directives)
    let ascii_sample = String::from_utf8_lossy(sample).to_ascii_lowercase();
    let has_marker = ascii_sample.contains("*define")
        || ascii_sample.contains("*start")
        || ascii_sample.contains("goto *")
        || ascii_sample.contains("gosub *")
        || ascii_sample.contains("setwindow")
        || ascii_sample.contains("mov ")
        || ascii_sample.contains("lsp ")
        || ascii_sample.contains("textoff")
        || ascii_sample.contains("texton")
        || ascii_sample.contains(";mode")
        || ascii_sample.contains(";$")
        || ascii_sample.lines().any(|l| {
            let t = l.trim();
            t.starts_with('*') || t.starts_with(';') || t == "br" || t == "game"
        });
    has_marker
}

/// Decode an NScripter script buffer, sampling dialogue lines evenly across the entire file
/// so GBK/GB18030 Chinese translations with Shift-JIS header comments detect the right encoding.
fn decode_nscripter_bytes(bytes: &[u8], notes: &mut Vec<String>, fname: &str) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        notes.push(format!("{fname}: UTF-8 (BOM)"));
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        notes.push(format!("{fname}: UTF-8"));
        return s.to_owned();
    }

    // Collect non-comment, non-ASCII dialogue byte slices evenly across the entire script
    let mut dialogue_slices: Vec<&[u8]> = Vec::new();
    let lines: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
    let step = (lines.len() / 2000).max(1);
    for line in lines.iter().step_by(step) {
        let trimmed = trim_ascii_bytes(line);
        if trimmed.is_empty() || trimmed[0] == b';' || trimmed[0] == b'*' {
            continue;
        }
        // Skip lines starting with ASCII command words (e.g. `lsp ...`, `mov ...`, `stralias ...`)
        if trimmed[0].is_ascii_alphabetic() {
            continue;
        }
        if trimmed.iter().any(|&b| b >= 0x80) {
            dialogue_slices.push(trimmed);
            if dialogue_slices.len() >= 400 {
                break;
            }
        }
    }

    let enc = if !dialogue_slices.is_empty() {
        detect_legacy_encoding_for_corpus(&dialogue_slices)
    } else {
        // Fallback: sample whole chunks from middle & end
        let mid = bytes.len() / 2;
        let mid_end = (mid + 32 * 1024).min(bytes.len());
        detect_legacy_encoding_for_corpus(&[&bytes[mid..mid_end], &bytes[..bytes.len().min(32 * 1024)]])
    };
    notes.push(format!("{fname}: detected encoding {}", enc.name()));
    enc.decode(bytes).0.into_owned()
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn find_nscript_dat(game_dir: &Path) -> Option<PathBuf> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return None;
    };
    let mut fallback = None;
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name == "nscript.dat" {
            return Some(p);
        }
        if name == "nscript.___" {
            fallback = Some(p);
        }
    }
    fallback
}

fn find_loose_nscript_txts(game_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return Vec::new();
    };
    let mut numbered: Vec<(u32, PathBuf)> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(stem) = name.strip_suffix(".txt") {
            if !stem.is_empty() && stem.len() <= 3 && stem.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(num) = stem.parse::<u32>() {
                    numbered.push((num, p));
                }
            }
        }
    }
    numbered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    numbered.into_iter().map(|(_, p)| p).collect()
}

fn file_looks_like_nscripter(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = vec![0u8; 8192];
    let n = std::io::Read::read(&mut f, &mut buf).unwrap_or(0);
    looks_like_nscripter_script(&buf[..n])
}

fn has_nscripter_companion_files(game_dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(game_dir) else {
        return false;
    };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name == "nscr.exe"
            || name == "onscripter.exe"
            || name == "ponscr.exe"
            || name.ends_with(".nsa")
            || name == "arc.sar"
        {
            return true;
        }
    }
    false
}

/// Parse decoded NScripter script text, stripping `*define`..`game` setup blocks, `;` comments,
/// `*labels`, and engine commands, and counting spoken/narration lines cleanly.
pub fn parse_nscripter_script(text: &str, counter: &mut TextCounter) {
    // Only skip `*define`..`game` if the script actually contains both `*define` and a `game` directive.
    let has_define_and_game = {
        let mut saw_define = false;
        let mut saw_game = false;
        for line in text.lines() {
            let t = line.trim();
            if t.eq_ignore_ascii_case("*define") {
                saw_define = true;
            } else if saw_define && t.eq_ignore_ascii_case("game") {
                saw_game = true;
                break;
            }
        }
        saw_define && saw_game
    };

    let mut in_define = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if has_define_and_game {
            if trimmed.eq_ignore_ascii_case("*define") {
                in_define = true;
                continue;
            }
            if in_define {
                if trimmed.eq_ignore_ascii_case("game") {
                    in_define = false;
                }
                continue;
            }
        }

        // Skip comments, labels, and variable/control-prefixed lines
        if trimmed.starts_with(';')
            || trimmed.starts_with('*')
            || trimmed.starts_with('~')
            || trimmed.starts_with(':')
        {
            continue;
        }

        // Backtick-prefixed line is explicit 1-byte / English text in NScripter/ONScripter
        if let Some(after_tick) = trimmed.strip_prefix('`') {
            let cleaned = clean_nscripter_dialogue_line(after_tick);
            if !cleaned.is_empty() {
                counter.push_line(&cleaned);
            }
            continue;
        }

        // Skip multi-line `select` / `csel` choice-jump lines like `"▼开始新游戏",*prorog,`
        if trimmed.contains(",*") || trimmed.contains(", *") {
            continue;
        }

        // Skip bare speaker-header tags like `【セドリック】` with no accompanying dialogue
        if trimmed.starts_with('【')
            && trimmed.ends_with('】')
            && trimmed.chars().count() <= 14
            && !trimmed[3..trimmed.len() - 3].contains('】')
        {
            continue;
        }

        // Check if this line is an NScripter command or defsub call
        if is_nscripter_command_line(trimmed) {
            continue;
        }

        let cleaned = clean_nscripter_dialogue_line(trimmed);
        if !cleaned.is_empty() {
            counter.push_line(&cleaned);
        }
    }
}

fn is_nscripter_command_line(trimmed: &str) -> bool {
    let first = match trimmed.chars().next() {
        Some(c) => c,
        None => return true,
    };

    // Lines starting with CJK / fullwidth punctuation are dialogue/narration (not commands)
    if is_cjk(first)
        || matches!(
            first,
            '「' | '」' | '『' | '』' | '（' | '）' | '【' | '】' | '《' | '》' | '“' | '”'
                | '…' | '―' | '—' | '　' | '・' | '～'
        )
    {
        return false;
    }

    // Inline text-formatting commands at the start of a dialogue line (e.g. `!w500こんにちは`, `#FFFFFFこんにちは`)
    if (first == '!' || first == '#') && trimmed.chars().any(is_cjk) {
        return false;
    }

    // Leading ASCII word: extract first identifier token
    if first.is_ascii_alphabetic() || first == '_' {
        let end = trimmed
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(trimmed.len());
        let word = &trimmed[..end];
        let lower = word.to_ascii_lowercase();

        if NSCRIPTER_COMMANDS.binary_search(&lower.as_str()).is_ok() {
            return true;
        }

        // Rest of the line after the first identifier
        let rest = trimmed[end..].trim_start();
        // Standalone ASCII command/defsub (e.g. `face_clear`, `se01`, `bgm02`)
        if rest.is_empty() {
            return true;
        }
        // Defsub / command call syntax: `mycmd *label`, `mycmd %1,2`, `mycmd $name`, `mycmd "arg",0`,
        // `cmd1:cmd2`, or `cmd 1,2,3`
        if rest.starts_with('*')
            || rest.starts_with('%')
            || rest.starts_with('$')
            || rest.starts_with(':')
            || rest.starts_with('"')
            || rest.contains("::")
            || rest.contains(" *")
            || rest.contains(",*")
            || rest.contains(" %")
            || rest.contains(",%")
            || rest.contains(" $")
            || rest.contains(",$")
        {
            return true;
        }
        // Numeric-argument command like `shake 5,10` or `ch_pos 1`
        if rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '-')
            && !trimmed.chars().any(is_cjk)
        {
            return true;
        }
        // If line contains CJK after an ASCII identifier + comma/quote/colon, it's a command passing a string arg
        // (e.g. `custom_msg "hello"` or `sp_text 1,"..."`)
        if trimmed.contains('"') && trimmed.contains(',') {
            return true;
        }
        // User-defined `defsub` command with CJK text only if lowercase ASCII token followed by space + quote/punct?
        // If `word` is all-lowercase/underscore and NOT a capitalized English word, treat as defsub command!
        if !trimmed.chars().any(is_cjk) {
            if word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit()) {
                return true;
            }
        } else if word.contains('_')
            || word.bytes().any(|b| b.is_ascii_digit())
            || word.bytes().all(|b| b.is_ascii_lowercase())
        {
            return true;
        }
    }

    // Bare punctuation/command symbols with no CJK and no multi-word English
    if !trimmed.chars().any(is_cjk) && !trimmed.contains(' ') {
        return true;
    }

    false
}

/// Strip NScripter inline dialogue control codes (`!w500`, `!d500`, `!s50`, `!sd`, `#RRGGBB`,
/// trailing `\`, `@`, `/`, `_`, and `(base/ruby)` / `[base/ruby]` furigana).
pub fn clean_nscripter_dialogue_line(raw: &str) -> String {
    // Strip trailing page-break / click-wait / no-newline markers (`\`, `@`, `/`, `_`)
    let mut s = raw.trim();
    loop {
        if let Some(stripped) = s
            .strip_suffix('\\')
            .or_else(|| s.strip_suffix('@'))
            .or_else(|| s.strip_suffix('/'))
            .or_else(|| s.strip_suffix('_'))
        {
            s = stripped.trim_end();
        } else {
            break;
        }
    }

    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];

        // Inline wait/speed tags: `!w<digits>`, `!d<digits>`, `!s<digits>`, `!sd`
        if c == '!' && i + 1 < chars.len() {
            let next = chars[i + 1].to_ascii_lowercase();
            if matches!(next, 'w' | 'd' | 's') {
                let mut j = i + 2;
                if next == 's' && j < chars.len() && chars[j].eq_ignore_ascii_case(&'d') {
                    i = j + 1;
                    continue;
                }
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 2 {
                    i = j;
                    continue;
                }
            }
        }

        // Inline color code `#RRGGBB`
        if c == '#'
            && i + 7 <= chars.len()
            && chars[i + 1..i + 7].iter().all(|ch| ch.is_ascii_hexdigit())
        {
            i += 7;
            continue;
        }

        // NScripter ruby syntax: `(漢字/かんじ)` or `[漢字/かんじ]` -> keep base text
        if c == '(' || c == '[' {
            let close_ch = if c == '(' { ')' } else { ']' };
            if let Some(rel_close) = chars[i + 1..].iter().position(|&ch| ch == close_ch) {
                let inner: String = chars[i + 1..i + 1 + rel_close].iter().collect();
                if let Some((base, ruby)) = inner.split_once('/') {
                    if !base.is_empty()
                        && !ruby.is_empty()
                        && base.chars().any(is_cjk)
                        && !base.contains(' ')
                    {
                        out.push_str(base);
                        i += rel_close + 2;
                        continue;
                    }
                }
            }
        }

        // Standalone mid-line click-wait `@` or `\`
        if c == '@' || c == '\\' {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            i += 1;
            continue;
        }

        out.push(c);
        i += 1;
    }

    clean_dialogue_line(&out)
}
