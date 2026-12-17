//! Text decoding, dialogue filtering heuristics, character counting, and language detection.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Detected primary language of extracted dialogue lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectedLanguage {
    Japanese,
    Chinese,
    Mixed,
    English,
    Unknown,
}

impl std::fmt::Display for DetectedLanguage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DetectedLanguage::Japanese => write!(f, "Japanese"),
            DetectedLanguage::Chinese => write!(f, "Chinese"),
            DetectedLanguage::Mixed => write!(f, "Mixed"),
            DetectedLanguage::English => write!(f, "English"),
            DetectedLanguage::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Hint for legacy CJK byte decoding when a file has no BOM and is not valid UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingHint {
    Auto,
    ShiftJis,
    Gbk,
    Big5,
}

/// Decode raw bytes into a Rust `String`, supporting UTF-8 (with/without BOM),
/// UTF-16LE/BE (with BOM or heuristic), Shift-JIS (CP932), GBK/GB18030 (CP936), and Big5 (CP950).
pub fn decode_bytes(bytes: &[u8], hint: EncodingHint) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    // 1. UTF-8 BOM
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }

    // 2. UTF-16LE BOM
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let (cow, _, _) = encoding_rs::UTF_16LE.decode(&bytes[2..]);
        return cow.into_owned();
    }

    // 3. UTF-16BE BOM
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, _) = encoding_rs::UTF_16BE.decode(&bytes[2..]);
        return cow.into_owned();
    }

    // 4. BOM-less UTF-16 heuristic (many zero bytes in even or odd positions)
    if bytes.len() >= 8 && bytes.len() % 2 == 0 {
        let check_len = bytes.len().min(256);
        let mut even_zeros = 0usize;
        let mut odd_zeros = 0usize;
        for (i, &b) in bytes[..check_len].iter().enumerate() {
            if b == 0 {
                if i % 2 == 0 {
                    even_zeros += 1;
                } else {
                    odd_zeros += 1;
                }
            }
        }
        let pairs = check_len / 2;
        if odd_zeros * 4 >= pairs * 3 && even_zeros * 4 < pairs {
            let (cow, _, _) = encoding_rs::UTF_16LE.decode(bytes);
            return cow.into_owned();
        }
        if even_zeros * 4 >= pairs * 3 && odd_zeros * 4 < pairs {
            let (cow, _, _) = encoding_rs::UTF_16BE.decode(bytes);
            return cow.into_owned();
        }
    }

    // 5. Strict UTF-8 check
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }

    // 6. Explicit legacy encoding hint or automatic CJK scoring
    match hint {
        EncodingHint::ShiftJis => encoding_rs::SHIFT_JIS.decode(bytes).0.into_owned(),
        EncodingHint::Gbk => encoding_rs::GB18030.decode(bytes).0.into_owned(),
        EncodingHint::Big5 => encoding_rs::BIG5.decode(bytes).0.into_owned(),
        EncodingHint::Auto => {
            let enc = detect_legacy_encoding(bytes);
            enc.decode(bytes).0.into_owned()
        }
    }
}

/// Pick the best legacy CJK encoding (`SHIFT_JIS`, `GB18030`, or `BIG5`) for a corpus of raw byte slices.
pub fn detect_legacy_encoding_for_corpus(samples: &[&[u8]]) -> &'static encoding_rs::Encoding {
    let mut joined = Vec::new();
    for s in samples {
        if joined.len() >= 32 * 1024 {
            break;
        }
        // Only include slices that have non-ASCII bytes
        if s.iter().any(|&b| b >= 0x80) {
            joined.extend_from_slice(s);
            joined.push(b'\n');
        }
    }
    if joined.is_empty() {
        return encoding_rs::SHIFT_JIS;
    }
    detect_legacy_encoding(&joined)
}

/// Pick the best legacy CJK encoding for a single byte slice.
pub fn detect_legacy_encoding(bytes: &[u8]) -> &'static encoding_rs::Encoding {
    let slice = if bytes.len() > 64 * 1024 {
        &bytes[..64 * 1024]
    } else {
        bytes
    };

    let candidates: [&'static encoding_rs::Encoding; 3] = [
        encoding_rs::SHIFT_JIS,
        encoding_rs::GB18030,
        encoding_rs::BIG5,
    ];

    let mut best_enc = encoding_rs::SHIFT_JIS;
    let mut best_score = i64::MIN;

    for enc in candidates {
        let (decoded, _, had_errors) = enc.decode(slice);
        let mut score = score_decoded_cjk(&decoded);
        if had_errors {
            score -= 50;
        }
        // Slight tie-breaker toward Shift-JIS for Japanese VN defaults
        if std::ptr::eq(enc, encoding_rs::SHIFT_JIS) {
            score += 5;
        }
        if score > best_score {
            best_score = score;
            best_enc = enc;
        }
    }

    best_enc
}

fn score_decoded_cjk(s: &str) -> i64 {
    let mut score: i64 = 0;
    let mut kana = 0i64;
    let mut han = 0i64;
    let mut hw_kana = 0i64;
    let mut replacements = 0i64;

    for c in s.chars() {
        match c {
            '\u{FFFD}' => replacements += 1,
            '\u{3041}'..='\u{3096}' | '\u{30A1}'..='\u{30FA}' => kana += 1,
            '\u{30FC}' => score += 2,
            // Common GBK mojibake artifacts produced when Shift-JIS punctuation (81 40..81 76) is decoded as GBK
            '丂' | '丄' | '丅' | '乽' | '乿' | '乧' | '両' => score -= 12,
            '\u{4E00}'..='\u{9FFF}' => han += 1,
            '\u{FF61}'..='\u{FF9F}' => hw_kana += 1,
            '「' | '」' | '『' | '』' | '、' | '。' | '，' | '！' | '？' | '…' | '―' | '—'
            | '“' | '”' | '：' | '；' | '（' | '）' => score += 8,
            '\u{3400}'..='\u{4DBF}' | '\u{F900}'..='\u{FAFF}' => score -= 2,
            '\u{E000}'..='\u{F8FF}' => score -= 20, // Private use area
            c if c.is_control() && c != '\n' && c != '\r' && c != '\t' => score -= 15,
            _ => {}
        }
    }

    // Kana is strong evidence for Japanese Shift-JIS;
    // Hanzi is positive for both JP and CN;
    // Halfwidth katakana in bulk is the #1 hallmark of GBK misdecoded as Shift-JIS!
    score += kana * 10 + han * 3 - hw_kana * 18 - replacements * 120;
    score
}

/// Returns `true` if `c` is a Hiragana or Katakana character (excluding prolonged sound mark).
#[inline]
pub fn is_kana(c: char) -> bool {
    matches!(c, '\u{3040}'..='\u{309F}' | '\u{30A0}'..='\u{30FB}' | '\u{30FD}'..='\u{30FF}')
}

/// Returns `true` if `c` is a CJK Unified Ideograph.
#[inline]
pub fn is_han(c: char) -> bool {
    matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}')
}

/// Returns `true` if `c` is any CJK character (kana or han).
#[inline]
pub fn is_cjk(c: char) -> bool {
    is_kana(c) || is_han(c)
}

/// Returns `true` if `c` counts toward `total_chars_all` (non-whitespace, non-control).
#[inline]
pub fn is_counted_char_all(c: char) -> bool {
    !c.is_whitespace() && !c.is_control() && c != '\u{FEFF}' && !matches!(c, '\u{200B}'..='\u{200F}')
}

/// Returns `true` if `c` counts toward `total_chars_no_punct` (VN / Jiten semantics:
/// letters, kana, kanji/hanzi, numbers, `々`, `ー`, excluding whitespace, punctuation, brackets, ellipsis, symbols).
#[inline]
pub fn is_counted_char_no_punct(c: char) -> bool {
    c.is_alphanumeric()
}

/// Clean inline whitespace / control characters from a candidate dialogue line.
pub fn clean_dialogue_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for c in raw.chars() {
        if c == '\r' || c == '\n' || c == '\t' {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if c.is_control() || c == '\u{FEFF}' || matches!(c, '\u{200B}'..='\u{200F}') {
            continue;
        }
        if c == ' ' || c == '\u{3000}' {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        out.push(c);
        prev_space = false;
    }
    out.trim().to_owned()
}

/// Exact-match UI/system label denylist (only matched against the full trimmed line).
const UI_LABELS: &[&str] = &[
    "ok",
    "yes",
    "no",
    "on",
    "off",
    "save",
    "load",
    "quick save",
    "quick load",
    "quicksave",
    "quickload",
    "config",
    "option",
    "options",
    "system",
    "auto",
    "skip",
    "backlog",
    "history",
    "title",
    "exit",
    "quit",
    "start",
    "continue",
    "extra",
    "gallery",
    "music",
    "bgm",
    "se",
    "voice",
    "menu",
    "close",
    "cancel",
    "return",
    "back",
    "next",
    "prev",
    "default",
    "reset",
    "セーブ",
    "ロード",
    "クイックセーブ",
    "クイックロード",
    "コンフィグ",
    "オプション",
    "システム",
    "バックログ",
    "タイトル",
    "タイトルに戻る",
    "ゲーム終了",
    "ゲームを終了する",
    "オート",
    "スキップ",
    "保存",
    "读取",
    "快速保存",
    "快速读取",
    "系统设置",
    "环境设置",
    "返回标题",
    "退出游戏",
    "结束游戏",
    "自动播放",
    "快进",
    "历史记录",
    "对话记录",
];

const ASSET_EXTS: &[&str] = &[
    ".ogg", ".wav", ".pcm", ".mp3", ".flac", ".aac", ".opus", ".png", ".jpg", ".jpeg", ".bmp",
    ".tlg", ".webp", ".dds", ".gif", ".tga", ".psd", ".mpg", ".mpeg", ".wmv", ".mp4", ".avi",
    ".ogv", ".webm", ".mkv", ".omv", ".ks", ".tjs", ".mes", ".scn", ".arc", ".xp3", ".pfs",
    ".pck", ".hcb", ".ast", ".lua", ".py", ".dll", ".exe", ".txt", ".json", ".csv", ".ini",
    ".cfg", ".dat", ".bin", ".otf", ".ttf", ".ttc", ".ani", ".crx", ".bgi", ".bsd", ".g00",
    ".nwa", ".ovk", ".ypf", ".int", ".war", ".rpa", ".rpyc", ".rpy", ".asar", ".nsa", ".sar",
    ".xml", ".html", ".htm", ".css", ".js", ".sav", ".ksd", ".sig", ".msk", ".stand", ".pimg",
    ".mtn", ".anm", ".asd", ".psb", ".swf", ".ico", ".cur", ".fnt",
];

const ASSET_ID_PREFIXES: &[&str] = &[
    "cg_", "bg_", "ev_", "fg_", "se_", "bgm_", "sys_", "vo_", "st_", "ef_", "img_", "mov_", "ui_",
    "btn_", "chr_", "chara_", "face_", "stand_",
];

/// Boilerplate / system / legal / config substrings that should never be counted as story dialogue.
const BOILERPLATE_SUBSTRINGS: &[&str] = &[
    "１８歳未満の方はプレイできません",
    "18歳未満の方はプレイできません",
    "の間で設定してください",
    "環境情報保存",
    "コピーしてお知らせください",
    "公式ＨＰはこちら",
    "公式ｈｐはこちら",
    "公式hpはこちら",
    "エラー：コマンド",
    "指定されたラベルは見つかりませんでした",
];

/// Exact-match engine/UI token denylist (additional to `UI_LABELS`).
const NOISE_EXACT_TOKENS: &[&str] = &[
    "ロゴクリック",
    "タイトル名",
    "クリック",
    "テスト",
    "ダミー",
];

/// Returns `true` if `c` is a standalone CJK radical glyph that never appears as an ordinary word
/// character in real Japanese or Chinese dialogue (common hallmark of binary-as-GBK garbage like `犭胞蓝裆`).
#[inline]
fn is_standalone_radical(c: char) -> bool {
    matches!(
        c,
        '犭' | '亻' | '氵' | '扌' | '忄' | '讠' | '纟' | '钅' | '阝' | '刂' | '冫' | '灬'
            | '艹' | '辶' | '饣' | '衤' | '礻' | '疒' | '牜' | '攵' | '夂' | '彳' | '丬'
            | '彐' | '廴' | '彡' | '釒' | '糹' | '飠'
            | '\u{2E80}'..='\u{2FDF}' // CJK Radicals Supplement & Kangxi Radicals
    )
}

/// Returns `true` if `c` is a high-confidence Chinese-distinctive character (Simplified-only Hanzi
/// not used in Japanese Joyo/Jinmeiyo Kanji, Chinese-exclusive particles/pronouns, or CN punctuation).
#[inline]
pub fn is_cn_marker(c: char) -> bool {
    matches!(
        c,
        // Simplified-only Hanzi & CN-exclusive particles/pronouns (strictly disjoint from JP Joyo Kanji)
        '这' | '们' | '吗' | '呢' | '没' | '还' | '让' | '给' | '谁' | '啥' | '呗' | '咱' | '嘛'
            | '么' | '个' | '说' | '为' | '与' | '并' | '虽' | '经' | '欢' | '对' | '错' | '觉'
            | '应' | '该' | '总' | '终' | '刚' | '现' | '过' | '样' | '怎' | '哪' | '儿' | '你'
            | '嗯' | '哦' | '唔' | '哎' | '诶' | '唉' | '啦' | '呐' | '哈' | '呵' | '嘿' | '喂'
            | '开' | '关' | '听' | '问' | '写' | '读' | '买' | '卖' | '习' | '头' | '脸' | '话'
            | '语' | '边' | '间' | '时' | '东' | '门' | '车' | '书' | '电' | '脑' | '动' | '变'
            | '发' | '实' | '际' | '确' | '认' | '决' | '计' | '划' | '备' | '结' | '继' | '续'
            | '离' | '进' | '轻' | '长' | '难' | '简' | '单' | '复' | '杂' | '蓝' | '绿' | '爱'
            | '讨' | '厌' | '紧' | '张' | '兴' | '伤' | '饿' | '钱' | '妈' | '爷' | '风' | '阳'
            | '树' | '园' | '师' | '亲' | '请' | '谢' | '节' | '场' | '处' | '华' | '龙' | '马'
            | '鸟' | '鱼' | '鸡' | '从' | '讲' | '诉' | '记' | '许' | '论' | '设' | '访' | '证'
            | '评' | '识' | '试' | '诚' | '详' | '误' | '调' | '谈' | '见' | '观' | '规' | '视'
            | '览' | '负' | '财' | '责' | '败' | '货' | '质' | '购' | '贵' | '费' | '资' | '赏'
            | '赞' | '赠' | '赢' | '转' | '轮' | '软' | '较' | '辆' | '辉' | '输' | '闭' | '闲'
            | '闷' | '闹' | '闻' | '阔' | '队' | '阴' | '阵' | '阶' | '陆' | '险' | '随' | '隐'
            | '雾' | '顺' | '须' | '顾' | '顿' | '预' | '领' | '颇' | '频' | '颗' | '题' | '颜'
            | '额' | '颤' | '飘' | '飞' | '饭' | '饮' | '饰' | '饱' | '馆' | '驱' | '驶' | '驾'
            | '骂' | '骄' | '验' | '骑' | '骗' | '骤' | '鲜' | '鸣' | '鸦' | '鸭' | '鸽' | '鹅'
            | '齐' | '齿' | '龄' | '龟' | '乐' | '团'
            // Traditional Chinese pronouns/particles not used in standard Japanese
            | '這' | '們' | '嗎' | '沒' | '讓' | '給' | '誰' | '麼' | '個' | '樣' | '還' | '剛'
            | '別' | '裡' | '喔' | '唷' | '為'
            // Chinese-only punctuation
            | '，' | '“' | '”'
    )
}

/// Returns `true` if `raw` contains embedded non-whitespace control characters (binary garbage).
#[inline]
pub fn has_embedded_control_chars(raw: &str) -> bool {
    raw.chars()
        .any(|c| c.is_control() && c != '\r' && c != '\n' && c != '\t')
}

#[inline]
fn has_dialogue_punct(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '「' | '」' | '『' | '』' | '（' | '）' | '。' | '、' | '，' | '！' | '？' | '…' | '―'
                | '—' | '“' | '”' | '～'
        )
    })
}

/// Heuristic filter that rejects asset filenames, paths, variables, code lines, boilerplate,
/// binary garbage, and UI buttons while keeping genuine dialogue, narration, and short natural
/// interjections (`……`, `うん`, `嗯`).
pub fn is_likely_dialogue(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Reject embedded control characters if caller passed uncleaned text
    if has_embedded_control_chars(trimmed) {
        return false;
    }

    // Reject corrupted/binary garbage lines: replacement chars, high ratios of PUA/rare/non-linguistic symbols,
    // or standalone CJK radicals without sentence punctuation.
    let mut total_chars = 0usize;
    let mut repl_count = 0usize;
    let mut pua_count = 0usize;
    let mut rare_cjk_count = 0usize;
    let mut radical_count = 0usize;
    let mut non_ling_sym_count = 0usize;
    let mut supplementary_count = 0usize;

    for c in trimmed.chars() {
        if c.is_whitespace() {
            continue;
        }
        total_chars += 1;
        if (c as u32) > 0xFFFF {
            supplementary_count += 1;
            continue;
        }
        match c {
            '\u{FFFD}' => repl_count += 1,
            '\u{E000}'..='\u{F8FF}' => pua_count += 1,
            '\u{3400}'..='\u{4DBF}' | '\u{F900}'..='\u{FAFF}' => rare_cjk_count += 1,
            '\u{2500}'..='\u{259F}' | '\u{25A0}'..='\u{25FF}' | '\u{2190}'..='\u{21FF}' => {
                non_ling_sym_count += 1;
            }
            c if is_standalone_radical(c) => radical_count += 1,
            _ => {}
        }
    }

    if total_chars == 0 {
        return false;
    }
    if repl_count > 0 && (repl_count * 4 >= total_chars || (repl_count >= 2 && total_chars <= 8)) {
        return false;
    }
    // Reject lines dominated by Private Use Area / supplementary garbage (keep genuine TC lines with 1-2 custom font glyphs)
    if pua_count > 0 && pua_count * 3 >= total_chars {
        return false;
    }
    if supplementary_count > 0 && supplementary_count * 3 >= total_chars {
        return false;
    }

    let has_punct = has_dialogue_punct(trimmed);
    // Reject binary-as-GBK garbage such as `犭胞蓝裆` (standalone radicals / rare CJK without sentence punctuation)
    if !has_punct && radical_count > 0 && total_chars <= 10 {
        return false;
    }
    if !has_punct
        && (pua_count + repl_count + rare_cjk_count + radical_count + non_ling_sym_count) * 4
            >= total_chars
        && (pua_count + repl_count + rare_cjk_count + radical_count) > 0
    {
        return false;
    }

    // Reject placeholder tokens like `◆タイトル名◆`, `■テスト■`, `★ダミー★`
    if !has_punct
        && total_chars <= 16
        && ((trimmed.starts_with('◆') && trimmed.ends_with('◆'))
            || (trimmed.starts_with('◇') && trimmed.ends_with('◇'))
            || (trimmed.starts_with('■') && trimmed.ends_with('■'))
            || (trimmed.starts_with('□') && trimmed.ends_with('□')))
    {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();

    // Reject URLs and file paths
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("www.")
        || lower.starts_with("ftp://")
    {
        return false;
    }

    // Reject known VN/BGI boilerplate & config messages
    for pat in BOILERPLATE_SUBSTRINGS {
        if lower.contains(pat) || trimmed.contains(pat) {
            return false;
        }
    }
    if NOISE_EXACT_TOKENS.contains(&trimmed) {
        return false;
    }

    // Reject asset filenames (including CJK stand-in tokens like `愛乃亜.stand`, `背景.png`, `op.mpg`)
    let is_single_token = !trimmed.contains(' ') && !trimmed.contains('\u{3000}') && !has_punct;
    for ext in ASSET_EXTS {
        if lower.ends_with(ext) {
            if is_single_token || !trimmed.chars().any(is_cjk) {
                return false;
            }
            if trimmed.contains('\\') || trimmed.contains('/') {
                return false;
            }
        }
    }

    // Reject single-token asset IDs like `cg_アイキャッチ`, `bg_school`, `ev_01_a`
    if is_single_token {
        for pref in ASSET_ID_PREFIXES {
            if lower.starts_with(pref) {
                return false;
            }
        }
    }

    // Reject Windows/Unix asset paths (ASCII segments separated by \ or /)
    if (trimmed.contains('\\') || trimmed.contains('/')) && !trimmed.chars().any(is_cjk) {
        if !trimmed.contains(' ') {
            return false;
        }
    }
    if trimmed.contains('\\') && !trimmed.contains('。') && !trimmed.contains('「') {
        let backslash_ascii = trimmed
            .split('\\')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_graphic()));
        if backslash_ascii {
            return false;
        }
    }

    // Exact UI label rejection
    if UI_LABELS.contains(&lower.as_str()) || UI_LABELS.contains(&trimmed) {
        return false;
    }

    let has_cjk = trimmed.chars().any(is_cjk);
    let no_punct_len = trimmed
        .chars()
        .filter(|&c| is_counted_char_no_punct(c))
        .count();

    // Natural punctuation-only interjections like "……", "…", "！？", "……！"
    if no_punct_len == 0 {
        let is_interjection = trimmed.chars().all(|c| {
            matches!(
                c,
                '…' | '・' | '！' | '？' | '!' | '?' | '「' | '」' | '『' | '』' | '（' | '）'
                    | '―' | '—' | ' ' | '　' | '～' | '~'
            )
        }) && trimmed.chars().any(|c| matches!(c, '…' | '！' | '？'));
        return is_interjection;
    }

    if has_cjk {
        // Reject code-like lines even if they contain CJK comments or strings
        if trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with("#include")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("function ")
        {
            return false;
        }
        // Reject key=value config lines without dialogue quotes/punctuation
        if trimmed.contains('=')
            && !trimmed.contains('「')
            && !trimmed.contains('。')
            && !trimmed.contains('！')
            && !trimmed.contains('？')
        {
            let lhs = trimmed.split('=').next().unwrap_or("");
            if !lhs.is_empty()
                && lhs
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
            {
                return false;
            }
        }
        return true;
    }

    // Non-CJK (ASCII / Latin) dialogue heuristics:
    // Reject variables, hex colors, numbers, identifiers, snake_case, camelCase, ALL_CAPS
    if trimmed.starts_with('$')
        || trimmed.starts_with('%')
        || trimmed.starts_with('#')
        || trimmed.starts_with('@')
        || trimmed.starts_with('*')
        || trimmed.starts_with('[') && trimmed.ends_with(']') && !trimmed.contains(' ')
    {
        return false;
    }

    // Reject pure numbers, versions, resolutions, dates
    let alpha_count = trimmed.chars().filter(|c| c.is_alphabetic()).count();
    if alpha_count == 0 {
        return false;
    }
    if trimmed.contains('_') && !trimmed.contains(' ') {
        return false;
    }

    // Require at least 2 words with alphabetic letters for English/Latin dialogue,
    // OR a single capitalized word with sentence punctuation like "What?!"
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.len() == 1 {
        let w = words[0];
        let ends_sent = w.ends_with('!') || w.ends_with('?') || w.ends_with("...");
        let starts_upper = w.chars().next().is_some_and(|c| c.is_uppercase());
        let has_lower = w.chars().any(|c| c.is_lowercase());
        if !(ends_sent && starts_upper && has_lower && alpha_count >= 2) {
            return false;
        }
    }

    // Reject code-like statements
    let code_markers = [
        "function(",
        "return ",
        "local ",
        "const ",
        "var ",
        "===",
        "!==",
        "==",
        "!=",
        "::",
        "->",
        "&&",
        "||",
        "();",
        "{}",
    ];
    if code_markers.iter().any(|m| trimmed.contains(m)) {
        return false;
    }

    // Reject strings where symbols/digits outnumber letters significantly
    if alpha_count * 2 < no_punct_len {
        return false;
    }

    // Reject all-uppercase ASCII labels like "SYSTEM ERROR" or "VOICE VOLUME"
    if trimmed
        .chars()
        .filter(|c| c.is_alphabetic())
        .all(|c| c.is_uppercase())
    {
        return false;
    }

    true
}

/// Fast deterministic 64-bit FNV-1a hash for deduplicating normalized dialogue lines.
#[inline]
fn fnv1a_64(s: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Normalize a dialogue line for >6 char deduplication.
fn normalize_for_dedup(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if is_counted_char_all(c) {
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        }
    }
    out
}

/// Per-script character count breakdown (excluding punctuation/whitespace).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScriptBreakdown {
    pub jp_chars_no_punct: u64,
    pub cn_chars_no_punct: u64,
    pub unique_jp_chars_no_punct: u64,
    pub unique_cn_chars_no_punct: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineScript {
    Japanese,
    Chinese,
    HanAmbiguous,
    Latin,
    Neutral,
}

#[inline]
fn count_script_profile(s: &str) -> (usize, usize, usize, usize) {
    let mut kana = 0usize;
    let mut han = 0usize;
    let mut cn_markers = 0usize;
    let mut latin = 0usize;
    for c in s.chars() {
        if is_kana(c) {
            kana += 1;
        } else if is_han(c) {
            han += 1;
            if is_cn_marker(c) {
                cn_markers += 1;
            }
        } else if is_cn_marker(c) {
            cn_markers += 1;
        } else if c.is_ascii_alphabetic() {
            latin += 1;
        }
    }
    (kana, han, cn_markers, latin)
}

fn classify_line_script(s: &str) -> LineScript {
    let (kana, han, cn_markers, latin) = count_script_profile(s);
    if kana > 0 {
        LineScript::Japanese
    } else if han > 0 {
        if han >= 6 || cn_markers > 0 {
            LineScript::Chinese
        } else {
            LineScript::HanAmbiguous
        }
    } else if latin > 0 {
        LineScript::Latin
    } else {
        LineScript::Neutral
    }
}

#[inline]
fn is_valid_cn_half(kana: usize, han: usize, cn_markers: usize) -> bool {
    kana == 0 && ((cn_markers >= 2 && han >= 2) || (cn_markers >= 1 && han >= 3) || han >= 6)
}

#[inline]
fn is_valid_jp_half(kana: usize, han: usize) -> bool {
    kana >= 1 && (kana + han) >= 2
}

#[inline]
fn lengths_comparable(cn_cjk: usize, jp_cjk: usize, max_ratio: usize) -> bool {
    let lo = cn_cjk.min(jp_cjk);
    let hi = cn_cjk.max(jp_cjk);
    lo >= 2 && lo.saturating_mul(max_ratio) >= hi
}

/// Detect and split a single bilingual (`CN + JP` or `JP + CN`) side-by-side translation line
/// into `Some((cn_part, jp_part))` so parallel translations are counted cleanly per script
/// without double-counting the same sentence in the primary total.
pub fn split_bilingual_line(raw: &str) -> Option<(String, String)> {
    // Quick bailout: bilingual CN+JP must contain at least 1 Kana and at least 2 Han chars
    let (total_kana, total_han, _, _) = count_script_profile(raw);
    if total_kana == 0 || total_han < 2 {
        return None;
    }

    // Pass 1: Newline-separated bilingual strings (e.g., `CN_LINE\nJP_LINE` in KirikiriZ PSB patches)
    if raw.contains('\n') || raw.contains('\r') {
        let mut cn_segs: Vec<String> = Vec::new();
        let mut jp_segs: Vec<String> = Vec::new();
        let mut has_unclassified = false;

        for seg in raw.split(|c| c == '\n' || c == '\r') {
            let cleaned = clean_dialogue_line(seg);
            if cleaned.is_empty() {
                continue;
            }
            let (k, h, cm, _) = count_script_profile(&cleaned);
            if k > 0 {
                jp_segs.push(cleaned);
            } else if h > 0 {
                if is_valid_cn_half(k, h, cm) || h >= 2 {
                    cn_segs.push(cleaned);
                } else {
                    has_unclassified = true;
                }
            }
        }

        if !has_unclassified && !cn_segs.is_empty() && !jp_segs.is_empty() {
            let cn_joined = cn_segs.join(" ");
            let jp_joined = jp_segs.join(" ");
            let (ck, ch, ccm, _) = count_script_profile(&cn_joined);
            let (jk, jh, _, _) = count_script_profile(&jp_joined);
            if is_valid_cn_half(ck, ch, ccm)
                && is_valid_jp_half(jk, jh)
                && lengths_comparable(ch, jk + jh, 4)
            {
                return Some((cn_joined, jp_joined));
            }
        }
    }

    // Pass 2: Single-line whitespace-delimited bilingual strings
    // (e.g. `送走艾西亚小姐后... アイシアさんを見送った後...` or `「……得去音乐教室了」 「……音楽室、行かなくちゃ」`)
    let cleaned = clean_dialogue_line(raw);
    let tokens: Vec<&str> = cleaned.split(' ').filter(|t| !t.is_empty()).collect();
    if tokens.len() < 2 {
        return None;
    }

    for split_idx in 1..tokens.len() {
        let left = tokens[..split_idx].join(" ");
        let right = tokens[split_idx..].join(" ");
        let (lk, lh, lcm, _) = count_script_profile(&left);
        let (rk, rh, rcm, _) = count_script_profile(&right);

        let left_ends_sent = left.chars().last().is_some_and(|c| {
            matches!(
                c,
                '。' | '！' | '？' | '」' | '』' | '…' | '）' | '”' | '—' | '―' | '.' | '!' | '?'
            )
        });
        let right_starts_quote = right
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '「' | '『' | '（' | '“'));
        let has_boundary = left_ends_sent || right_starts_quote;

        // CN on left, JP on right
        if is_valid_cn_half(lk, lh, lcm)
            && is_valid_jp_half(rk, rh)
            && lengths_comparable(lh, rk + rh, 3)
            && (has_boundary || (lcm >= 2 && lh >= 4))
        {
            return Some((left, right));
        }

        // JP on left, CN on right
        if is_valid_jp_half(lk, lh)
            && is_valid_cn_half(rk, rh, rcm)
            && lengths_comparable(rh, lk + lh, 3)
            && (has_boundary || (rcm >= 2 && rh >= 4))
        {
            return Some((right, left));
        }
    }

    None
}

/// Accumulator for dialogue lines, character counts, per-script JP/CN breakdowns,
/// deduplication, language detection, and sampling.
#[derive(Debug, Default)]
pub struct TextCounter {
    pub total_chars_all: u64,
    pub total_chars_no_punct: u64,
    pub unique_chars_no_punct: u64,
    pub line_count: u64,
    pub unique_line_count: u64,
    pub bilingual_line_count: u64,
    seen_long_lines: HashSet<u64>,
    seen_jp_long_lines: HashSet<u64>,
    seen_cn_long_lines: HashSet<u64>,
    seen_ambig_long_lines: HashSet<u64>,
    jp_def_chars_no_punct: u64,
    jp_def_unique_chars_no_punct: u64,
    cn_def_chars_no_punct: u64,
    cn_def_unique_chars_no_punct: u64,
    ambig_han_chars_no_punct: u64,
    ambig_han_unique_chars_no_punct: u64,
    kana_chars: u64,
    han_chars: u64,
    latin_chars: u64,
    candidate_samples: Vec<String>,
    fallback_samples: Vec<String>,
}

impl TextCounter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a raw dialogue/narration line. Applies binary-garbage rejection, bilingual
    /// side-by-side (`CN + JP`) splitting, cleaning, and `is_likely_dialogue` filtering.
    pub fn push_line(&mut self, raw: &str) -> bool {
        if has_embedded_control_chars(raw) {
            return false;
        }

        if let Some((cn_part, jp_part)) = split_bilingual_line(raw) {
            if is_likely_dialogue(&cn_part) && is_likely_dialogue(&jp_part) {
                self.push_bilingual_pair(cn_part, jp_part);
                return true;
            }
        }

        let cleaned = clean_dialogue_line(raw);
        if !is_likely_dialogue(&cleaned) {
            return false;
        }
        self.push_cleaned_line(cleaned);
        true
    }

    /// Record a split bilingual (`CN + JP`) parallel sentence pair:
    /// - `jp_chars_no_punct` and `cn_chars_no_punct` each receive their respective script counts.
    /// - Primary `total_chars_*` / `unique_chars_no_punct` / `line_count` count only one language
    ///   (the Japanese original half) so the same sentence is never double-counted.
    fn push_bilingual_pair(&mut self, cn_part: String, jp_part: String) {
        let (jp_all, jp_no_punct) = count_line_chars(&jp_part);
        let (_, cn_no_punct) = count_line_chars(&cn_part);
        if jp_all == 0 {
            return;
        }

        self.bilingual_line_count += 1;

        // Track JP script counts
        self.jp_def_chars_no_punct += jp_no_punct;
        if is_unique_line(&jp_part, &mut self.seen_jp_long_lines) {
            self.jp_def_unique_chars_no_punct += jp_no_punct;
        }

        // Track CN script counts
        self.cn_def_chars_no_punct += cn_no_punct;
        if is_unique_line(&cn_part, &mut self.seen_cn_long_lines) {
            self.cn_def_unique_chars_no_punct += cn_no_punct;
        }

        // Primary totals count the JP side once (no CN+JP doubling)
        for c in jp_part.chars() {
            if is_counted_char_no_punct(c) {
                if is_kana(c) {
                    self.kana_chars += 1;
                } else if is_han(c) {
                    self.han_chars += 1;
                } else if c.is_ascii_alphabetic() {
                    self.latin_chars += 1;
                }
            }
        }

        self.total_chars_all += jp_all;
        self.total_chars_no_punct += jp_no_punct;
        self.line_count += 1;

        if is_unique_line(&jp_part, &mut self.seen_long_lines) {
            self.unique_chars_no_punct += jp_no_punct;
            self.unique_line_count += 1;
        }

        if jp_no_punct >= 4 {
            self.candidate_samples.push(jp_part);
        } else if self.fallback_samples.len() < 100 {
            self.fallback_samples.push(jp_part);
        }
    }

    /// Push an already cleaned and validated monolingual line directly.
    pub fn push_cleaned_line(&mut self, cleaned: String) {
        let mut chars_all = 0u64;
        let mut chars_no_punct = 0u64;

        for c in cleaned.chars() {
            if is_counted_char_all(c) {
                chars_all += 1;
            }
            if is_counted_char_no_punct(c) {
                chars_no_punct += 1;
                if is_kana(c) {
                    self.kana_chars += 1;
                } else if is_han(c) {
                    self.han_chars += 1;
                } else if c.is_ascii_alphabetic() {
                    self.latin_chars += 1;
                }
            }
        }

        if chars_all == 0 {
            return;
        }

        self.total_chars_all += chars_all;
        self.total_chars_no_punct += chars_no_punct;
        self.line_count += 1;

        if is_unique_line(&cleaned, &mut self.seen_long_lines) {
            self.unique_chars_no_punct += chars_no_punct;
            self.unique_line_count += 1;
        }

        match classify_line_script(&cleaned) {
            LineScript::Japanese => {
                self.jp_def_chars_no_punct += chars_no_punct;
                if is_unique_line(&cleaned, &mut self.seen_jp_long_lines) {
                    self.jp_def_unique_chars_no_punct += chars_no_punct;
                }
            }
            LineScript::Chinese => {
                self.cn_def_chars_no_punct += chars_no_punct;
                if is_unique_line(&cleaned, &mut self.seen_cn_long_lines) {
                    self.cn_def_unique_chars_no_punct += chars_no_punct;
                }
            }
            LineScript::HanAmbiguous => {
                self.ambig_han_chars_no_punct += chars_no_punct;
                if is_unique_line(&cleaned, &mut self.seen_ambig_long_lines) {
                    self.ambig_han_unique_chars_no_punct += chars_no_punct;
                }
            }
            LineScript::Latin | LineScript::Neutral => {}
        }

        // Keep sample candidates for evenly-spaced QA output
        if chars_no_punct >= 4 {
            self.candidate_samples.push(cleaned);
        } else if self.fallback_samples.len() < 100 {
            self.fallback_samples.push(cleaned);
        }
    }

    /// Compute explicit per-script Japanese and Chinese character breakdowns.
    pub fn script_breakdown(&self) -> ScriptBreakdown {
        let mut jp = self.jp_def_chars_no_punct;
        let mut jp_uniq = self.jp_def_unique_chars_no_punct;
        let mut cn = self.cn_def_chars_no_punct;
        let mut cn_uniq = self.cn_def_unique_chars_no_punct;

        if self.ambig_han_chars_no_punct > 0 {
            if cn > jp {
                cn += self.ambig_han_chars_no_punct;
                cn_uniq += self.ambig_han_unique_chars_no_punct;
            } else {
                jp += self.ambig_han_chars_no_punct;
                jp_uniq += self.ambig_han_unique_chars_no_punct;
            }
        }

        ScriptBreakdown {
            jp_chars_no_punct: jp,
            cn_chars_no_punct: cn,
            unique_jp_chars_no_punct: jp_uniq,
            unique_cn_chars_no_punct: cn_uniq,
        }
    }

    fn is_substantial_bilingual(&self, b: ScriptBreakdown) -> bool {
        if self.bilingual_line_count == 0 || b.jp_chars_no_punct == 0 || b.cn_chars_no_punct == 0 {
            return false;
        }
        let lo = b.jp_chars_no_punct.min(b.cn_chars_no_punct);
        let hi = b.jp_chars_no_punct.max(b.cn_chars_no_punct);
        self.bilingual_line_count.saturating_mul(2) >= self.line_count
            || (self.bilingual_line_count >= 10 && lo.saturating_mul(20) >= hi)
    }

    fn is_substantial_mixed(&self, b: ScriptBreakdown) -> bool {
        let lo = b.jp_chars_no_punct.min(b.cn_chars_no_punct);
        let hi = b.jp_chars_no_punct.max(b.cn_chars_no_punct);
        lo > 0 && hi > 0 && lo.saturating_mul(10) >= hi && (lo >= 500 || lo.saturating_mul(5) >= hi)
    }

    /// Returns an explanatory note if bilingual side-by-side lines or substantial mixed JP+CN
    /// script content was encountered.
    pub fn bilingual_or_mixed_note(&self) -> Option<String> {
        let b = self.script_breakdown();
        if self.is_substantial_bilingual(b) {
            return Some(format!(
                "Bilingual CN+JP patch detected: split {} side-by-side lines without double-counting (JP: {} chars / {} unique, CN: {} chars / {} unique)",
                self.bilingual_line_count,
                b.jp_chars_no_punct,
                b.unique_jp_chars_no_punct,
                b.cn_chars_no_punct,
                b.unique_cn_chars_no_punct
            ));
        }
        if self.is_substantial_mixed(b) {
            return Some(format!(
                "Mixed JP/CN script content detected (JP: {} chars / {} unique, CN: {} chars / {} unique)",
                b.jp_chars_no_punct,
                b.unique_jp_chars_no_punct,
                b.cn_chars_no_punct,
                b.unique_cn_chars_no_punct
            ));
        }
        None
    }

    /// Detect the dominant language from accumulated character and per-script statistics.
    pub fn detected_language(&self) -> DetectedLanguage {
        let b = self.script_breakdown();
        if self.is_substantial_bilingual(b) || self.is_substantial_mixed(b) {
            return DetectedLanguage::Mixed;
        }

        let cjk = self.kana_chars + self.han_chars;
        let total = cjk + self.latin_chars;
        if total == 0 {
            return DetectedLanguage::Unknown;
        }
        if self.latin_chars * 100 >= total * 70 {
            return DetectedLanguage::English;
        }
        if cjk == 0 {
            return DetectedLanguage::Unknown;
        }
        let kana_pct = (self.kana_chars * 100) / cjk;
        if kana_pct >= 15 {
            DetectedLanguage::Japanese
        } else if kana_pct < 2 {
            DetectedLanguage::Chinese
        } else {
            DetectedLanguage::Mixed
        }
    }

    /// Return up to `count` evenly spaced cleaned dialogue lines for human QA.
    pub fn take_samples(&self, count: usize) -> Vec<String> {
        if count == 0 {
            return Vec::new();
        }
        let pool = if !self.candidate_samples.is_empty() {
            &self.candidate_samples
        } else {
            &self.fallback_samples
        };
        if pool.is_empty() {
            return Vec::new();
        }
        if pool.len() <= count {
            return pool.clone();
        }
        let mut out = Vec::with_capacity(count);
        let step = (pool.len() - 1) as f64 / (count - 1).max(1) as f64;
        for i in 0..count {
            let idx = if count == 1 {
                pool.len() / 2
            } else {
                (i as f64 * step).round() as usize
            };
            let idx = idx.min(pool.len() - 1);
            out.push(pool[idx].clone());
        }
        out
    }
}

#[inline]
fn count_line_chars(s: &str) -> (u64, u64) {
    let mut all = 0u64;
    let mut no_punct = 0u64;
    for c in s.chars() {
        if is_counted_char_all(c) {
            all += 1;
        }
        if is_counted_char_no_punct(c) {
            no_punct += 1;
        }
    }
    (all, no_punct)
}

#[inline]
fn is_unique_line(cleaned: &str, seen: &mut HashSet<u64>) -> bool {
    // Deduplicate normalized lines with length > 6 chars while always counting
    // short natural interjections (<= 6 chars) like "……", "うん", "嗯".
    let norm = normalize_for_dedup(cleaned);
    let norm_len = norm.chars().count();
    if norm_len > 6 {
        seen.insert(fnv1a_64(&norm))
    } else {
        true
    }
}
