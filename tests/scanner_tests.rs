//! Synthetic in-memory unit & integration tests for `vn_wordcount`.

use flate2::write::ZlibEncoder;
use flate2::Compression;
use sha1::{Digest, Sha1};
use std::io::{Cursor, Write};
use tempfile::TempDir;
use vn_wordcount::count::{
    decode_bytes, is_likely_dialogue, split_bilingual_line, DetectedLanguage, EncodingHint,
    TextCounter,
};
use vn_wordcount::engines::artemis::{extract_ast_dialogue, read_pfs_entry_bytes, read_pfs_index};
use vn_wordcount::engines::asar::{read_asar_entry_bytes, read_asar_index};
use vn_wordcount::engines::bgi::{
    decompress_dsc, extract_bgi_script_raw_strings, read_bgi_arc_entries,
};
use vn_wordcount::engines::circus::{
    clean_circus_text, extract_mes_from_pck_reader, extract_mes_raw_dialogue_bytes,
};
use vn_wordcount::engines::fvp::parse_fvp_hcb_strings;
use vn_wordcount::engines::kirikiri::{
    parse_ks_script, read_xp3_entry_bytes, read_xp3_index_from_reader, strip_ks_tags,
    Xp3IndexResult,
};
use vn_wordcount::engines::nscripter::{
    clean_nscripter_dialogue_line, decrypt_nscript_dat, parse_nscripter_script,
};
use vn_wordcount::engines::rpa::{
    clean_renpy_text, parse_rpy_script, read_rpa_entry_bytes, read_rpa_index,
};
use vn_wordcount::{scan_game_dir_with_options, ScanOptions, ScanStatus};

#[test]
fn test_counting_dedup_and_interjections() {
    let mut counter = TextCounter::new();

    // Long line repeated twice: should be deduplicated (> 6 chars)
    assert!(counter.push_line("「おはようございます、先輩！」"));
    assert!(counter.push_line("「おはようございます、先輩！」"));

    // Short natural interjections (<= 6 chars) repeated: should NOT be deduplicated
    assert!(counter.push_line("うん"));
    assert!(counter.push_line("うん"));
    assert!(counter.push_line("……"));
    assert!(counter.push_line("……"));

    // Noise rejected
    assert!(!counter.push_line("bg_school_morning.png"));
    assert!(!counter.push_line("VOICE\\ch01_001.ogg"));
    assert!(!counter.push_line("セーブ"));
    assert!(!counter.push_line("$flag_route_a"));
    assert!(!counter.push_line("http://example.com"));

    // "おはようございます先輩" = 11 chars no-punct (x2 = 22), "うん" = 2 (x2 = 4), "……" = 0 no-punct
    assert_eq!(counter.total_chars_no_punct, 26);
    // Unique: 11 (deduped once) + 2 + 2 = 15
    assert_eq!(counter.unique_chars_no_punct, 15);
    assert_eq!(counter.line_count, 6);
    assert_eq!(counter.unique_line_count, 5);
    assert_eq!(counter.detected_language(), DetectedLanguage::Japanese);
}

#[test]
fn test_encodings_decoding() {
    let jp = "「桜の花びらが舞い落ちる。」";
    let cn = "「今天天气真不错，我们去公园散步吧。」";

    // UTF-8 with BOM
    let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
    utf8_bom.extend_from_slice(jp.as_bytes());
    assert_eq!(decode_bytes(&utf8_bom, EncodingHint::Auto), jp);

    // UTF-16LE with BOM
    let mut utf16le = vec![0xFF, 0xFE];
    for u in jp.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(decode_bytes(&utf16le, EncodingHint::Auto), jp);

    // UTF-16BE with BOM
    let mut utf16be = vec![0xFE, 0xFF];
    for u in cn.encode_utf16() {
        utf16be.extend_from_slice(&u.to_be_bytes());
    }
    assert_eq!(decode_bytes(&utf16be, EncodingHint::Auto), cn);

    // Shift-JIS
    let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(jp);
    assert_eq!(decode_bytes(&sjis, EncodingHint::Auto), jp);

    // GBK / GB18030
    let (gbk, _, _) = encoding_rs::GB18030.encode(cn);
    assert_eq!(decode_bytes(&gbk, EncodingHint::Auto), cn);

    // Big5 explicit hint
    let trad = "「這個故事真精彩。」";
    let (big5, _, _) = encoding_rs::BIG5.encode(trad);
    assert_eq!(decode_bytes(&big5, EncodingHint::Big5), trad);
}

#[test]
fn test_dialogue_heuristics_and_languages() {
    assert!(is_likely_dialogue("「こんにちは！」"));
    assert!(is_likely_dialogue("嗯"));
    assert!(is_likely_dialogue("……"));
    assert!(is_likely_dialogue("Good morning, everyone!"));
    assert!(!is_likely_dialogue("Config"));
    assert!(!is_likely_dialogue("title_bg.tlg"));
    assert!(!is_likely_dialogue("ev_01_a"));
    assert!(!is_likely_dialogue("SYSTEM_ERROR"));

    let mut cn_counter = TextCounter::new();
    cn_counter.push_line("「我们一起回家吧，今天辛苦你了。」");
    assert_eq!(cn_counter.detected_language(), DetectedLanguage::Chinese);

    let mut en_counter = TextCounter::new();
    en_counter.push_line("The morning sun shone brightly through the classroom window.");
    assert_eq!(en_counter.detected_language(), DetectedLanguage::English);
}

#[test]
fn test_kirikiri_ks_cleaner_and_synthetic_xp3() {
    let ks = "\
; Comment line should be skipped
*start|Prologue
@bg storage=school.jpg
[iscript]
var x = 'こんにちは';
[endscript]
[macro name=test]
これはマクロ内部
[endmacro]
#ヒロイン
「[ruby text=\"さくら\"]桜が綺麗に咲いているね[r]一緒に見ようよ！」[l][p]
@wait time=500
[[Literal bracket]]と言った。
";
    assert_eq!(
        strip_ks_tags("「[ruby text=\"さくら\"]桜が綺麗に咲いているね[r]一緒に見ようよ！」[l][p]"),
        "「桜が綺麗に咲いているね 一緒に見ようよ！」"
    );

    let mut counter = TextCounter::new();
    parse_ks_script(ks, &mut counter);
    assert_eq!(counter.line_count, 2);
    assert!(counter.total_chars_no_punct > 20);

    // Build a synthetic XP3 v2 archive in memory with zlib-compressed segment and zlib-compressed index
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(ks.as_bytes()).unwrap();
    let comp_ks = enc.finish().unwrap();

    let mut xp3 = Vec::new();
    xp3.extend_from_slice(b"XP3\r\n \n\x1a\x8bg\x01"); // 11 bytes
    xp3.extend_from_slice(&0x17u64.to_le_bytes()); // offset 11..19 (v2 marker)
    xp3.extend_from_slice(&1u32.to_le_bytes()); // minor version
    xp3.push(0x80); // flag
    xp3.extend_from_slice(&0u64.to_le_bytes()); // index size placeholder
    let idx_off_pos = xp3.len();
    xp3.extend_from_slice(&0u64.to_le_bytes()); // index offset placeholder

    let seg_offset = xp3.len() as u64;
    xp3.extend_from_slice(&comp_ks);
    let idx_offset = xp3.len() as u64;

    // Patch index offset in header
    xp3[idx_off_pos..idx_off_pos + 8].copy_from_slice(&idx_offset.to_le_bytes());

    // Build File chunk containing info + segm
    let fname_u16: Vec<u16> = "scenario/prologue.ks".encode_utf16().collect();
    let mut info = Vec::new();
    info.extend_from_slice(&0u32.to_le_bytes()); // flags = unencrypted
    info.extend_from_slice(&(ks.len() as u64).to_le_bytes());
    info.extend_from_slice(&(comp_ks.len() as u64).to_le_bytes());
    info.extend_from_slice(&(fname_u16.len() as u16).to_le_bytes());
    for u in fname_u16 {
        info.extend_from_slice(&u.to_le_bytes());
    }

    let mut segm = Vec::new();
    segm.extend_from_slice(&1u32.to_le_bytes()); // compressed
    segm.extend_from_slice(&seg_offset.to_le_bytes());
    segm.extend_from_slice(&(ks.len() as u64).to_le_bytes());
    segm.extend_from_slice(&(comp_ks.len() as u64).to_le_bytes());

    let mut file_chunk_body = Vec::new();
    file_chunk_body.extend_from_slice(b"info");
    file_chunk_body.extend_from_slice(&(info.len() as u64).to_le_bytes());
    file_chunk_body.extend_from_slice(&info);
    file_chunk_body.extend_from_slice(b"segm");
    file_chunk_body.extend_from_slice(&(segm.len() as u64).to_le_bytes());
    file_chunk_body.extend_from_slice(&segm);

    let mut raw_index = Vec::new();
    raw_index.extend_from_slice(b"File");
    raw_index.extend_from_slice(&(file_chunk_body.len() as u64).to_le_bytes());
    raw_index.extend_from_slice(&file_chunk_body);

    let mut idx_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    idx_enc.write_all(&raw_index).unwrap();
    let comp_idx = idx_enc.finish().unwrap();

    xp3.push(0x01); // zlib compressed index
    xp3.extend_from_slice(&(comp_idx.len() as u64).to_le_bytes());
    xp3.extend_from_slice(&(raw_index.len() as u64).to_le_bytes());
    xp3.extend_from_slice(&comp_idx);

    let mut cur = Cursor::new(&xp3);
    let Xp3IndexResult::Entries(entries) = read_xp3_index_from_reader(&mut cur).unwrap() else {
        panic!("expected unencrypted XP3 entries");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "scenario/prologue.ks");
    let extracted = read_xp3_entry_bytes(&mut cur, &entries[0]).unwrap();
    assert_eq!(String::from_utf8(extracted).unwrap(), ks);
}

#[test]
fn test_circus_mes_v1_v3_and_pck() {
    // Build a synthetic CIRCUS v3 .mes (D.C.4 / Dal Segno style) with -0x20 shifted Shift-JIS dialogue
    let line1 = "「おはよう！今日もいい天気だね。」";
    let (sjis1, _, _) = encoding_rs::SHIFT_JIS.encode(line1);
    let shifted1: Vec<u8> = sjis1.iter().map(|b| b.wrapping_sub(0x20)).collect();

    let mut mes = Vec::new();
    mes.extend_from_slice(&2u32.to_le_bytes()); // entry_count = 2
    mes.extend_from_slice(&3u32.to_le_bytes()); // version = 3
    mes.extend_from_slice(&0u32.to_le_bytes()); // second u32 in table -> table_end = 12
    mes.extend_from_slice(&1u16.to_le_bytes()); // u16_cnt = 1
    mes.extend_from_slice(&0u16.to_le_bytes()); // 1 u16 entry -> code_start = 16
    mes.extend_from_slice(&[0x03, 0x01, 0x00]); // line id
    mes.push(0x6B); // dialogue opcode
    mes.extend_from_slice(&shifted1);
    mes.extend_from_slice(&[0x00, 0x06, 0x00, 0x00]); // NUL + wait trailer

    let extracted = extract_mes_raw_dialogue_bytes(&mes);
    assert_eq!(extracted.len(), 1);
    let (dec, _, _) = encoding_rs::SHIFT_JIS.decode(&extracted[0]);
    assert_eq!(clean_circus_text(&dec), line1);

    // Pack that .mes into a synthetic CIRCUS .pck archive and verify extraction
    let mut pck = Vec::new();
    pck.extend_from_slice(&1u32.to_le_bytes()); // count = 1
    let data_offset = (4 + 8 + 64) as u32;
    pck.extend_from_slice(&data_offset.to_le_bytes());
    pck.extend_from_slice(&(mes.len() as u32).to_le_bytes());
    let mut name_buf = [0u8; 56];
    name_buf[..9].copy_from_slice(b"intro.mes");
    pck.extend_from_slice(&name_buf);
    pck.extend_from_slice(&data_offset.to_le_bytes());
    pck.extend_from_slice(&(mes.len() as u32).to_le_bytes());
    pck.extend_from_slice(&mes);

    let mut cur = Cursor::new(&pck);
    let files = extract_mes_from_pck_reader(&mut cur).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].0, "intro.mes");
    assert_eq!(files[0].1, mes);
}

#[test]
fn classic_mes_speaker_and_high_line_id() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("disc/game/AdvData/MES");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(tmp.path().join("disc/game/demo.exe"), b"MZ").unwrap();
    let mut data = vec![1, 0, 0, 0, 8, 0, 0, 0];
    let raw = encoding_rs::SHIFT_JIS.encode("ひらがなのテストです。").0;
    let shifted: Vec<_> = raw.iter().map(|b| b.wrapping_sub(32)).collect();
    for prefix in [&[0x4b, 0x62, 0xa0, 0][..], &[3, 7, 1]] {
        data.extend_from_slice(prefix);
        data.push(0x4c);
        data.extend_from_slice(&shifted);
        data.extend_from_slice(&[0, 7, 0, 0]);
    }
    data.push(0x4c);
    data.extend_from_slice(&shifted);
    data.extend_from_slice(&[0, 7]); // truncated wait
    assert_eq!(extract_mes_raw_dialogue_bytes(&data), [raw.to_vec(), raw.to_vec()]);
    std::fs::write(dir.join("scene.mes"), data).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions::default()).unwrap();
    assert_eq!(res.engine_id, "circus");
    assert_eq!(res.line_count, 2);
}

#[test]
fn bgi_debug_references_are_not_messages() {
    let mut script = b"BurikoCompiledScriptVer1.00\0".to_vec();
    script.extend_from_slice(&4u32.to_le_bytes());
    let code = [3u32, 0, 3, 0, 3, 0, 0x140, 3, 0, 0x3f, 1, 0xfb];
    for word in code {
        script.extend_from_slice(&word.to_le_bytes());
    }
    let line = "「これはテストです。」";
    for (index, s) in [
        (1, r"X:\仮\source file.txt"),
        (3, "ひらがな"),
        (5, line),
        (8, "PrintMessage ひらがな"),
    ] {
        let offset = (script.len() - 32) as u32;
        let pos = 32 + 4 * index;
        script[pos..pos + 4].copy_from_slice(&offset.to_le_bytes());
        script.extend_from_slice(&encoding_rs::SHIFT_JIS.encode(s).0);
        script.push(0);
    }
    let strings = extract_bgi_script_raw_strings(&script);
    assert_eq!(strings, [encoding_rs::SHIFT_JIS.encode(line).0.to_vec()]);
}

#[test]
fn test_bgi_arc_dsc_and_compiled_script() {
    // 1. Build a synthetic BurikoCompiledScriptVer1.00
    let dialogue = "「刀を抜く時が来たようだな。」";
    let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(dialogue);

    let mut script = Vec::new();
    script.extend_from_slice(b"BurikoCompiledScriptVer1.00\0"); // 28 bytes
    script.extend_from_slice(&4u32.to_le_bytes()); // extra_hdr = 4 -> code_start = 32
    // Code at offset 32: PushString (0x03) with rel_off = 12 (so abs_off = 44)
    script.extend_from_slice(&0x0000_0003u32.to_le_bytes());
    script.extend_from_slice(&12u32.to_le_bytes());
    script.extend_from_slice(&0x0000_0000u32.to_le_bytes()); // pad/ret
    // String table at abs_off = 44
    script.extend_from_slice(&sjis);
    script.push(0);

    let raw_strs = extract_bgi_script_raw_strings(&script);
    assert_eq!(raw_strs.len(), 1);
    let (dec, _, _) = encoding_rs::SHIFT_JIS.decode(&raw_strs[0]);
    assert_eq!(dec, dialogue);

    // 2. Pack into a synthetic BURIKO ARC20 archive
    let mut arc = Vec::new();
    arc.extend_from_slice(b"BURIKO ARC20");
    arc.extend_from_slice(&1u32.to_le_bytes());
    let mut entry = [0u8; 128];
    entry[..8].copy_from_slice(b"ch01_001");
    entry[96..100].copy_from_slice(&0u32.to_le_bytes());
    entry[100..104].copy_from_slice(&(script.len() as u32).to_le_bytes());
    arc.extend_from_slice(&entry);
    arc.extend_from_slice(&script);

    let mut cur = Cursor::new(&arc);
    let entries = read_bgi_arc_entries(&mut cur).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "ch01_001");
    assert_eq!(entries[0].size as usize, script.len());

    // Nested packs are discoverable even without a root system pack.
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("game.exe"), b"MZ").unwrap();
    std::fs::create_dir(tmp.path().join("packs")).unwrap();
    std::fs::write(tmp.path().join("packs/story.ARC"), &arc).unwrap();
    let scan = || scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 1, ..Default::default() }).unwrap();
    assert_eq!(scan().samples, [dialogue]);
    std::fs::write(tmp.path().join("patch.arc"), &arc).unwrap();
    assert_eq!(scan().line_count, 1);

    // 3. Synthetic DSC FORMAT 1.00 stream with fixed 1-bit codes for 2 symbols ('A' and 'B')
    let key: u32 = 0x1234_5678;
    let mut k = key;
    let mut dsc = Vec::new();
    dsc.extend_from_slice(b"DSC FORMAT 1.00\0");
    dsc.extend_from_slice(&key.to_le_bytes());
    dsc.extend_from_slice(&4u32.to_le_bytes()); // unpacked_size = 4
    dsc.extend_from_slice(&4u32.to_le_bytes()); // dec_count = 4
    dsc.extend_from_slice(&0u32.to_le_bytes());
    for sym in 0..512usize {
        k = k.wrapping_mul(0x015A_4E35).wrapping_add(1);
        let kb = ((k >> 16) & 0x7FFF) as u8;
        let depth: u8 = if sym == b'A' as usize || sym == b'B' as usize {
            1
        } else {
            0
        };
        dsc.push(depth.wrapping_add(kb));
    }
    // Canonical codes: 'A' = 0, 'B' = 1 -> bits "0101_0000" = 0x50 -> "ABAB"
    dsc.push(0b0101_0000);
    let unpacked = decompress_dsc(&dsc).unwrap();
    assert_eq!(unpacked, b"ABAB");
}

#[test]
fn test_fvp_hcb_bytecode_parser() {
    let line = "「星空の下で約束をしよう。」";
    let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(line);

    let mut code = Vec::new();
    code.extend_from_slice(&[0x01, 0x00, 0x00]); // init_stack
    // Push asset filename before AudioLoad syscall (index 0) -> should be filtered out
    code.push(0x0E);
    let asset = b"bgm01.ogg\0";
    code.push(asset.len() as u8);
    code.extend_from_slice(asset);
    code.extend_from_slice(&[0x03, 0x00, 0x00]); // call_sys 0 (AudioLoad)
    // Push dialogue before script helper call (0x02) -> should be kept
    code.push(0x0E);
    code.push((sjis.len() + 1) as u8);
    code.extend_from_slice(&sjis);
    code.push(0x00);
    code.extend_from_slice(&[0x02, 0x10, 0x00, 0x00, 0x00]); // call
    code.push(0x04); // ret

    let sys_off = (4 + code.len()) as u32;
    let mut hcb = Vec::new();
    hcb.extend_from_slice(&sys_off.to_le_bytes());
    hcb.extend_from_slice(&code);
    // Syscall metadata at sys_off
    hcb.extend_from_slice(&4u32.to_le_bytes()); // entry_point
    hcb.extend_from_slice(&0u16.to_le_bytes());
    hcb.extend_from_slice(&0u16.to_le_bytes());
    hcb.extend_from_slice(&0u16.to_le_bytes());
    hcb.push(5); // title len
    hcb.extend_from_slice(b"Test\0");
    hcb.extend_from_slice(&1u16.to_le_bytes()); // 1 syscall
    hcb.push(1); // arg count
    hcb.push(10); // name len
    hcb.extend_from_slice(b"AudioLoad\0");

    let (strs, syscalls) = parse_fvp_hcb_strings(&hcb).unwrap();
    assert_eq!(syscalls, vec!["AudioLoad"]);
    assert_eq!(strs.len(), 1);
    let (dec, _, _) = encoding_rs::SHIFT_JIS.decode(&strs[0]);
    assert_eq!(dec, line);
}

#[test]
fn test_artemis_pfs_pf8_and_ast_parser() {
    let ast = r#"
ast = {
  block_00000 = {
    {"bg", file="bg01"},
    text = {
      ja = {
        { "「こんばんは、いらっしゃいませ！」", {"rt2"}, "「ご注文はお決まりですか？」" },
      },
      cn = {
        { "「晚上好，欢迎光临！」", {"rt2"}, "「请问您想点些什么？」" },
      },
    },
  },
}
"#;

    let mut counter = TextCounter::new();
    extract_ast_dialogue(ast, &mut counter);
    // Should prefer `cn` and NOT double-count `ja`
    assert_eq!(counter.line_count, 1);
    assert_eq!(counter.detected_language(), DetectedLanguage::Chinese);

    // Build a synthetic pf8 archive (SHA-1 XOR encrypted payload)
    let entry_name = b"script/ch01.ast";
    let mut index = Vec::new();
    index.extend_from_slice(&1u32.to_le_bytes()); // count = 1
    index.extend_from_slice(&(entry_name.len() as u32).to_le_bytes());
    index.extend_from_slice(entry_name);
    index.extend_from_slice(&0u32.to_le_bytes()); // unk
    let payload_offset = (7 + index.len() + 8) as u32;
    index.extend_from_slice(&payload_offset.to_le_bytes());
    index.extend_from_slice(&(ast.len() as u32).to_le_bytes());

    let mut hasher = Sha1::new();
    hasher.update(&index);
    let key = hasher.finalize();

    let mut encrypted_payload = ast.as_bytes().to_vec();
    for (i, b) in encrypted_payload.iter_mut().enumerate() {
        *b ^= key[i % 20];
    }

    let mut pfs = Vec::new();
    pfs.extend_from_slice(b"pf8");
    pfs.extend_from_slice(&(index.len() as u32).to_le_bytes());
    pfs.extend_from_slice(&index);
    pfs.extend_from_slice(&encrypted_payload);

    let mut cur = Cursor::new(&pfs);
    let idx = read_pfs_index(&mut cur).unwrap();
    assert_eq!(idx.version, b'8');
    assert_eq!(idx.entries.len(), 1);
    let decoded = read_pfs_entry_bytes(&mut cur, &idx.entries[0], idx.xor_key).unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), ast);
}

#[test]
fn test_plaintext_chinese_patch_excludes_noise() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    // Noise files that must be strictly ignored
    std::fs::write(
        dir.join("README.txt"),
        "这是一份很长的说明文档，包含很多中文字符，但绝对不应该被算入游戏剧本文本中！".repeat(20),
    )
    .unwrap();
    std::fs::write(
        dir.join("config.json"),
        r#"{"title": "设置文件", "author": "测试"}"#,
    )
    .unwrap();

    // Genuine external Chinese patch JSON
    let mut rows = Vec::new();
    for i in 0..20 {
        rows.push(serde_json::json!({
            "id": i,
            "original": format!("「テストの台詞番号{}です。」", i),
            "translation": format!("「这是第{}句测试对话，用来验证汉化补丁扫描器。」", i),
        }));
    }
    std::fs::write(
        dir.join("script_chs.json"),
        serde_json::to_string_pretty(&rows).unwrap(),
    )
    .unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "plain_patch");
    assert_eq!(res.detected_language, DetectedLanguage::Chinese);
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 20);
    assert_eq!(res.samples.len(), 5);
}

#[test]
fn test_bilingual_line_splitting_and_script_breakdown() {
    // Space-separated bilingual line (D.C.5 style)
    let line_space = "送走艾西亚小姐后，我和有里咲在一棵大樱花树下商量着下一步行动。 アイシアさんを見送った後、俺と有里咲は大きな桜の木の下で次の行動を話し合っていた。";
    let (cn1, jp1) = split_bilingual_line(line_space).expect("expected space-separated bilingual split");
    assert!(cn1.starts_with("送走艾西亚小姐后"));
    assert!(jp1.starts_with("アイシアさんを見送った後"));

    // Newline-separated bilingual line (raw PSB style)
    let line_nl = "「……得去音乐教室了」\n「……音楽室、行かなくちゃ」";
    let (cn2, jp2) = split_bilingual_line(line_nl).expect("expected newline-separated bilingual split");
    assert_eq!(cn2, "「……得去音乐教室了」");
    assert_eq!(jp2, "「……音楽室、行かなくちゃ」");

    // Monolingual Japanese line with space must NOT be falsely split
    assert!(split_bilingual_line("「いけないいけない。寮の部屋に、辞書置いて来 ちゃったよ」").is_none());
    assert!(split_bilingual_line("学園長！\n大変です！").is_none());

    let mut counter = TextCounter::new();
    assert!(counter.push_line(line_space));
    assert!(counter.push_line(line_nl));
    // Duplicate of line_nl should deduplicate in both JP and CN unique counts
    assert!(counter.push_line(line_nl));

    let b = counter.script_breakdown();
    assert_eq!(counter.line_count, 3);
    assert_eq!(counter.unique_line_count, 2);
    assert_eq!(counter.bilingual_line_count, 3);
    assert_eq!(counter.detected_language(), DetectedLanguage::Mixed);

    // Primary total must count ONLY ONE language side (not CN + JP doubled!)
    assert_eq!(counter.total_chars_no_punct, b.jp_chars_no_punct);
    assert_eq!(counter.unique_chars_no_punct, b.unique_jp_chars_no_punct);
    assert!(b.jp_chars_no_punct > 40);
    assert!(b.cn_chars_no_punct > 30);
    assert!(b.unique_jp_chars_no_punct < b.jp_chars_no_punct);
    assert!(b.unique_cn_chars_no_punct < b.cn_chars_no_punct);
    assert!(counter.bilingual_or_mixed_note().is_some());
}

#[test]
fn test_tighter_noise_filtering() {
    // Asset tokens, stand-ins, prefixes, placeholders
    assert!(!is_likely_dialogue("愛乃亜.stand"));
    assert!(!is_likely_dialogue("背景_教室.png"));
    assert!(!is_likely_dialogue("voice_001.ogg"));
    assert!(!is_likely_dialogue("opening.mpg"));
    assert!(!is_likely_dialogue("cg_アイキャッチ"));
    assert!(!is_likely_dialogue("ロゴクリック"));
    assert!(!is_likely_dialogue("◆タイトル名◆"));

    // BGI / VN boilerplate & config prompts
    assert!(!is_likely_dialogue("１８歳未満の方はプレイできません。ご了承ください。"));
    assert!(!is_likely_dialogue("が設定されました。 １から８の間で設定してください"));
    assert!(!is_likely_dialogue("→あっぷりけ公式ＨＰはこちら←"));
    assert!(!is_likely_dialogue(
        "『環境情報保存』を選んで表示されたテキストをコピーしてお知らせください。"
    ));

    // Corrupted / binary garbage (standalone radicals, control chars, PUA/replacement heavy)
    assert!(!is_likely_dialogue("犭胞蓝裆"));
    assert!(!is_likely_dialogue("abc\x03def\x07"));
    assert!(!is_likely_dialogue("\u{E001}\u{E002}\u{E003}あ"));
    assert!(!is_likely_dialogue("\u{FFFD}\u{FFFD}あいう"));

    // Real dialogue & narration must stay intact
    assert!(is_likely_dialogue("「先ほどから司さん、記憶があやふやなようですけれど」"));
    assert!(is_likely_dialogue("「1541不過這種程度的，只有被委託調\u{e06d}時才會做，因為無論如何都很花時間」"));
    assert!(is_likely_dialogue("早春、天京──"));
    assert!(is_likely_dialogue("どこまでも続く物語"));

    let mut counter = TextCounter::new();
    assert!(!counter.push_line("壊れた\x02バイナリ"));
    assert!(!counter.push_line("愛乃亜.stand"));
    assert!(!counter.push_line("犭胞蓝裆"));
    assert!(counter.push_line("「おはようございます！」"));
    assert_eq!(counter.line_count, 1);
}

fn build_synthetic_xp3(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut xp3 = Vec::new();
    xp3.extend_from_slice(b"XP3\r\n \n\x1a\x8bg\x01");
    let idx_off_pos = xp3.len();
    xp3.extend_from_slice(&0u64.to_le_bytes());

    let mut raw_index = Vec::new();
    for (name, data) in entries {
        let seg_offset = xp3.len() as u64;
        xp3.extend_from_slice(data);

        let fname_u16: Vec<u16> = name.encode_utf16().collect();
        let mut info = Vec::new();
        info.extend_from_slice(&0u32.to_le_bytes());
        info.extend_from_slice(&(data.len() as u64).to_le_bytes());
        info.extend_from_slice(&(data.len() as u64).to_le_bytes());
        info.extend_from_slice(&(fname_u16.len() as u16).to_le_bytes());
        for u in fname_u16 {
            info.extend_from_slice(&u.to_le_bytes());
        }

        let mut segm = Vec::new();
        segm.extend_from_slice(&0u32.to_le_bytes()); // uncompressed
        segm.extend_from_slice(&seg_offset.to_le_bytes());
        segm.extend_from_slice(&(data.len() as u64).to_le_bytes());
        segm.extend_from_slice(&(data.len() as u64).to_le_bytes());

        let mut file_body = Vec::new();
        file_body.extend_from_slice(b"info");
        file_body.extend_from_slice(&(info.len() as u64).to_le_bytes());
        file_body.extend_from_slice(&info);
        file_body.extend_from_slice(b"segm");
        file_body.extend_from_slice(&(segm.len() as u64).to_le_bytes());
        file_body.extend_from_slice(&segm);

        raw_index.extend_from_slice(b"File");
        raw_index.extend_from_slice(&(file_body.len() as u64).to_le_bytes());
        raw_index.extend_from_slice(&file_body);
    }

    let idx_offset = xp3.len() as u64;
    xp3[idx_off_pos..idx_off_pos + 8].copy_from_slice(&idx_offset.to_le_bytes());
    xp3.push(0x00); // uncompressed index
    xp3.extend_from_slice(&(raw_index.len() as u64).to_le_bytes());
    xp3.extend_from_slice(&raw_index);
    xp3
}

#[test]
fn kirikiri_opaque_index_names_and_loose_override() {
    let tmp = TempDir::new().unwrap();
    let mut xp3 = build_synthetic_xp3(&[("壱", &[0x95; 32])]);
    let info = xp3.windows(4).position(|w| w == b"info").unwrap();
    xp3[info + 12..info + 16].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    std::fs::write(tmp.path().join("data.xp3"), xp3).unwrap();
    let scan = || scan_game_dir_with_options(tmp.path(), &ScanOptions::default()).unwrap();
    assert_eq!(scan().status, ScanStatus::EncryptedUnsupported);
    std::fs::write(tmp.path().join("scene.ks"), "「これはテストです。」[p]\n").unwrap();
    assert_eq!(scan().line_count, 1);
}

#[test]
fn test_kirikiri_patch_overlay_dedup_by_basename() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    // Base archive stores script under `scenario/ch01.ks` (Japanese)
    let base_ks = "「おはようございます、今日はいい天気ですね。」[p]\n";
    let base_xp3 = build_synthetic_xp3(&[("scenario/ch01.ks", base_ks.as_bytes())]);
    std::fs::write(dir.join("data.xp3"), base_xp3).unwrap();

    // Patch archive stores flat `ch01.ks` (Chinese translation overriding base script)
    let patch_ks = "「早上好，今天天气真不错呢。」[p]\n";
    let patch_xp3 = build_synthetic_xp3(&[("ch01.ks", patch_ks.as_bytes())]);
    std::fs::write(dir.join("patch.xp3"), patch_xp3).unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    // Only 1 script should be counted (patch.xp3 supersedes data.xp3's scenario/ch01.ks)
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 1);
    assert_eq!(res.detected_language, DetectedLanguage::Chinese);
    assert_eq!(res.jp_chars_no_punct, 0);
    assert_eq!(res.cn_chars_no_punct, 11);
}

#[test]
fn test_asar_ks_extraction_and_scan() {
    let ks_story = "*start\n@bg storage=school.jpg\n「夕焼けが教室を赤く染めていた。」[l][p]\n「また明日も一緒に帰ろうね。」[p]\n";
    let ks_plugin = "; plugin init\n「これはプラグイン内部のテスト文字」\n";

    let mut payload = Vec::new();
    let off_story = payload.len();
    payload.extend_from_slice(ks_story.as_bytes());
    let off_plugin = payload.len();
    payload.extend_from_slice(ks_plugin.as_bytes());

    let tree = serde_json::json!({
        "files": {
            "data": {
                "files": {
                    "scenario": {
                        "files": {
                            "scene1.ks": {
                                "size": ks_story.len(),
                                "offset": off_story.to_string(),
                            }
                        }
                    },
                    "others": {
                        "files": {
                            "plugin": {
                                "files": {
                                    "init.ks": {
                                        "size": ks_plugin.len(),
                                        "offset": off_plugin.to_string(),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    let json_bytes = serde_json::to_vec(&tree).unwrap();
    let json_len = json_bytes.len() as u32;
    let pad = (4 - (json_len % 4)) % 4;
    let header_obj_size = 4 + json_len + pad;
    let header_size = 4 + header_obj_size;

    let mut asar = Vec::new();
    asar.extend_from_slice(&4u32.to_le_bytes());
    asar.extend_from_slice(&header_size.to_le_bytes());
    asar.extend_from_slice(&header_obj_size.to_le_bytes());
    asar.extend_from_slice(&json_len.to_le_bytes());
    asar.extend_from_slice(&json_bytes);
    asar.resize(asar.len() + pad as usize, 0);
    asar.extend_from_slice(&payload);

    // Direct reader test
    let mut cur = Cursor::new(&asar);
    let idx = read_asar_index(&mut cur).unwrap();
    assert_eq!(idx.entries.len(), 2);
    let story_entry = idx
        .entries
        .iter()
        .find(|e| e.path.ends_with("scene1.ks"))
        .unwrap();
    let extracted = read_asar_entry_bytes(&mut cur, &idx, story_entry).unwrap();
    assert_eq!(String::from_utf8(extracted).unwrap(), ks_story);

    // Full directory scan test (verifying plugin script is skipped)
    let tmp = TempDir::new().unwrap();
    let res_dir = tmp.path().join("resources");
    std::fs::create_dir_all(&res_dir).unwrap();
    std::fs::write(res_dir.join("app.asar"), &asar).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "electron_asar");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert_eq!(res.jp_chars_no_punct, res.total_chars_no_punct);
}

#[test]
fn test_nscripter_xor_decryption_and_script_cleaning() {
    let script = "\
;mode800
*define
caption \"テストゲーム\"
stralias bg_room,\"bg\\room.jpg\"
game
*start
mov %1,0
textoff
lsp 10,\":c;bg\\title.bmp\",0,0
bgm \"bgm\\01.ogg\"
wav \"se\\click.wav\"
texton
!w500「(桜/さくら)の花びらが舞っているよ！」@
br
今日はとても穏やかな午後だった。\\
csp 10
return
";

    assert_eq!(
        clean_nscripter_dialogue_line("!w500「(桜/さくら)の花びらが舞っているよ！」@"),
        "「桜の花びらが舞っているよ！」"
    );

    let mut counter = TextCounter::new();
    parse_nscripter_script(script, &mut counter);
    assert_eq!(counter.line_count, 2);
    assert_eq!(counter.detected_language(), DetectedLanguage::Japanese);

    // Encode as Shift-JIS and encrypt with standard 0x84 XOR as nscript.dat
    let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(script);
    let encrypted: Vec<u8> = sjis.iter().map(|&b| b ^ 0x84).collect();
    assert_eq!(decrypt_nscript_dat(&encrypted), sjis.as_ref());

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("nscript.dat"), &encrypted).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "nscripter");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(res.jp_chars_no_punct > 20);
}

#[test]
fn test_renpy_rpa_archive_and_rpy_script_scanner() {
    let rpy = r##"
# Header comment
init python:
    secret_code = "これはPythonブロック内の文字列"

screen custom_hud:
    text "セーブ画面のテキスト"

style custom_text:
    color "#ffffff"

label start:
    $ score = 0
    scene bg_school with dissolve
    voice "voice/ch01_001.ogg"
    play music "bgm/theme.ogg"
    "春の風が{rb}桜並木{/rb}{rt}さくらなみき{/rt}を揺らしていた。"
    alice 制服_笑顔 "「おはよう、[player_name]！{w=0.5}今日もいい天気だね！」"
    "ナレーター" "こうして新しい一日が始まった。"
    return
"##;

    assert_eq!(
        clean_renpy_text("「おはよう、[player_name]！{w=0.5}今日もいい天気だね！」"),
        "「おはよう、！ 今日もいい天気だね！」"
    );
    assert_eq!(
        clean_renpy_text("春の風が{rb}桜並木{/rb}{rt}さくらなみき{/rt}を揺らしていた。"),
        "春の風が桜並木を揺らしていた。"
    );

    let mut counter = TextCounter::new();
    parse_rpy_script(rpy, &mut counter);
    assert_eq!(counter.line_count, 3);
    assert_eq!(counter.detected_language(), DetectedLanguage::Japanese);

    // Build a synthetic RPA-3.0 archive in memory with protocol-2 Python pickle index
    let key: u64 = 0x4242_4242;
    let payload_offset: u64 = 34; // len("RPA-3.0 0000000000000000 42424242\n") == 34
    let payload = rpy.as_bytes();
    let index_offset = payload_offset + payload.len() as u64;

    // Build pickle: PROTO 2, EMPTY_DICT, SHORT_BINUNICODE "scripts/ch01.rpy", EMPTY_LIST,
    //   BININT (off ^ key), BININT (len ^ key), SHORT_BINBYTES b"", TUPLE3, APPEND, SETITEM, STOP
    let mut pickle = Vec::new();
    pickle.extend_from_slice(&[0x80, 0x02]); // PROTO 2
    pickle.push(b'}'); // EMPTY_DICT
    let entry_name = b"scripts/ch01.rpy";
    pickle.push(0x8C); // SHORT_BINUNICODE
    pickle.push(entry_name.len() as u8);
    pickle.extend_from_slice(entry_name);
    pickle.push(b']'); // EMPTY_LIST
    pickle.push(b'J'); // BININT (offset ^ key)
    pickle.extend_from_slice(&((payload_offset ^ key) as i32).to_le_bytes());
    pickle.push(b'J'); // BININT (length ^ key)
    pickle.extend_from_slice(&((payload.len() as u64 ^ key) as i32).to_le_bytes());
    pickle.extend_from_slice(&[b'C', 0]); // SHORT_BINBYTES empty prefix
    pickle.push(0x87); // TUPLE3
    pickle.push(b'a'); // APPEND
    pickle.push(b's'); // SETITEM
    pickle.push(b'.'); // STOP

    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&pickle).unwrap();
    let comp_idx = zenc.finish().unwrap();

    let hdr = format!("RPA-3.0 {:016x} {:08x}\n", index_offset, key);
    assert_eq!(hdr.len() as u64, payload_offset);
    let mut rpa = Vec::new();
    rpa.extend_from_slice(hdr.as_bytes());
    rpa.extend_from_slice(payload);
    rpa.extend_from_slice(&comp_idx);

    let mut cur = Cursor::new(&rpa);
    let entries = read_rpa_index(&mut cur).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "scripts/ch01.rpy");
    let extracted = read_rpa_entry_bytes(&mut cur, &entries[0]).unwrap();
    assert_eq!(String::from_utf8(extracted).unwrap(), rpy);

    // End-to-end directory scan (ensuring renpy/common engine files are ignored)
    let tmp = TempDir::new().unwrap();
    let game_dir = tmp.path().join("game");
    let engine_dir = tmp.path().join("renpy").join("common");
    std::fs::create_dir_all(&game_dir).unwrap();
    std::fs::create_dir_all(&engine_dir).unwrap();
    std::fs::write(game_dir.join("scripts.rpa"), &rpa).unwrap();
    std::fs::write(
        engine_dir.join("000engine.rpy"),
        "\"エンジン内部のテキストは無視されるべきです。\"\n",
    )
    .unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "renpy");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 3);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert_eq!(res.jp_chars_no_punct, res.total_chars_no_punct);
}

mod renpy_compiled {
    use super::*;
    use std::fs;

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(data).unwrap();
        z.finish().unwrap()
    }

    fn string(s: &str) -> Vec<u8> {
        let mut out = vec![b'X'];
        out.extend((s.len() as u32).to_le_bytes());
        out.extend(s.as_bytes());
        out
    }

    fn object(class: &str, fields: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = format!("crenpy.ast\n{class}\n").into_bytes();
        out.extend(b")\x81N}("); // NEWOBJ, (None, slot dict)
        for (name, value) in fields {
            out.extend(string(name));
            out.extend(value);
        }
        out.extend(b"u\x86b");
        out
    }

    fn say(what: &str) -> Vec<u8> {
        object(
            "Say",
            &[("what", string(what)), ("who", string("speaker_id"))],
        )
    }

    fn menu(caption: &str) -> Vec<u8> {
        let mut items = vec![b']'];
        items.extend(string(caption));
        items.extend(string("隠された条件式"));
        items.extend(b"]\x87a");
        object("Menu", &[("items", items)])
    }

    fn script(protocol: u8, nodes: &[Vec<u8>]) -> Vec<u8> {
        let mut body = b"}](".to_vec();
        for node in nodes {
            body.extend(node);
        }
        body.extend(b"e\x86.");
        let mut pickle = vec![0x80, protocol];
        if protocol >= 4 {
            pickle.push(0x95);
            pickle.extend((body.len() as u64).to_le_bytes());
        }
        pickle.extend(body);
        zlib(&pickle)
    }

    fn rpc2(first: &[u8], second: &[u8]) -> Vec<u8> {
        let mut data = b"RENPY RPC2".to_vec();
        data.resize(46, 0);
        for (i, blob) in [first, second].iter().enumerate() {
            if blob.is_empty() {
                continue;
            }
            let offset = data.len() as u32;
            for (j, n) in [i as u32 + 1, offset, blob.len() as u32].iter().enumerate() {
                let start = 10 + i * 12 + j * 4;
                data[start..start + 4].copy_from_slice(&n.to_le_bytes());
            }
            data.extend(*blob);
        }
        data
    }

    fn archive(payload: &[u8], reversed: bool) -> Vec<u8> {
        let offset = 34u32;
        let size = payload.len() as u32;
        let mut index = b"\x80\x02}".to_vec();
        index.extend(string("game/story.rpyc"));
        index.push(b']');
        for n in if reversed {
            [size, offset]
        } else {
            [offset, size]
        } {
            index.push(b'J');
            index.extend((n ^ 42).to_le_bytes());
        }
        index.extend(b"\x86as.");
        let mut rpa = format!("RPA-3.0 {:016x} 0000002a\n", offset + size).into_bytes();
        rpa.extend(payload);
        rpa.extend(zlib(&index));
        rpa
    }

    fn scan(dir: &TempDir) -> vn_wordcount::ScanResult {
        scan_game_dir_with_options(dir.path(), &ScanOptions { sample_count: 10, ..Default::default() }).unwrap()
    }

    #[test]
    fn rpc2_archive_uses_one_slot_and_only_story_fields() {
        let mut block = vec![b']'];
        block.extend(say(
            "{i}雨{/i}が{w}{color=#fff}{rb}降る{/rb}{rt}ふる{/rt}{/color}{fast}ね！",
        ));
        block.push(b'a');
        block.extend(menu("森へ進もう"));
        block.push(b'a');
        let first = script(
            5,
            &[
                object("Label", &[("block", block)]),
                object("Python", &[("what", string("非表示の文字列"))]),
                object("Screen", &[("block", say("非表示の画面"))]),
                say("images/scene.png"),
                string("無関係な文字列"),
            ],
        );
        let second = script(4, &[say("別のスロットです。")]);
        for reversed in [false, true] {
            let dir = TempDir::new().unwrap();
            fs::write(
                dir.path().join("story.rpa"),
                archive(&rpc2(&first, &second), reversed),
            )
            .unwrap();
            let res = scan(&dir);
            assert_eq!(res.engine_id, "renpy");
            assert_eq!(res.status, ScanStatus::Supported);
            assert_eq!(res.line_count, 2);
            assert_eq!(res.total_chars_no_punct, 10);
            assert_eq!(res.samples, ["雨が 降るね！", "森へ進もう"]);
        }
    }

    #[test]
    fn v1_and_archived_compiled_scripts_yield_to_source() {
        let dir = TempDir::new().unwrap();
        let compiled = script(2, &[say("静かな朝です。")]);
        fs::write(dir.path().join("story.rpyc"), &compiled).unwrap();
        assert_eq!(scan(&dir).samples, ["静かな朝です。"]);
        fs::write(dir.path().join("story.rpa"), archive(&compiled, false)).unwrap();
        fs::write(
            dir.path().join("story.rpy"),
            "label start:\n    \"曇りの朝です。\"",
        )
        .unwrap();
        let res = scan(&dir);
        assert_eq!(res.files_scanned, 1);
        assert_eq!(res.samples, ["曇りの朝です。"]);
    }

    #[test]
    fn translations_use_separate_counters_and_only_referenced_choices() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("story.rpyc"),
            script(3, &[say("雪が降ります。"), menu("山へ行く")]),
        )
        .unwrap();
        let mut block = vec![b']'];
        block.extend(say("今天下雪了。"));
        block.push(b'a');
        let cn = script(
            4,
            &[
                object(
                    "Translate",
                    &[("block", block), ("language", string("zh_cn"))],
                ),
                object(
                    "TranslateString",
                    &[("old", string("山へ行く")), ("new", string("上山"))],
                ),
                object(
                    "TranslateString",
                    &[("old", string("画面設定")), ("new", string("屏幕设置"))],
                ),
            ],
        );
        let tl = dir.path().join("tl/zh_cn");
        fs::create_dir_all(&tl).unwrap();
        fs::write(tl.join("story.rpyc"), cn).unwrap();
        let more = script(
            5,
            &[
                object(
                    "TranslateSay",
                    &[
                        ("what", string("Snow is falling.")),
                        ("language", string("en")),
                    ],
                ),
                object(
                    "TranslateSay",
                    &[
                        ("what", string("窗外正在下雪。")),
                        ("language", string("zh_tw")),
                    ],
                ),
            ],
        );
        fs::write(dir.path().join("extra.rpyc"), rpc2(b"bad", &more)).unwrap();
        let res = scan(&dir);
        assert_eq!(res.files_scanned, 3);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);
        assert_eq!(res.line_count, 2);
        assert_eq!(res.total_chars_no_punct, 10);
        assert_eq!(res.unique_chars_no_punct, 10);
        assert_eq!(res.jp_chars_no_punct, 10);
        assert_eq!(res.cn_chars_no_punct, 7);
        assert_eq!(res.unique_cn_chars_no_punct, 7);
        assert!(res.notes.iter().any(|s| s.contains("en: 13 chars")));
        assert!(res.notes.iter().any(|s| s.contains("zh_tw: 6 chars")));
    }

    #[test]
    fn corrupt_scripts_do_not_leak_partial_counts_or_hide_good_scripts() {
        let dir = TempDir::new().unwrap();
        let mut bad = rpc2(b"opaque", &[]);
        bad[14..18].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(dir.path().join("bad.rpyc"), bad).unwrap();
        let mut partial = b"\x80\x02]".to_vec();
        partial.extend(say("不完全なデータ"));
        partial.extend(b"a\x8d\xff\xff\xff\xff\xff\xff\xff\xff");
        fs::write(dir.path().join("short.rpyc"), zlib(&partial)).unwrap();
        let res = scan(&dir);
        assert_eq!(res.status, ScanStatus::EncryptedUnsupported);
        assert_eq!(res.files_encrypted_skipped, 2);
        assert_eq!(res.total_chars_no_punct, 0);
        fs::write(
            dir.path().join("good.rpyc"),
            script(2, &[say("星を見よう。")]),
        )
        .unwrap();
        assert_eq!(scan(&dir).samples, ["星を見よう。"]);
    }

    #[test]
    fn plaintext_translations_override_compiled_and_ignore_ui_strings() {
        let dir = TempDir::new().unwrap();
        let tl = dir.path().join("game/tl/zh_cn");
        fs::create_dir_all(&tl).unwrap();
        fs::write(
            dir.path().join("game/start.rpy"),
            r#"
label start:
    "鳥が鳴いた。"
    menu:
        "外へ行く" if ready:
            jump outside
"#,
        )
        .unwrap();
        fs::write(tl.join("start.rpyc"), script(3, &[say("这是旧的翻译。")])).unwrap();
        fs::write(
            tl.join("start.rpy"),
            r#"
translate zh_cn scene_a:
    "鸟叫了。"
translate zh_cn strings:
    old "外へ行く"
    new "出门"
    old "音量"
    new "调节音量"
"#,
        )
        .unwrap();
        let res = scan(&dir);
        assert_eq!(res.files_scanned, 2);
        assert_eq!(res.total_chars_no_punct, 9);
        assert_eq!(res.cn_chars_no_punct, 5);
    }

    #[test]
    fn memo_cycles_and_inert_reductions_are_safe() {
        let dir = TempDir::new().unwrap();
        let mut pickle =
            b"\x80\x05]\x94(h\x00cunknown\ncall\n)R\x8c\x09renpy.ast\x8c\x03Say\x93)\x81}".to_vec();
        pickle.extend(string("what"));
        pickle.extend(string("青い海です。"));
        pickle.extend(b"sbe.");
        fs::write(dir.path().join("memo.rpyc"), zlib(&pickle)).unwrap();
        assert_eq!(scan(&dir).samples, ["青い海です。"]);
        fs::write(
            dir.path().join("memo.rpyc"),
            script(4, &[object("Screen", &[])]),
        )
        .unwrap();
        assert_eq!(scan(&dir).status, ScanStatus::Unknown);
    }
}

#[test]
fn test_kirikiri_yuzu_chunk_index_and_crawl_refs() {
    // 1. Verify YuzuSoft `Yuzu` chunk precedes MD5-named `File` chunk and recovers UTF-16LE name
    let real_name = "001.共通－テスト.ks.scn";
    let real_u16: Vec<u16> = real_name.encode_utf16().collect();
    let mut yuzu_body = Vec::new();
    yuzu_body.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    yuzu_body.extend_from_slice(&(real_u16.len() as u16).to_le_bytes());
    for u in real_u16 {
        yuzu_body.extend_from_slice(&u.to_le_bytes());
    }

    let md5_name: Vec<u16> = "75da1bf60bea349148f705d043b93a95".encode_utf16().collect();
    let payload = b"PSB\0dummy";
    let mut xp3 = Vec::new();
    xp3.extend_from_slice(b"XP3\r\n \n\x1a\x8bg\x01");
    let idx_off_pos = xp3.len();
    xp3.extend_from_slice(&0u64.to_le_bytes());
    let seg_offset = xp3.len() as u64;
    xp3.extend_from_slice(payload);

    let mut info = Vec::new();
    info.extend_from_slice(&0x8000_0000u32.to_le_bytes());
    info.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    info.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    info.extend_from_slice(&(md5_name.len() as u16).to_le_bytes());
    for u in md5_name {
        info.extend_from_slice(&u.to_le_bytes());
    }
    let mut segm = Vec::new();
    segm.extend_from_slice(&0u32.to_le_bytes());
    segm.extend_from_slice(&seg_offset.to_le_bytes());
    segm.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    segm.extend_from_slice(&(payload.len() as u64).to_le_bytes());

    let mut file_body = Vec::new();
    file_body.extend_from_slice(b"info");
    file_body.extend_from_slice(&(info.len() as u64).to_le_bytes());
    file_body.extend_from_slice(&info);
    file_body.extend_from_slice(b"segm");
    file_body.extend_from_slice(&(segm.len() as u64).to_le_bytes());
    file_body.extend_from_slice(&segm);

    let mut raw_index = Vec::new();
    raw_index.extend_from_slice(b"Yuzu");
    raw_index.extend_from_slice(&(yuzu_body.len() as u64).to_le_bytes());
    raw_index.extend_from_slice(&yuzu_body);
    raw_index.extend_from_slice(b"File");
    raw_index.extend_from_slice(&(file_body.len() as u64).to_le_bytes());
    raw_index.extend_from_slice(&file_body);

    let idx_offset = xp3.len() as u64;
    xp3[idx_off_pos..idx_off_pos + 8].copy_from_slice(&idx_offset.to_le_bytes());
    xp3.push(0x00);
    xp3.extend_from_slice(&(raw_index.len() as u64).to_le_bytes());
    xp3.extend_from_slice(&raw_index);

    let mut cur = Cursor::new(&xp3);
    let Xp3IndexResult::Entries(entries) = read_xp3_index_from_reader(&mut cur).unwrap() else {
        panic!("expected entries");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, real_name);

    // 2. Verify BFS crawl reference extraction
    let script = r#"
Scripts.execStorage("system/Initialize.tjs");
[jump storage="scenario/ch01.ks" target="*start"]
[call storage=ch02]
@jump storage='route_a.ks.scn'
"#;
    let refs = vn_wordcount::engines::kirikiri::extract_krkr_crawl_refs(script);
    assert!(refs.contains(&"system/Initialize.tjs".to_owned()));
    assert!(refs.contains(&"scenario/ch01.ks".to_owned()));
    assert!(refs.contains(&"ch02.ks".to_owned()));
    assert!(refs.contains(&"route_a.ks.scn".to_owned()));

    // 3. Verify VFS candidate path ordering: bare auto-path MUST come before archive:// fallback
    let cands = vn_wordcount::vfs::build_vfs_candidate_paths(
        "patch.xp3",
        std::path::Path::new(r"C:\Games\demo\patch.xp3"),
        r"scenario\ch01.ks",
    );
    assert_eq!(cands[0], "ch01.ks");
    assert_eq!(cands[1], "scenario/ch01.ks");
    assert_eq!(cands[2], "archive://patch.xp3/scenario/ch01.ks");
    assert_eq!(cands[3], "file://./c/Games/demo/patch.xp3>scenario/ch01.ks");
}

#[test]
fn test_psb_numeric_tags_and_npc_speaker_filtering() {
    use std::collections::HashSet;
    use vn_wordcount::engines::kirikiri::{clean_psb_text, is_psb_dialogue_string};

    // 1. Numeric & formatted inline PSB control tags
    assert_eq!(
        clean_psb_text("%138;「え？ なんですか？」"),
        "「え？ なんですか？」"
    );
    assert_eq!(
        clean_psb_text("%+20;テスト%100;%-5;正常%f_bold;終わり%r;"),
        "テスト正常終わり"
    );
    assert_eq!(clean_psb_text("確率は50%だ；本当に？"), "確率は50%だ；本当に？");

    // 2. Bare NPC speaker labels rejected while genuine dialogue/interjections are preserved
    let mut seen = HashSet::new();
    for npc in [
        "男子学生Ｃ",
        "女子生徒Ａ",
        "男子生徒Ｂ",
        "男子クラスメイトＢ",
        "女子クラスメイトＡ",
        "客Ｂ",
        "店員１",
        "女の子2",
        "男子学生 C",
    ] {
        assert!(
            !is_psb_dialogue_string(npc, &mut seen),
            "expected NPC speaker label `{npc}` to be rejected"
        );
    }
    for ok_line in [
        "うん",
        "はい",
        "えっ",
        "嗯",
        "啊",
        "大丈夫だよ",
        "明日は晴れるかな",
        "「男子学生Ｃだ！」",
        "「え？ なんですか？」",
    ] {
        assert!(
            is_psb_dialogue_string(ok_line, &mut seen),
            "expected genuine dialogue `{ok_line}` to be kept"
        );
    }
}

#[cfg(windows)]
#[test]
fn test_pe_export_lookup_syswow64_kernel32() {
    let k32 = std::path::Path::new(r"C:\Windows\SysWOW64\kernel32.dll");
    if k32.is_file() {
        let info = vn_wordcount::vfs::inspect_pe_file(k32).unwrap();
        assert_eq!(info.arch, vn_wordcount::vfs::PeArch::X86);
        let rva = vn_wordcount::vfs::find_pe_export_rva(k32, "LoadLibraryW").unwrap();
        assert!(rva > 0);
    }
}

#[test]
fn test_kirikiri_text_stream_modes_0_1_2() {
    use vn_wordcount::engines::kirikiri::{decode_krkr_text_stream, parse_krkr_script_bytes};

    let plain = "*start\r\n「桜の花が咲いたよ。」[p]\r\n";
    let plain_u16: Vec<u16> = plain.encode_utf16().collect();

    // Mode 0: c >= 0x20 => c ^= ((c & 0xFE) << 8) ^ 1
    let mut mode0 = vec![0xFE, 0xFE, 0x00, 0xFF, 0xFE];
    for &c in &plain_u16 {
        let enc = if c >= 0x20 {
            c ^ (((c & 0xFE) << 8) ^ 1)
        } else {
            c
        };
        mode0.extend_from_slice(&enc.to_le_bytes());
    }
    assert_eq!(decode_krkr_text_stream(&mode0).as_deref(), Some(plain));

    // Mode 1: adjacent bit-pair swap
    let mut mode1 = vec![0xFE, 0xFE, 0x01, 0xFF, 0xFE];
    for &c in &plain_u16 {
        let enc = ((c & 0xAAAA) >> 1) | ((c & 0x5555) << 1);
        mode1.extend_from_slice(&enc.to_le_bytes());
    }
    assert_eq!(decode_krkr_text_stream(&mode1).as_deref(), Some(plain));

    // Mode 2: zlib-compressed UTF-16LE
    let raw_u16_bytes: Vec<u8> = plain_u16.iter().flat_map(|u| u.to_le_bytes()).collect();
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&raw_u16_bytes).unwrap();
    let zcomp = zenc.finish().unwrap();
    let mut mode2 = vec![0xFE, 0xFE, 0x02, 0xFF, 0xFE];
    mode2.extend_from_slice(&(zcomp.len() as u64).to_le_bytes());
    mode2.extend_from_slice(&(raw_u16_bytes.len() as u64).to_le_bytes());
    mode2.extend_from_slice(&zcomp);
    assert_eq!(decode_krkr_text_stream(&mode2).as_deref(), Some(plain));

    // Verify parse_krkr_script_bytes yields identical counts for plain vs mode1
    let mut c_plain = TextCounter::new();
    let mut c_mode1 = TextCounter::new();
    assert!(parse_krkr_script_bytes(
        "scenario/ch01.ks",
        plain.as_bytes(),
        &mut c_plain
    ));
    assert!(parse_krkr_script_bytes(
        "scenario/ch01.ks",
        &mode1,
        &mut c_mode1
    ));
    assert_eq!(c_plain.total_chars_no_punct, c_mode1.total_chars_no_punct);
    assert_eq!(c_plain.line_count, 1);
}

// ---------------------------------------------------------------------------
// Batch 3 Scanner Unit Tests (NW.js, AdvHD, Majiro, Escude, Silky's Plus)
// ---------------------------------------------------------------------------

fn build_synthetic_zip(prefix: &[u8], entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    use flate2::write::DeflateEncoder;

    let mut out = prefix.to_vec();
    let zip_base = out.len() as u32;
    let mut cd = Vec::new();

    for (name, data, deflate) in entries {
        let lfh_rel = (out.len() as u32) - zip_base;
        let name_bytes = name.as_bytes();
        let (method, payload): (u16, Vec<u8>) = if *deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            (8, enc.finish().unwrap())
        } else {
            (0, data.to_vec())
        };

        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // Central directory header
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes()); // ver made
        cd.extend_from_slice(&20u16.to_le_bytes()); // ver needed
        cd.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes()); // time/date
        cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        cd.extend_from_slice(&lfh_rel.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_rel = (out.len() as u32) - zip_base;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_rel.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn test_nwjs_appended_exe_zip_and_tpatch_overlay() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    let mut fake_pe = vec![0u8; 2048];
    fake_pe[0] = b'M';
    fake_pe[1] = b'Z';

    let jp_ks = "*start\n#天神\n「文化祭でキスすると別れないって伝説知ってる？」[p]\n";
    let sys_ks = "「システム初期化」[p]\n";
    let preview_ks = "「プレビュー用の重複テキスト」[p]\n";
    let exe_bytes = build_synthetic_zip(
        &fake_pe,
        &[
            ("package.json", br#"{"name":"demo"}"#, false),
            ("data/scenario/t01.ks", jp_ks.as_bytes(), true),
            ("data/scenario/system/_init.ks", sys_ks.as_bytes(), false),
            ("data/scenario/_preview.ks", preview_ks.as_bytes(), false),
        ],
    );
    std::fs::write(dir.join("demo_game.exe"), &exe_bytes).unwrap();

    // Overlay Chinese translation via `.tpatch`
    let cn_ks = "*start\n#天神\n「你知道文化祭接吻就不会分手的传说吗？」[p]\n";
    let tpatch_bytes = build_synthetic_zip(
        &[],
        &[
            ("data/scenario/t01.ks", cn_ks.as_bytes(), true),
            ("data/scenario/_preview.ks", preview_ks.as_bytes(), false),
        ],
    );
    std::fs::write(dir.join("demo_game.tpatch"), &tpatch_bytes).unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "tyrano_nwjs");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 1);
    assert_eq!(res.detected_language, DetectedLanguage::Chinese);
    assert_eq!(res.jp_chars_no_punct, 0);
    assert!(res.cn_chars_no_punct >= 16);
}

#[test]
fn test_advhd_arc_v2_ws2_and_uif_char_map() {
    use vn_wordcount::engines::advhd::clean_ws2_dialogue;

    assert_eq!(
        clean_ws2_dialogue("「[桜/さくら]の花びらが%LF舞っているよ！」%K%P"),
        "「桜の花びらが舞っているよ！」"
    );

    // Build decoded `.ws2` containing 0x15 speaker + two 0x14 dialogue opcodes
    let mut ws2_plain = Vec::new();
    // 0x15 speaker: `%LFひより\0\0` (must be skipped)
    ws2_plain.push(0x15);
    let (spk, _, _) = encoding_rs::SHIFT_JIS.encode("%LFひより");
    ws2_plain.extend_from_slice(&spk);
    ws2_plain.extend_from_slice(&[0x00, 0x00]);
    // 0x14 dialogue 0 (uses Shift-JIS `龜` which uif_config maps -> `吗`)
    ws2_plain.push(0x14);
    ws2_plain.extend_from_slice(&0u32.to_le_bytes());
    ws2_plain.extend_from_slice(b"char\0");
    let (d0, _, _) = encoding_rs::SHIFT_JIS.encode("「這樣可以龜？」%K%P");
    ws2_plain.extend_from_slice(&d0);
    ws2_plain.push(0x00);
    // 0x14 dialogue 1
    ws2_plain.push(0x14);
    ws2_plain.extend_from_slice(&1u32.to_le_bytes());
    ws2_plain.extend_from_slice(b"char\0");
    let (d1, _, _) = encoding_rs::SHIFT_JIS.encode("我聞到了%LF甜酸的气味。%K%P");
    ws2_plain.extend_from_slice(&d1);
    ws2_plain.push(0x00);

    // Obfuscate with `rotate_left(2)` (inverse of `rotate_right(2)`)
    let ws2_enc: Vec<u8> = ws2_plain.iter().map(|&b| b.rotate_left(2)).collect();

    // Build AdvHD v2 `Rio.arc`
    let name_u16: Vec<u16> = "hiy_01.ws2".encode_utf16().chain(std::iter::once(0)).collect();
    let mut idx = Vec::new();
    idx.extend_from_slice(&(ws2_enc.len() as u32).to_le_bytes());
    idx.extend_from_slice(&0u32.to_le_bytes());
    for u in name_u16 {
        idx.extend_from_slice(&u.to_le_bytes());
    }
    let mut arc = Vec::new();
    arc.extend_from_slice(&1u32.to_le_bytes());
    arc.extend_from_slice(&(idx.len() as u32).to_le_bytes());
    arc.extend_from_slice(&idx);
    arc.extend_from_slice(&ws2_enc);

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("Rio.arc"), &arc).unwrap();
    std::fs::write(
        dir.join("uif_config.json"),
        r#"{"character_substitution":{"enable":true,"source_characters":"這樣龜聞","target_characters":"这样吗闻"}}"#,
    )
    .unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "advhd");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Chinese);
    assert!(res.samples.iter().any(|s| s.contains("这样可以吗")));
    assert!(!res.samples.iter().any(|s| s.contains("ひより")));
}

#[test]
fn test_majiro_arc_v2_and_v3_encrypted_mjo() {
    use vn_wordcount::engines::majiro::majiro_crc32_xor_key;

    // Build Majiro bytecode: 0x0801 asset (skip), 0x0840 speaker `＠優二` (skip), 0x0840 dialogue, 0x0841 "p"
    let mut code = Vec::new();
    let push_op_str = |buf: &mut Vec<u8>, op: u16, s: &str| {
        let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(s);
        buf.extend_from_slice(&op.to_le_bytes());
        buf.extend_from_slice(&((sjis.len() + 1) as u16).to_le_bytes());
        buf.extend_from_slice(&sjis);
        buf.push(0);
    };
    push_op_str(&mut code, 0x0801, "irbg002_夕方");
    push_op_str(&mut code, 0x0840, "＠優二");
    push_op_str(&mut code, 0x0841, "n");
    push_op_str(&mut code, 0x0840, "「そろそろ終わる時間だな……行くか」");
    push_op_str(&mut code, 0x0841, "p");
    push_op_str(&mut code, 0x0840, "仕事を中断して部屋を出た。");
    push_op_str(&mut code, 0x0841, "p");

    // Encrypt bytecode into `MajiroObjX1.000`
    let key = majiro_crc32_xor_key();
    let enc_code: Vec<u8> = code
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i & 1023])
        .collect();
    let mut mjo = Vec::new();
    mjo.extend_from_slice(b"MajiroObjX1.000\0");
    mjo.extend_from_slice(&0u32.to_le_bytes()); // main offset
    mjo.extend_from_slice(&10u32.to_le_bytes()); // line count
    mjo.extend_from_slice(&1u32.to_le_bytes()); // entry points = 1
    mjo.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    mjo.extend_from_slice(&0u32.to_le_bytes());
    mjo.extend_from_slice(&(enc_code.len() as u32).to_le_bytes());
    mjo.extend_from_slice(&enc_code);

    // Pack into `MajiroArcV3.000`
    let fname = b"ch01.mjo\0";
    let name_off = 28u32 + 16u32; // 1 V3 entry = 16 bytes
    let data_off = name_off + fname.len() as u32;
    let mut arc = Vec::new();
    arc.extend_from_slice(b"MajiroArcV3.000\0");
    arc.extend_from_slice(&1u32.to_le_bytes());
    arc.extend_from_slice(&name_off.to_le_bytes());
    arc.extend_from_slice(&data_off.to_le_bytes());
    arc.extend_from_slice(&0u64.to_le_bytes()); // hash64
    arc.extend_from_slice(&data_off.to_le_bytes());
    arc.extend_from_slice(&(mjo.len() as u32).to_le_bytes());
    arc.extend_from_slice(fname);
    arc.extend_from_slice(&mjo);

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("scenario.arc"), &arc).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "majiro");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(!res.samples.iter().any(|s| s.contains("優二") || s.contains("irbg002")));
}

#[test]
fn test_escude_arc2_acp_lzw_and_escr1_script() {
    use vn_wordcount::engines::escude::{
        acp_lzw_decompress, decode_escude_sjis_expanded, detect_escude_text_mode,
        escude_next_key, EscudeTextMode,
    };

    // Verify Big5 corpus is detected as Big5 (not mis-scored as Shift-JIS Hiragana-expanded)
    let big5_sample = encoding_rs::BIG5
        .encode("「跟人類的契約，原來是這樣的東西啊……？」甜膩的氣味，遍佈全身。")
        .0
        .into_owned();
    assert_eq!(detect_escude_text_mode(&[big5_sample]), EscudeTextMode::Big5);

    // Build an `ESCR1_00` script with Escude halfwidth-hiragana Shift-JIS strings
    let s1 = encoding_rs::SHIFT_JIS
        .encode("｢初ﾒﾃ見ﾙ近代的ﾅ町並ﾐ｡<r>目ｦ奪ﾜﾚﾙ｡｣")
        .0
        .into_owned();
    let s2 = encoding_rs::SHIFT_JIS
        .encode("｢言ﾜﾚﾅｸﾃﾓ､忘ﾚﾃｲﾅｲｻ｣")
        .0
        .into_owned();

    assert_eq!(
        decode_escude_sjis_expanded(&s1),
        "「初めて見る近代的な町並み。<r>目を奪われる。」"
    );

    let mut pool = Vec::new();
    let off0 = pool.len() as u32;
    pool.push(0); // empty str[0]
    let off1 = pool.len() as u32;
    pool.extend_from_slice(&s1);
    pool.push(0);
    let off2 = pool.len() as u32;
    pool.extend_from_slice(&s2);
    pool.push(0);

    let mut escr = Vec::new();
    escr.extend_from_slice(b"ESCR1_00");
    escr.extend_from_slice(&3u32.to_le_bytes());
    escr.extend_from_slice(&off0.to_le_bytes());
    escr.extend_from_slice(&off1.to_le_bytes());
    escr.extend_from_slice(&off2.to_le_bytes());
    escr.extend_from_slice(&4u32.to_le_bytes()); // dummy 4-byte code section
    escr.extend_from_slice(&[0x21, 0x00, 0x00, 0x00]);
    escr.extend_from_slice(&(pool.len() as u32).to_le_bytes());
    escr.extend_from_slice(&pool);

    // Encode `escr` as a valid `acp\0` 9-bit literal LZW stream + 0x100 EOF
    let mut acp = Vec::new();
    acp.extend_from_slice(b"acp\0");
    acp.extend_from_slice(&(escr.len() as u32).to_be_bytes());
    let mut bit_buf: u64 = 0;
    let mut bits_in_buf: u32 = 0;
    let push_9 = |code: u16, bit_buf: &mut u64, bits_in_buf: &mut u32, out: &mut Vec<u8>| {
        *bit_buf = (*bit_buf << 9) | (code as u64);
        *bits_in_buf += 9;
        while *bits_in_buf >= 8 {
            *bits_in_buf -= 8;
            out.push(((*bit_buf >> *bits_in_buf) & 0xFF) as u8);
        }
    };
    for &b in &escr {
        push_9(b as u16, &mut bit_buf, &mut bits_in_buf, &mut acp);
    }
    push_9(0x100, &mut bit_buf, &mut bits_in_buf, &mut acp);
    if bits_in_buf > 0 {
        acp.push(((bit_buf << (8 - bits_in_buf)) & 0xFF) as u8);
    }

    assert_eq!(acp_lzw_decompress(&acp).unwrap(), escr);

    // Wrap into encrypted `ESC-ARC2` `script.bin`
    let name_bytes = b"a01_prol.bin\0";
    let init_seed: u32 = 0x1234_ABCD;
    let mut seed = init_seed;
    let data_offset = 20u32 + 12u32 + name_bytes.len() as u32;

    let mut arc = Vec::new();
    arc.extend_from_slice(b"ESC-ARC2");
    arc.extend_from_slice(&init_seed.to_le_bytes());
    arc.extend_from_slice(&(1u32 ^ escude_next_key(&mut seed)).to_le_bytes());
    arc.extend_from_slice(&((name_bytes.len() as u32) ^ escude_next_key(&mut seed)).to_le_bytes());
    arc.extend_from_slice(&(0u32 ^ escude_next_key(&mut seed)).to_le_bytes());
    arc.extend_from_slice(&(data_offset ^ escude_next_key(&mut seed)).to_le_bytes());
    arc.extend_from_slice(&((acp.len() as u32) ^ escude_next_key(&mut seed)).to_le_bytes());
    arc.extend_from_slice(name_bytes);
    arc.extend_from_slice(&acp);

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("script.bin"), &arc).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "escude");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(res.samples.iter().any(|s| s.contains("初めて見る近代的な町並み。")));
}

#[test]
fn test_silkys_arc_lzss_mes_and_cn_overlay() {
    use vn_wordcount::engines::silkys::{decode_silkys_jp_text, silkys_lzss_decompress};

    // Verify Silky's Plus JP Hiragana compression (`0x0B`=`か`, `0x2B`=`に`, `0x2F`=`は`)
    let jp_comp = [0x90, 0xC3, 0x0B, 0x2B, 0x90, 0xE1, 0x2F, 0x81, 0x42]; // 静かに雪は。
    assert_eq!(decode_silkys_jp_text(&jp_comp), "静かに雪は。");

    // Helper: wrap raw bytes as valid Silky's Plus LZSS literal stream (flag=0xFF per 8 literals)
    let lzss_pack_literals = |src: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in src.chunks(8) {
            out.push(0xFF);
            out.extend_from_slice(chunk);
        }
        out
    };

    // Helper: build a `.mes` bytecode buffer with 2 messages (one narration, one speaker+dialogue)
    let build_mes = |line1: &[u8], speaker: &[u8], line2: &[u8]| -> Vec<u8> {
        let mut code = Vec::new();
        let off0 = code.len() as u32;
        code.push(0x19);
        code.extend_from_slice(&0u32.to_be_bytes());
        code.push(0x0A);
        code.extend_from_slice(line1);
        code.push(0);

        let off1 = code.len() as u32;
        code.push(0x19);
        code.extend_from_slice(&1u32.to_be_bytes());
        code.push(0x33); // speaker literal -> must be skipped
        code.extend_from_slice(speaker);
        code.push(0);
        code.push(0x0A);
        code.extend_from_slice(line2);
        code.push(0);

        let mut mes = Vec::new();
        mes.extend_from_slice(&2u32.to_le_bytes()); // msg_count
        mes.extend_from_slice(&0u32.to_le_bytes());
        mes.extend_from_slice(&off0.to_le_bytes());
        mes.extend_from_slice(&off1.to_le_bytes());
        mes.extend_from_slice(&code);
        mes
    };

    let build_silkys_arc = |entry_name: &str, mes: &[u8]| -> Vec<u8> {
        let comp = lzss_pack_literals(mes);
        assert_eq!(silkys_lzss_decompress(&comp, mes.len()), mes);
        let nb = entry_name.as_bytes();
        let idx_size = 1 + nb.len() + 12;
        let data_off = (4 + idx_size) as u32;
        let mut arc = Vec::new();
        arc.extend_from_slice(&(idx_size as u32).to_le_bytes());
        arc.push(nb.len() as u8);
        for (k, &b) in nb.iter().enumerate() {
            arc.push(b.wrapping_sub((nb.len() - k) as u8));
        }
        arc.extend_from_slice(&(comp.len() as u32).to_be_bytes());
        arc.extend_from_slice(&(mes.len() as u32).to_be_bytes());
        arc.extend_from_slice(&data_off.to_be_bytes());
        arc.extend_from_slice(&comp);
        arc
    };

    let jp_mes = build_mes(&jp_comp, b"ZERO", &jp_comp);
    let cn_line1 = encoding_rs::GB18030.encode("雪安静地下着。").0;
    let cn_spk = encoding_rs::GB18030.encode("零一").0;
    let cn_line2 = encoding_rs::GB18030
        .encode("「艾佩理雅，你刚刚说什么了吗？」")
        .0;
    let cn_mes = build_mes(&cn_line1, &cn_spk, &cn_line2);

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("Script.arc"), build_silkys_arc("AP_SCENE_01.MES", &jp_mes)).unwrap();
    std::fs::write(dir.join("Script_cn.arc"), build_silkys_arc("AP_SCENE_01.MES", &cn_mes))
        .unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "silkysplus");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Chinese);
    assert_eq!(res.jp_chars_no_punct, 0);
    assert!(!res.samples.iter().any(|s| s == "零一"));
}

#[test]
fn test_yuris_ypf_and_ystb_known_plaintext_xor_recovery() {
    use vn_wordcount::engines::yuris::{
        extract_ystb_raw_dialogue_bytes, read_ypf_entry_bytes, read_ypf_index,
        recover_ystb_xor_key,
    };

    // Build a synthetic YSTB v5 script encrypted with an arbitrary 4-byte XOR key
    let xor_key: [u8; 4] = [0xA7, 0x5B, 0xC3, 0x91];

    let expr_bg = b"M\x08\x00\"MAC.BG\"";
    let (dlg1_sjis, _, _) =
        encoding_rs::SHIFT_JIS.encode("徹「おはよう、今日もいい天気だね。」");
    let (dlg2_sjis, _, _) =
        encoding_rs::SHIFT_JIS.encode("朝の光が教室の窓から差し込んでいる。");

    let mut res_plain = Vec::new();
    let off0 = 0u32;
    res_plain.extend_from_slice(expr_bg);
    let off1 = res_plain.len() as u32;
    res_plain.extend_from_slice(&dlg1_sjis);
    let off2 = res_plain.len() as u32;
    res_plain.extend_from_slice(&dlg2_sjis);

    // 4 instructions (4 bytes each = 16 bytes) + 6 arg descriptors (12 bytes each = 72 bytes)
    let mut code_plain = Vec::new();
    for &(op, argc) in &[(0x23u8, 1u8), (0x61, 1), (0x61, 1), (0x46, 0)] {
        code_plain.extend_from_slice(&[op, argc, 0x00, 0x00]);
    }
    let mut args_plain = Vec::new();
    let push_arg = |buf: &mut Vec<u8>, id: u16, ty: u16, rlen: u32, roff: u32| {
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&ty.to_le_bytes());
        buf.extend_from_slice(&rlen.to_le_bytes());
        buf.extend_from_slice(&roff.to_le_bytes());
    };
    push_arg(&mut args_plain, 0, 0, expr_bg.len() as u32, off0);
    push_arg(&mut args_plain, 0, 0, dlg1_sjis.len() as u32, off1);
    push_arg(&mut args_plain, 0, 0, dlg2_sjis.len() as u32, off2);
    // Pad with a few zero-arg entries like real YSTB scripts
    push_arg(&mut args_plain, 0, 0, 0, 0);
    push_arg(&mut args_plain, 0, 0, 0, 0);

    let mut offs_plain = Vec::new();
    for ln in 1u32..=4 {
        offs_plain.extend_from_slice(&ln.to_le_bytes());
    }

    let xor_section = |src: &[u8]| -> Vec<u8> {
        src.iter()
            .enumerate()
            .map(|(i, &b)| b ^ xor_key[i & 3])
            .collect()
    };

    let mut ystb = Vec::new();
    ystb.extend_from_slice(b"YSTB");
    ystb.extend_from_slice(&480u32.to_le_bytes());
    ystb.extend_from_slice(&4u32.to_le_bytes());
    ystb.extend_from_slice(&(code_plain.len() as u32).to_le_bytes());
    ystb.extend_from_slice(&(args_plain.len() as u32).to_le_bytes());
    ystb.extend_from_slice(&(res_plain.len() as u32).to_le_bytes());
    ystb.extend_from_slice(&(offs_plain.len() as u32).to_le_bytes());
    ystb.extend_from_slice(&0u32.to_le_bytes());
    ystb.extend_from_slice(&xor_section(&code_plain));
    ystb.extend_from_slice(&xor_section(&args_plain));
    ystb.extend_from_slice(&xor_section(&res_plain));
    ystb.extend_from_slice(&xor_section(&offs_plain));

    // Verify known-plaintext 4-byte XOR key recovery with zero external key knowledge
    let recovered = recover_ystb_xor_key(&ystb);
    assert_eq!(recovered, xor_key);
    let raw_lines = extract_ystb_raw_dialogue_bytes(&ystb, recovered);
    assert_eq!(raw_lines.len(), 2);

    // Pack into a synthetic YPF v480 archive with zlib compression and 0xFF filename XOR
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&ystb).unwrap();
    let ystb_comp = zenc.finish().unwrap();

    let name = b"ysbin\\yst00001.ybn"; // len = 18 (0x12, fixed point under standard swap table)
    let name_len_raw = (name.len() as u8) ^ 0xFF;
    let entry_len = 4 + 1 + name.len() + 22;
    let index_end = (0x20 + entry_len) as u32;

    let mut ypf = Vec::new();
    ypf.extend_from_slice(b"YPF\0");
    ypf.extend_from_slice(&480u32.to_le_bytes());
    ypf.extend_from_slice(&1u32.to_le_bytes());
    ypf.extend_from_slice(&index_end.to_le_bytes());
    ypf.extend_from_slice(&[0u8; 16]); // pad to 0x20
    ypf.extend_from_slice(&0x12345678u32.to_le_bytes()); // name hash
    ypf.push(name_len_raw);
    for &b in name {
        ypf.push(b ^ 0xFF);
    }
    ypf.push(0); // file_type
    ypf.push(1); // packed = true
    ypf.extend_from_slice(&(ystb.len() as u32).to_le_bytes());
    ypf.extend_from_slice(&(ystb_comp.len() as u32).to_le_bytes());
    ypf.extend_from_slice(&(index_end as u64).to_le_bytes());
    ypf.extend_from_slice(&0u32.to_le_bytes()); // crc
    ypf.extend_from_slice(&ystb_comp);

    let mut cur = Cursor::new(&ypf);
    let (ver, entries) = read_ypf_index(&mut cur).unwrap();
    assert_eq!(ver, 480);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "ysbin\\yst00001.ybn");
    assert_eq!(read_ypf_entry_bytes(&mut cur, &entries[0]).unwrap(), ystb);

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir(tmp.path().join("pac")).unwrap();
    std::fs::write(tmp.path().join("pac").join("data.ypf"), &ypf).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "yuris");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    // Speaker prefix `徹` before `「` should be stripped
    assert!(res.samples.iter().any(|s| s == "「おはよう、今日もいい天気だね。」"));
}

#[test]
fn test_circus_tcd3_lzss_and_tct_scanner() {
    use vn_wordcount::engines::circus::{
        extract_scripts_from_tcd_reader, extract_tct_raw_dialogue_bytes, tcd_lzss_decompress,
    };

    // Build a synthetic TopCat .TCT script (0x66 <u16_le len> <Shift-JIS>, whole file rotated left by 1)
    let mut tct_plain = vec![0x09, 0x00, 0x00, 0x00];
    let push_rec = |buf: &mut Vec<u8>, s: &str| {
        let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(s);
        buf.push(0x66);
        buf.extend_from_slice(&(sjis.len() as u16).to_le_bytes());
        buf.extend_from_slice(&sjis);
        buf.extend_from_slice(&[0x64, 0x03, 0x00, 0x00]);
    };
    push_rec(&mut tct_plain, "純一"); // speaker tag -> skipped
    push_rec(&mut tct_plain, "「いい天気だなぁ」");
    push_rec(&mut tct_plain, "ＭＥＳ"); // narration marker -> skipped
    push_rec(&mut tct_plain, "星空を見上げて呟"); // wrapped part 1
    push_rec(&mut tct_plain, "く。"); // wrapped part 2 -> joined with part 1

    let tct_rot: Vec<u8> = tct_plain.iter().map(|&b| b.rotate_left(1)).collect();
    let extracted = extract_tct_raw_dialogue_bytes(&tct_rot);
    assert_eq!(extracted.len(), 2);

    // Pack with TopCat LZSS (all-literal stream)
    let mut comp = Vec::new();
    for chunk in tct_rot.chunks(8) {
        comp.push(0xFFu8);
        comp.extend_from_slice(chunk);
    }
    assert_eq!(tcd_lzss_decompress(&comp, tct_rot.len()), tct_rot);

    // Build synthetic TCD3 archive (DATA2.TCD) with name obfuscation key 0xB7
    let mut payload = Vec::new();
    payload.extend_from_slice(&(tct_rot.len() as u32).to_le_bytes());
    payload.extend_from_slice(&comp);

    let data_start = 0xA8u32;
    let index_offset = data_start + payload.len() as u32;
    let key: u8 = 0xB7;

    let mut tcd = vec![0u8; 0xA8];
    tcd[0..4].copy_from_slice(b"TCD3");
    tcd[4..8].copy_from_slice(&1u32.to_le_bytes()); // total_files
    // Section 0 at +8..+40
    tcd[8..12].copy_from_slice(&(index_offset - 0xA8).to_le_bytes());
    tcd[12..16].copy_from_slice(&index_offset.to_le_bytes());
    tcd[16..20].copy_from_slice(&1u32.to_le_bytes()); // dir_count
    tcd[20..24].copy_from_slice(&4u32.to_le_bytes()); // dir_name_len
    tcd[24..28].copy_from_slice(&1u32.to_le_bytes()); // file_count
    tcd[28..32].copy_from_slice(&16u32.to_le_bytes()); // file_name_len
    tcd.extend_from_slice(&payload);

    // Index: dir_name ("TXT\0" + key), dir_table (16B), file_name ("SC0101\0..." + key), offsets (2 * u32)
    for &b in b"TXT\0" {
        tcd.push(b.wrapping_add(key));
    }
    tcd.extend_from_slice(&[0u8; 16]);
    let mut fn_buf = [0u8; 16];
    fn_buf[..6].copy_from_slice(b"SC0101");
    for &b in &fn_buf {
        tcd.push(b.wrapping_add(key));
    }
    tcd.extend_from_slice(&data_start.to_le_bytes());
    tcd.extend_from_slice(&index_offset.to_le_bytes());

    let mut cur = Cursor::new(&tcd);
    let scripts = extract_scripts_from_tcd_reader(&mut cur).unwrap();
    assert_eq!(scripts.len(), 1);
    assert_eq!(scripts[0].0, "SC0101");
    assert_eq!(scripts[0].1, tct_rot);

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("DATA2.TCD"), &tcd).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "circus");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert!(res.samples.iter().any(|s| s == "星空を見上げて呟く。"));
    assert!(!res.samples.iter().any(|s| s == "純一" || s == "ＭＥＳ"));
}

#[test]
fn test_catsystem2_blowfish_kif_and_cst_scanner() {
    use vn_wordcount::engines::catsystem2::{
        clean_cst_dialogue, cs2_gen_hash, extract_cst_dialogue_bytes, read_kif_entry_bytes,
        read_kif_index, Blowfish, Cs2Mt19937,
    };

    // 1. Verify Blowfish standard Schneier test vector
    let bf_tv = Blowfish::new(b"abcdefghijklmnopqrstuvwxyz");
    let (mut l, mut r) = (0x424C_4F57u32, 0x4649_5348u32);
    bf_tv.encipher(&mut l, &mut r);
    assert_eq!((l, r), (0x324E_D0FE, 0xF413_A203));
    bf_tv.decipher(&mut l, &mut r);
    assert_eq!((l, r), (0x424C_4F57, 0x4649_5348));

    // 2. Build a synthetic CatScene `.cst` script
    let mut str_tbl = Vec::new();
    let push_entry = |buf: &mut Vec<u8>, tag: [u8; 2], s: &str| {
        let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(s);
        buf.extend_from_slice(&tag);
        buf.extend_from_slice(&sjis);
        buf.push(0);
    };
    push_entry(&mut str_tbl, [0x01, 0x30], "cg 3 bg_school");
    push_entry(&mut str_tbl, [0x01, 0x21], "リールゥ"); // speaker -> skipped
    push_entry(
        &mut str_tbl,
        [0x01, 0x20],
        "\\pc「おはよう、今日も楽しい一日になりそうだね♪」\\@",
    );
    push_entry(
        &mut str_tbl,
        [0x01, 0x20],
        "放課後の[教室/きょうしつ]に柔らかな夕日が差し込む。\\@",
    );

    let mut cst_uncomp = Vec::new();
    cst_uncomp.extend_from_slice(&(str_tbl.len() as u32).to_le_bytes());
    cst_uncomp.extend_from_slice(&1u32.to_le_bytes());
    cst_uncomp.extend_from_slice(&0u32.to_le_bytes());
    cst_uncomp.extend_from_slice(&0u32.to_le_bytes()); // str_tbl offset = 0 (starts at byte 16)
    cst_uncomp.extend_from_slice(&str_tbl);

    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&cst_uncomp).unwrap();
    let cst_comp = zenc.finish().unwrap();

    let mut cst_raw = Vec::new();
    cst_raw.extend_from_slice(b"CatScene");
    cst_raw.extend_from_slice(&(cst_comp.len() as u32).to_le_bytes());
    cst_raw.extend_from_slice(&(cst_uncomp.len() as u32).to_le_bytes());
    cst_raw.extend_from_slice(&cst_comp);

    let parsed = extract_cst_dialogue_bytes(&cst_raw).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(
        clean_cst_dialogue("\\pc「おはよう♪」\\@"),
        "「おはよう♪」"
    );
    assert_eq!(
        clean_cst_dialogue("放課後の[教室/きょうしつ]に夕日が差す。"),
        "放課後の教室に夕日が差す。"
    );

    // 3. Encrypt `.cst` into a synthetic CatSystem2 KIF `.int` archive (`__key__.dat` + Blowfish + MT19937)
    let vcode2 = b"CL-TESTKEY1";
    let seed: u32 = 0x1234_5678;
    let file_key = Cs2Mt19937::new(seed).next_u32();
    let bf = Blowfish::new(&file_key.to_le_bytes());

    let mut cst_enc = cst_raw.clone();
    bf.encrypt_le_bytes(&mut cst_enc);

    let data_offset = (8 + 2 * 72) as u32;
    let mut enc_l = data_offset;
    let mut enc_r = cst_enc.len() as u32;
    bf.encipher(&mut enc_l, &mut enc_r);
    let stored_off = enc_l.wrapping_sub(1); // CatSystem2 pre-adds entry index `i = 1` before decipher

    // Encrypt filename `"C01.cst"` with CatSystem2 KIF involution (same function is its own inverse!)
    let name_seed = cs2_gen_hash(vcode2);
    let nk = Cs2Mt19937::new(name_seed.wrapping_add(1)).next_u32();
    let shift0 = (((nk >> 24) + ((nk >> 16) & 0xFF) + ((nk >> 8) & 0xFF) + (nk & 0xFF)) & 0xFF)
        as usize;
    const ALPHA: &[u8; 52] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let enc_name: Vec<u8> = b"C01.cst"
        .iter()
        .enumerate()
        .map(|(idx, &b)| {
            if let Some(pos) = ALPHA.iter().position(|&c| c == b) {
                ALPHA[(51 + 104 - ((shift0 + idx) % 52) - pos) % 52]
            } else {
                b
            }
        })
        .collect();

    let mut kif = Vec::new();
    kif.extend_from_slice(b"KIF\0");
    kif.extend_from_slice(&2u32.to_le_bytes());
    // Entry 0: `__key__.dat`
    let mut e0_name = [0u8; 64];
    e0_name[..11].copy_from_slice(b"__key__.dat");
    kif.extend_from_slice(&e0_name);
    kif.extend_from_slice(&0u32.to_le_bytes());
    kif.extend_from_slice(&seed.to_le_bytes());
    // Entry 1: encrypted `C01.cst`
    let mut e1_name = [0u8; 64];
    e1_name[..enc_name.len()].copy_from_slice(&enc_name);
    kif.extend_from_slice(&e1_name);
    kif.extend_from_slice(&stored_off.to_le_bytes());
    kif.extend_from_slice(&enc_r.to_le_bytes());
    kif.extend_from_slice(&cst_enc);

    let mut cur = Cursor::new(&kif);
    let entries = read_kif_index(&mut cur, Some(vcode2)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "C01.cst");
    let dec_cst = read_kif_entry_bytes(&mut cur, &entries[0]).unwrap();
    assert_eq!(dec_cst, cst_raw);
}

#[test]
fn test_unity_nrbf_and_unityfs_textasset_scanners() {
    use vn_wordcount::engines::unity::{
        decompress_lz4_block, extract_nrbf_dialogue_lines, extract_text_assets_from_unityfs,
    };

    // 1. Test NRBF BinaryFormatter scenario extraction + repeated metadata & speaker filtering
    let mut nrbf = vec![
        0x00, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    let push_str = |buf: &mut Vec<u8>, id: i32, s: &str| {
        buf.push(0x06);
        buf.extend_from_slice(&id.to_le_bytes());
        let bytes = s.as_bytes();
        let mut len = bytes.len();
        loop {
            let mut b = (len & 0x7F) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            buf.push(b);
            if len == 0 {
                break;
            }
        }
        buf.extend_from_slice(bytes);
    };
    // Repeated quest title metadata (x4) -> should be filtered out
    for i in 1..=4 {
        push_str(&mut nrbf, i, "ヴァネッサ派動向調査");
    }
    push_str(&mut nrbf, 10, "魔法都市卡尔纳斯。");
    push_str(&mut nrbf, 11, "白艳"); // bare speaker before quote -> filtered out
    push_str(&mut nrbf, 12, "“呼，这样就结束了……。”");

    let lines = extract_nrbf_dialogue_lines(&nrbf);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], "魔法都市卡尔纳斯。");
    assert_eq!(lines[1], "“呼，这样就结束了……。”");

    // End-to-end Unity folder scan with StreamingAssets/scenario/*.bytes
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("TestGame_Data");
    let scen_dir = data_dir.join("StreamingAssets").join("scenario");
    std::fs::create_dir_all(&scen_dir).unwrap();
    std::fs::write(data_dir.join("globalgamemanagers"), b"unity").unwrap();
    std::fs::write(scen_dir.join("s001_00.bytes"), &nrbf).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "unity");
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Chinese);

    // 2. Test pure-Rust LZ4 block decompressor + UnityFS + SerializedFile TextAsset (`classID = 49`)
    let script_body = "「桜の花びらが風に舞っている。春が来たんだね、先輩。」\n「うん、本当にきれいな景色だね。これからもずっと一緒だよ。」";
    let sf = unity_text_asset("chapter01", script_body);

    // LZ4-encode a single literal-only block for `sf` and verify `decompress_lz4_block`
    let lz4_pack_literals = |src: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        let n = src.len();
        if n < 15 {
            out.push((n as u8) << 4);
        } else {
            out.push(0xF0);
            let mut rem = n - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(src);
        out
    };
    let sf_lz4 = lz4_pack_literals(&sf);
    assert_eq!(decompress_lz4_block(&sf_lz4, sf.len()).unwrap(), sf);

    // Wrap inside UnityFS v6 bundle
    let mut bi = vec![0u8; 16]; // hash
    bi.extend_from_slice(&1u32.to_be_bytes()); // block_count = 1
    bi.extend_from_slice(&(sf.len() as u32).to_be_bytes());
    bi.extend_from_slice(&(sf_lz4.len() as u32).to_be_bytes());
    bi.extend_from_slice(&2u16.to_be_bytes()); // LZ4 block flag
    bi.extend_from_slice(&1u32.to_be_bytes()); // node_count = 1
    bi.extend_from_slice(&0u64.to_be_bytes()); // offset
    bi.extend_from_slice(&(sf.len() as u64).to_be_bytes()); // size
    bi.extend_from_slice(&4u32.to_be_bytes()); // flags
    bi.extend_from_slice(b"CAB-test01\0");

    let bi_lz4 = lz4_pack_literals(&bi);
    let mut ufs = Vec::new();
    ufs.extend_from_slice(b"UnityFS\0");
    ufs.extend_from_slice(&6u32.to_be_bytes());
    ufs.extend_from_slice(b"5.x.x\0");
    ufs.extend_from_slice(b"2019.4.0f1\0");
    let hdr_size = ufs.len() + 8 + 4 + 4 + 4;
    let total_ufs = (hdr_size + bi_lz4.len() + sf_lz4.len()) as u64;
    ufs.extend_from_slice(&total_ufs.to_be_bytes());
    ufs.extend_from_slice(&(bi_lz4.len() as u32).to_be_bytes());
    ufs.extend_from_slice(&(bi.len() as u32).to_be_bytes());
    ufs.extend_from_slice(&0x42u32.to_be_bytes()); // LZ4 blocksInfo at start
    ufs.extend_from_slice(&bi_lz4);
    ufs.extend_from_slice(&sf_lz4);

    let assets = extract_text_assets_from_unityfs(&ufs);
    assert_eq!(assets.len(), 1);
    assert_eq!(assets[0].0, "chapter01");
    assert_eq!(assets[0].1, script_body);
}

fn unity_text_asset(script_name: &str, script_body: &str) -> Vec<u8> {
    let mut ta_obj = Vec::new();
    ta_obj.extend_from_slice(&(script_name.len() as u32).to_le_bytes());
    ta_obj.extend_from_slice(script_name.as_bytes());
    while ta_obj.len() % 4 != 0 {
        ta_obj.push(0);
    }
    ta_obj.extend_from_slice(&(script_body.len() as u32).to_le_bytes());
    ta_obj.extend_from_slice(script_body.as_bytes());
    while ta_obj.len() % 4 != 0 {
        ta_obj.push(0);
    }

    // Build minimal Unity SerializedFile v17 (little-endian) containing 1 TextAsset (`classID = 49`)
    let mut meta = Vec::new();
    meta.extend_from_slice(b"2019.4.0f1\0");
    meta.extend_from_slice(&19i32.to_le_bytes()); // targetPlatform
    meta.push(0u8); // enableTypeTree = false
    meta.extend_from_slice(&1u32.to_le_bytes()); // type_count = 1
    meta.extend_from_slice(&49i32.to_le_bytes()); // classID = 49 (TextAsset)
    meta.push(0u8); // isStrippedType
    meta.extend_from_slice(&(-1i16).to_le_bytes()); // scriptTypeIndex
    meta.extend_from_slice(&[0u8; 16]); // old_type_hash
    meta.extend_from_slice(&1u32.to_le_bytes()); // obj_count = 1
    while (20 + meta.len()) % 4 != 0 {
        meta.push(0);
    }
    meta.extend_from_slice(&1u64.to_le_bytes()); // pathID
    meta.extend_from_slice(&0u32.to_le_bytes()); // byteStart
    meta.extend_from_slice(&(ta_obj.len() as u32).to_le_bytes()); // byteSize
    meta.extend_from_slice(&0i32.to_le_bytes()); // typeID = 0

    let data_offset = 20 + meta.len();
    let total_sf_size = data_offset + ta_obj.len();
    let mut sf = Vec::new();
    sf.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    sf.extend_from_slice(&(total_sf_size as u32).to_be_bytes());
    sf.extend_from_slice(&17u32.to_be_bytes()); // version = 17
    sf.extend_from_slice(&(data_offset as u32).to_be_bytes());
    sf.extend_from_slice(&[0u8; 4]); // big_endian = 0 + reserved
    sf.extend_from_slice(&meta);
    sf.extend_from_slice(&ta_obj);
    sf
}

#[test]
fn unity_avg_localized_text_assets() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("demo_Data");
    std::fs::create_dir_all(data.join("StreamingAssets")).unwrap();
    let script = concat!(
        "@@@AVG2\\header.s\n@@MAIN\n",
        "//コメント※注释※註釋\n^face,画像※图像※圖像\n",
        "【なまえ】※【名字】※【名字】\n",
        "「あいうえお」※「测试一」※「測試之一」\n",
        "^select,あさ※早上※早上,よる※晚上※晚上\n",
    );
    let asset = unity_text_asset("scene", script);
    std::fs::write(data.join("resources.assets"), &asset).unwrap();
    std::fs::write(data.join("StreamingAssets/copy.bundle"), asset).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 3, ..Default::default() }).unwrap();
    assert_eq!(res.detected_language, DetectedLanguage::Mixed);
    assert_eq!((res.files_scanned, res.line_count), (1, 3));
    assert_eq!((res.total_chars_no_punct, res.jp_chars_no_punct), (9, 9));
    assert_eq!(res.cn_chars_no_punct, 7);
    assert!(res.notes.iter().any(|n| n.contains("zh_tw: 8 chars")));
    assert_eq!(res.samples, ["「あいうえお」"]); // short choices are counted but not sampled
}

#[test]
fn test_nexas_softpal_pac_text_list_and_nexas_bin() {
    use vn_wordcount::engines::nexas::{
        extract_nexas_bin_strings, parse_softpal_text_list, read_nexas_pac_index,
        read_softpal_pac_index,
    };

    // 1. Build synthetic encrypted Softpal `$TEXT_LIST__` inside a Softpal `PAC ` archive
    let mut plain_tl = Vec::new();
    plain_tl.extend_from_slice(b"$TEXT_LIST__");
    plain_tl.extend_from_slice(&4u32.to_le_bytes());
    let entries_src = [
        (0u32, "MS ゴシック"),
        (1u32, "椿"),
        (2u32, "「これは違うの！<br>新しいファッションなの！」"),
        (3u32, "彼女は慌ててその背中を追いかけていった。"),
    ];
    for (id, text) in entries_src {
        plain_tl.extend_from_slice(&id.to_le_bytes());
        let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(text);
        plain_tl.extend_from_slice(&sjis);
        plain_tl.push(0);
    }
    while plain_tl.len() % 4 != 0 {
        plain_tl.push(0);
    }

    // Encrypt with Softpal's exact inverse (`(b ^ k0).rotate_right(cl)`, `b1^k1`, `b2^k2`, `b3^k3`)
    let key4: [u8; 4] = [0x9D, 0x85, 0xD5, 0xF7];
    let mut enc_tl = plain_tl.clone();
    let mut cl = 4u32;
    let mut i = 16usize;
    while i + 4 <= enc_tl.len() {
        enc_tl[i] = (enc_tl[i] ^ key4[0]).rotate_right(cl);
        enc_tl[i + 1] ^= key4[1];
        enc_tl[i + 2] ^= key4[2];
        enc_tl[i + 3] ^= key4[3];
        cl = (cl + 1) & 7;
        i += 4;
    }

    let decoded_entries = parse_softpal_text_list(&enc_tl).unwrap();
    assert_eq!(decoded_entries.len(), 4);

    // Pack into Softpal `PAC ` archive (`0x804` header + 1 * 40-byte entry + payload)
    let mut pac = vec![0u8; 0x804];
    pac[0..4].copy_from_slice(b"PAC ");
    pac[8..12].copy_from_slice(&1u32.to_le_bytes());
    let data_off = (0x804 + 40) as u32;
    let mut name32 = [0u8; 32];
    name32[..8].copy_from_slice(b"TEXT.DAT");
    pac.extend_from_slice(&name32);
    pac.extend_from_slice(&(enc_tl.len() as u32).to_le_bytes());
    pac.extend_from_slice(&data_off.to_le_bytes());
    pac.extend_from_slice(&enc_tl);

    let mut cur = Cursor::new(&pac);
    let pac_entries = read_softpal_pac_index(&mut cur).unwrap();
    assert_eq!(pac_entries.len(), 1);
    assert_eq!(pac_entries[0].name, "TEXT.DAT");

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("data.pac"), &pac).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "nexas");
    assert_eq!(res.line_count, 2); // MS ゴシック and speaker 椿 filtered out!
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(res
        .samples
        .iter()
        .any(|s| s == "「これは違うの！ 新しいファッションなの！」"));

    // 2. Verify standard NeXAS `PAC\0` index + `.bin` string-table extractor
    let mut bin_script = Vec::new();
    bin_script.extend_from_slice(&1u32.to_le_bytes()); // code_count = 1
    bin_script.extend_from_slice(&[0u8; 8]); // 1 instruction
    bin_script.extend_from_slice(&2u32.to_le_bytes()); // str_count = 2
    let (s1, _, _) = encoding_rs::SHIFT_JIS.encode("「剣舞の練習を始めよう。」");
    bin_script.extend_from_slice(&s1);
    bin_script.push(0);
    bin_script.extend_from_slice(b"bgm01.ogg\0");

    let bin_strs = extract_nexas_bin_strings(&bin_script);
    assert_eq!(bin_strs.len(), 1);

    let mut dir_entry = vec![0u8; 76];
    dir_entry[..10].copy_from_slice(b"scene1.bin");
    dir_entry[64..68].copy_from_slice(&12u32.to_le_bytes());
    dir_entry[68..72].copy_from_slice(&(bin_script.len() as u32).to_le_bytes());
    dir_entry[72..76].copy_from_slice(&(bin_script.len() as u32).to_le_bytes());

    let mut npac = Vec::new();
    npac.extend_from_slice(b"PAC\0");
    npac.extend_from_slice(&1u32.to_le_bytes());
    npac.extend_from_slice(&0u32.to_le_bytes()); // uncompressed
    npac.extend_from_slice(&bin_script);
    npac.extend_from_slice(&dir_entry);
    npac.extend_from_slice(&(dir_entry.len() as u32).to_le_bytes());

    let mut ncur = Cursor::new(&npac);
    let (ctype, nentries) = read_nexas_pac_index(&mut ncur).unwrap();
    assert_eq!(ctype, 0);
    assert_eq!(nentries.len(), 1);
    assert_eq!(nentries[0].name, "scene1.bin");
}

// ---------------------------------------------------------------------------
// Batch 5 Scanner Unit Tests (SiglusEngine, QLIE v3.1, Eushully AGE, mTale)
// ---------------------------------------------------------------------------

#[test]
fn test_siglus_static_pe_key_extraction_lzss_and_pack_priority() {
    use vn_wordcount::engines::siglus::{
        decrypt_scene_bytes, extract_siglus_key16_candidates_from_pe, extract_ss_strings,
        siglus_lzss_decompress, SIGLUS_COMMON_KEY,
    };

    let key16: [u8; 16] = [
        0x36, 0x6D, 0xC9, 0x4C, 0x21, 0x5B, 0x07, 0xD3, 0xF5, 0x54, 0xFF, 0xE5, 0xAB, 0x3C, 0xFE,
        0xDD,
    ];

    // Helper: pack raw bytes as Siglus LZSS literal-only stream (`comp_size`, `uncomp_size`, 0xFF + 8 literals)
    let siglus_lzss_pack_literals = |src: &[u8]| -> Vec<u8> {
        let mut body = Vec::new();
        for chunk in src.chunks(8) {
            body.push(0xFF);
            body.extend_from_slice(chunk);
        }
        let comp_size = (8 + body.len()) as u32;
        let mut out = Vec::with_capacity(comp_size as usize);
        out.extend_from_slice(&comp_size.to_le_bytes());
        out.extend_from_slice(&(src.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    };

    // Build a synthetic Siglus `.ss` scene with 4 UTF-16LE strings XORed with `i * 0x7087`
    let build_ss = |strs: &[&str]| -> Vec<u8> {
        let hdr_size = 0x84u32;
        let str_idx_off = hdr_size;
        let str_idx_cnt = strs.len() as u32;
        let str_data_off = str_idx_off + str_idx_cnt * 8;
        let mut idx_bytes = Vec::new();
        let mut data_bytes = Vec::new();
        let mut char_cursor = 0u32;
        for (i, s) in strs.iter().enumerate() {
            let u16s: Vec<u16> = s.encode_utf16().collect();
            let xor_k = (i as u16).wrapping_mul(0x7087);
            idx_bytes.extend_from_slice(&char_cursor.to_le_bytes());
            idx_bytes.extend_from_slice(&(u16s.len() as u32).to_le_bytes());
            for u in u16s {
                data_bytes.extend_from_slice(&(u ^ xor_k).to_le_bytes());
                char_cursor += 1;
            }
        }
        let mut ss = vec![0u8; hdr_size as usize];
        ss[0..4].copy_from_slice(&hdr_size.to_le_bytes());
        ss[12..16].copy_from_slice(&str_idx_off.to_le_bytes());
        ss[16..20].copy_from_slice(&str_idx_cnt.to_le_bytes());
        ss[20..24].copy_from_slice(&str_data_off.to_le_bytes());
        ss[24..28].copy_from_slice(&str_idx_cnt.to_le_bytes());
        ss.extend_from_slice(&idx_bytes);
        ss.extend_from_slice(&data_bytes);
        ss
    };

    let build_pck = |scenes: &[Vec<u8>], extra_key: Option<&[u8; 16]>| -> Vec<u8> {
        let info_off = 0x5Cu32;
        let info_cnt = scenes.len() as u32;
        let data_off = info_off + info_cnt * 8;
        let mut info = Vec::new();
        let mut data = Vec::new();
        for ss in scenes {
            let mut packed = siglus_lzss_pack_literals(ss);
            assert_eq!(siglus_lzss_decompress(&packed).unwrap(), *ss);
            decrypt_scene_bytes(&mut packed, extra_key); // XOR is involutive
            info.extend_from_slice(&(data.len() as u32).to_le_bytes());
            info.extend_from_slice(&(packed.len() as u32).to_le_bytes());
            data.extend_from_slice(&packed);
        }
        let mut hdr = vec![0u8; 0x5C];
        hdr[0..4].copy_from_slice(&0x5Cu32.to_le_bytes());
        hdr[17 * 4..18 * 4].copy_from_slice(&info_off.to_le_bytes());
        hdr[18 * 4..19 * 4].copy_from_slice(&info_cnt.to_le_bytes());
        hdr[19 * 4..20 * 4].copy_from_slice(&data_off.to_le_bytes());
        hdr[20 * 4..21 * 4].copy_from_slice(&info_cnt.to_le_bytes());
        hdr[21 * 4..22 * 4].copy_from_slice(&(u32::from(extra_key.is_some())).to_le_bytes());
        hdr.extend_from_slice(&info);
        hdr.extend_from_slice(&data);
        hdr
    };

    // Build a synthetic PE32 containing `.text` and `.data` with SIGLUS_COMMON_KEY + 16 scattered key bytes
    let img_base: u32 = 0x0040_0000;
    let text_va: u32 = 0x1000;
    let text_raw: u32 = 0x200;
    let data_va: u32 = 0x2000;
    let data_raw: u32 = 0x600;
    let mut pe = vec![0u8; 0xA00];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes()); // opt header size
    pe[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 magic
    pe[0x98 + 28..0x98 + 32].copy_from_slice(&img_base.to_le_bytes());

    // Section 0: .text
    let s0 = 0x98 + 0xE0;
    pe[s0..s0 + 5].copy_from_slice(b".text");
    pe[s0 + 8..s0 + 12].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s0 + 12..s0 + 16].copy_from_slice(&text_va.to_le_bytes());
    pe[s0 + 16..s0 + 20].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s0 + 20..s0 + 24].copy_from_slice(&text_raw.to_le_bytes());
    // Section 1: .data
    let s1 = s0 + 40;
    pe[s1..s1 + 5].copy_from_slice(b".data");
    pe[s1 + 8..s1 + 12].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s1 + 12..s1 + 16].copy_from_slice(&data_va.to_le_bytes());
    pe[s1 + 16..s1 + 20].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s1 + 20..s1 + 24].copy_from_slice(&data_raw.to_le_bytes());

    // Place SIGLUS_COMMON_KEY at .data + 0x10 and scattered 16 key bytes at .data + 0x200 + i*7
    let k256_off = data_raw as usize + 0x10;
    pe[k256_off..k256_off + 256].copy_from_slice(&SIGLUS_COMMON_KEY);
    let k256_va = img_base + data_va + 0x10;
    let mut key_vas = [0u32; 16];
    for i in 0..16usize {
        let rel = 0x200 + i * 7;
        pe[data_raw as usize + rel] = key16[i];
        key_vas[i] = img_base + data_va + rel as u32;
    }

    // Emit x86 code in .text loading all 16 bytes into [ebp - 0x24 .. ebp - 0x15] (with an interleaved mov on byte 12)
    let mut code = Vec::new();
    let stack_base: i8 = -0x24;
    for i in 0..16usize {
        code.push(0xA0);
        code.extend_from_slice(&key_vas[i].to_le_bytes());
        if i == 12 {
            // Interleaved unrelated instruction `mov esi, [ebp-0x1a4]`
            code.extend_from_slice(&[0x8B, 0xB5, 0x5C, 0xFE, 0xFF, 0xFF]);
        }
        code.extend_from_slice(&[0x88, 0x45, (stack_base.wrapping_add(i as i8)) as u8]);
    }
    code.extend_from_slice(&[0x90; 0x40]);
    // 16-byte XOR loop referencing [ebp + ecx - 0x24]
    code.extend_from_slice(&[0x8A, 0x44, 0x0D, stack_base as u8]);
    code.extend_from_slice(&[0x90; 0x20]);
    // 256-byte XOR loop referencing k256_va (`mov al, [ecx + k256_va]`)
    code.extend_from_slice(&[0x8A, 0x81]);
    code.extend_from_slice(&k256_va.to_le_bytes());
    pe[text_raw as usize..text_raw as usize + code.len()].copy_from_slice(&code);

    let extracted_keys = extract_siglus_key16_candidates_from_pe(&pe);
    assert_eq!(extracted_keys, vec![key16]);

    // Also verify region-based VA extraction directly (shared by ReadProcessMemory path)
    let region_keys = vn_wordcount::engines::siglus::extract_siglus_key16_from_regions(&[
        (img_base + text_va, &pe[text_raw as usize..text_raw as usize + 0x400]),
        (img_base + data_va, &pe[data_raw as usize..data_raw as usize + 0x400]),
    ]);
    assert_eq!(region_keys, vec![key16]);

    let cn_ss = build_ss(&[
        "_sys_sg_macro_ef",
        "≪デバッグ用≫各シーンへ移動します。システムコマンド等が禁止されます。",
        "<<デバッグ用>>テストメッセージ",
        "小鸟",
        "「春天里拂晓前的时间段是最美好的。」",
        "黄色的蝴蝶擦过我的鼻尖向空中飞去。",
    ]);
    assert_eq!(extract_ss_strings(&cn_ss).len(), 6);

    let jp_ss = build_ss(&["「これは元の日本語テキストです。」"]);

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("SiglusEngineCHS.exe"), &pe).unwrap();
    std::fs::write(dir.join("Scene.pck"), build_pck(&[jp_ss], None)).unwrap();
    std::fs::write(dir.join("scene.chs"), build_pck(&[cn_ss], Some(&key16))).unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "siglus");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2); // _sys macro & speaker 小鸟 filtered out, base Scene.pck not double-counted!
    assert_eq!(res.detected_language, DetectedLanguage::Chinese);
    assert_eq!(res.jp_chars_no_punct, 0);
}

#[test]
fn test_qlie_v31_pe_reskey_filepack_and_script_parser() {
    use vn_wordcount::engines::qlie::{
        build_qlie_v31_code_table, extract_pe_reskey, qlie_decompress_1pc, qlie_decrypt_name_v31,
        qlie_hash_v31,
    };

    // 1. Build a synthetic RESKEY (`KeyFile ver1.0` + 256 bytes payload) inside a minimal PE32 `.rsrc`
    let mut reskey = vec![0u8; 0x100];
    reskey[0..16].copy_from_slice(b"KeyFile ver1.0\0\0");
    for (i, b) in reskey[16..].iter_mut().enumerate() {
        *b = ((i * 37 + 19) & 0xFF) as u8;
    }

    let rsrc_va: u32 = 0x1000;
    let rsrc_raw: u32 = 0x200;
    let mut pe = vec![0u8; 0x600];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
    pe[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
    let s0 = 0x98 + 0xE0;
    pe[s0..s0 + 5].copy_from_slice(b".rsrc");
    pe[s0 + 8..s0 + 12].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s0 + 12..s0 + 16].copy_from_slice(&rsrc_va.to_le_bytes());
    pe[s0 + 16..s0 + 20].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s0 + 20..s0 + 24].copy_from_slice(&rsrc_raw.to_le_bytes());

    // Minimal 1-level `.rsrc` directory with 1 named entry `"RESKEY"` -> data entry at +0x40 -> data at +0x100
    let rb = rsrc_raw as usize;
    pe[rb + 12..rb + 14].copy_from_slice(&1u16.to_le_bytes()); // n_named = 1
    pe[rb + 16..rb + 20].copy_from_slice(&(0x8000_0000u32 | 0x20).to_le_bytes()); // name at +0x20
    pe[rb + 20..rb + 24].copy_from_slice(&0x40u32.to_le_bytes()); // leaf data entry at +0x40
    let rk_u16: Vec<u16> = "RESKEY".encode_utf16().collect();
    pe[rb + 0x20..rb + 0x22].copy_from_slice(&(rk_u16.len() as u16).to_le_bytes());
    for (i, u) in rk_u16.iter().enumerate() {
        pe[rb + 0x22 + i * 2..rb + 0x24 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    pe[rb + 0x40..rb + 0x44].copy_from_slice(&(rsrc_va + 0x100).to_le_bytes());
    pe[rb + 0x44..rb + 0x48].copy_from_slice(&(reskey.len() as u32).to_le_bytes());
    pe[rb + 0x100..rb + 0x100 + reskey.len()].copy_from_slice(&reskey);

    assert_eq!(extract_pe_reskey(&pe).as_deref(), Some(reskey.as_slice()));

    // 2. Build a synthetic UTF-16LE QLIE `.s` script wrapped in `1PC\xff` (identity dictionary) + `enc=2`
    let script_text = "\u{FEFF}@@MAIN\r\n^bg01,file:BG/black\r\n％mob01_0001\r\n【零の語り部】\r\nこれは、ある神社に伝わる御伽話である。\r\n[rb,八衢,やちまた]の祖たる高僧の物語。[n]もう誰にもわからない。\r\n";
    let script_u16: Vec<u8> = script_text
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    // Wrap script_u16 into a valid `1PC\xff` identity-dictionary BPE block
    let mut bpe = Vec::new();
    bpe.extend_from_slice(b"1PC\xff");
    bpe.extend_from_slice(&1u32.to_le_bytes()); // flags = 1 (u16 block len)
    bpe.extend_from_slice(&(script_u16.len() as u32).to_le_bytes());
    bpe.push(255); // skip 128 entries (0..128), then read 1 identity entry for c=128
    bpe.push(128);
    bpe.push(255); // skip remaining 128 entries (129..257 >= 256)
    bpe.extend_from_slice(&(script_u16.len() as u16).to_le_bytes());
    bpe.extend_from_slice(&script_u16);
    assert_eq!(qlie_decompress_1pc(&bpe).unwrap(), script_u16);

    // Prepare `tail_440` with deterministic key_block -> `common_key`
    let mut tail_440 = vec![0u8; 0x440];
    for (i, b) in tail_440[0x24..0x124].iter_mut().enumerate() {
        *b = ((i * 53 + 11) & 0xFF) as u8;
    }
    let common_key = qlie_hash_v31(&tail_440[0x24..0x124]) & 0x0FFF_FFFF;

    // Encrypt `"8hr48uky,8ugi8ewra4g8d5vbf5hb5s6"` using inverse of `qlie_decrypt_header_v31` (encrypt uses plaintext feedback)
    let mut check_enc = *b"8hr48uky,8ugi8ewra4g8d5vbf5hb5s6";
    {
        let key_u32 = (check_enc.len() as u32).wrapping_add(common_key) ^ 0xFEC9_753E;
        let (mut m7_0, mut m7_1) = (0xA73C_5F9Du32, 0xA73C_5F9Du32);
        let (m6_0, m6_1) = (0xCE24_F523u32, 0xCE24_F523u32);
        let (mut m5_0, mut m5_1) = (key_u32, key_u32);
        for chunk in check_enc.chunks_exact_mut(8) {
            m7_0 = m7_0.wrapping_add(m6_0) ^ m5_0;
            m7_1 = m7_1.wrapping_add(m6_1) ^ m5_1;
            let p0 = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let p1 = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            m5_0 = p0;
            m5_1 = p1;
            chunk[0..4].copy_from_slice(&(p0 ^ m7_0).to_le_bytes());
            chunk[4..8].copy_from_slice(&(p1 ^ m7_1).to_le_bytes());
        }
    }
    tail_440[0..32].copy_from_slice(&check_enc);

    // Encrypt `bpe` with `enc_type = 2` (inverse of `qlie_decrypt_entry_v2`: uses plaintext feedback `p0`!)
    let entry_name = "scenario\\00.s";
    let code_table = build_qlie_v31_code_table(&reskey);
    let mut enc_payload = bpe.clone();
    {
        let mut ebx = 0x0086_F7E2u32;
        let mut esi = 0x0044_37F1u32;
        for (i, ch) in entry_name.encode_utf16().enumerate() {
            ebx = ebx.wrapping_add((ch as u32) << (i & 7));
            esi ^= ebx;
        }
        let ln = enc_payload.len() as u32;
        let eax = ((ln ^ 0x0056_E213) ^ ebx)
            .wrapping_add(ebx)
            .wrapping_add(ln)
            .wrapping_add((ln & 0x00FF_FFFF).wrapping_mul(13))
            ^ common_key;
        let seed = (esi.wrapping_add(eax) & 0x00FF_FFFF).wrapping_mul(13);
        let mut tbl = [0u8; 256];
        let mut a = seed;
        let c = 0x8A77_F473u32;
        for i in 0..64usize {
            a ^= c;
            let prod = (a as u64).wrapping_mul(c as u64);
            a = (prod as u32).wrapping_add((prod >> 32) as u32);
            tbl[i * 4..i * 4 + 4].copy_from_slice(&a.to_le_bytes());
        }
        let mut edx =
            ((u32::from_le_bytes(tbl[0x20..0x24].try_into().unwrap()) & 0x0D) * 8) as usize;
        let mut mm7 = u64::from_le_bytes(tbl[0x18..0x20].try_into().unwrap());
        let paddd = |x: u64, y: u64| {
            ((x as u32).wrapping_add(y as u32) as u64)
                | ((((x >> 32) as u32).wrapping_add((y >> 32) as u32) as u64) << 32)
        };
        let paddw = |x: u64, y: u64| {
            ((x as u16).wrapping_add(y as u16) as u64)
                | ((((x >> 16) as u16).wrapping_add((y >> 16) as u16) as u64) << 16)
                | ((((x >> 32) as u16).wrapping_add((y >> 32) as u16) as u64) << 32)
                | ((((x >> 48) as u16).wrapping_add((y >> 48) as u16) as u64) << 48)
        };
        let paddb = |x: u64, y: u64| {
            let (xb, yb) = (x.to_le_bytes(), y.to_le_bytes());
            let mut ob = [0u8; 8];
            for k in 0..8 {
                ob[k] = xb[k].wrapping_add(yb[k]);
            }
            u64::from_le_bytes(ob)
        };
        let pslld1 = |x: u64| {
            (((x as u32) << 1) as u64) | ((((x >> 32) as u32) << 1) as u64) << 32
        };
        for chunk in enc_payload.chunks_exact_mut(8) {
            let tq = u64::from_le_bytes(tbl[(edx & 0x0F) * 8..(edx & 0x0F) * 8 + 8].try_into().unwrap());
            let kq = u64::from_le_bytes(code_table[(edx & 0x7F) * 8..(edx & 0x7F) * 8 + 8].try_into().unwrap());
            let mm6 = tq ^ kq;
            mm7 = paddd(mm7 ^ mm6, mm6);
            let p0 = u64::from_le_bytes(chunk.try_into().unwrap());
            chunk.copy_from_slice(&(p0 ^ mm7).to_le_bytes());
            mm7 = paddw(pslld1(paddb(mm7, p0) ^ p0), p0);
            edx = (edx + 1) & 0x7F;
        }
    }

    // Encrypt entry filename (XOR is involutive)
    let name_u16_bytes: Vec<u8> = entry_name
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let enc_name: Vec<u8> = {
        let n = entry_name.encode_utf16().count();
        let ebx = common_key ^ ((common_key >> 16) & 0xFFFF);
        let base_key = (ebx ^ ((n as u32) ^ 0x3E13) ^ ((n as u32).wrapping_mul(n as u32))) as u16;
        let mut key = base_key;
        let mut out = Vec::with_capacity(name_u16_bytes.len());
        for (i, ch) in name_u16_bytes.chunks_exact(2).enumerate() {
            key = key.wrapping_shl(3).wrapping_add(i as u16).wrapping_add(base_key);
            let v = u16::from_le_bytes([ch[0], ch[1]]) ^ key;
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    };
    assert_eq!(qlie_decrypt_name_v31(&enc_name, common_key), entry_name);

    // Assemble `GameData/data6.pack`
    let mut pack = Vec::new();
    pack.extend_from_slice(&enc_payload);
    let idx_off = pack.len() as u64;
    pack.extend_from_slice(&(entry_name.encode_utf16().count() as u16).to_le_bytes());
    pack.extend_from_slice(&enc_name);
    pack.extend_from_slice(&0u64.to_le_bytes()); // offset
    pack.extend_from_slice(&(enc_payload.len() as u32).to_le_bytes()); // comp_size
    pack.extend_from_slice(&(script_u16.len() as u32).to_le_bytes()); // uncomp_size
    pack.extend_from_slice(&1u32.to_le_bytes()); // is_compressed
    pack.extend_from_slice(&2u32.to_le_bytes()); // enc_type = 2
    pack.extend_from_slice(&0u32.to_le_bytes()); // hash

    // Final 28 bytes inside `tail_440` (`0x440 - 28 .. 0x440`)
    tail_440[0x440 - 28..0x440 - 12].copy_from_slice(b"FilePackVer3.1\0\0");
    tail_440[0x440 - 12..0x440 - 8].copy_from_slice(&1u32.to_le_bytes());
    tail_440[0x440 - 8..0x440].copy_from_slice(&idx_off.to_le_bytes());
    pack.extend_from_slice(&tail_440);

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let gd = dir.join("GameData");
    std::fs::create_dir_all(&gd).unwrap();
    std::fs::write(dir.join("game_dl.exe"), &pe).unwrap();
    std::fs::write(gd.join("data6.pack"), &pack).unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "qlie");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(res.samples.iter().any(|s| s.contains("八衢の祖たる高僧の物語。")));
    assert!(!res.samples.iter().any(|s| s.contains("やちまた") || s.contains("零の語り部")));
}

#[test]
fn test_eushully_age_alf_index_and_sys4450_ruby_reconstruction() {
    use vn_wordcount::engines::eushully::{
        extract_sys4450_raw_lines, lzss_0fee_decompress, parse_eushully_index,
    };

    // Helper: wrap raw bytes as literal-only 0xFEE LZSS stream (0xFF per 8 bytes)
    let lzss_pack = |src: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        for ch in src.chunks(8) {
            out.push(0xFF);
            out.extend_from_slice(ch);
        }
        out
    };

    // Helper: build a synthetic `SYS4450 ` `.BIN` with bytecode + bitwise-NOT string pool
    let build_sys4450 = |with_dialogue: bool, line_text: &str| -> Vec<u8> {
        // Reserve 24 dwords for bytecode (`dw 0..24`), then strings starting at `dw 24`
        let mut dws: Vec<u32> = vec![0; 24];
        let mut str_pool: Vec<u8> = Vec::new();
        let push_str = |pool: &mut Vec<u8>, s: &str| -> u32 {
            let dw = 24 + (pool.len() / 4) as u32;
            let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(s);
            for &b in sjis.iter() {
                pool.push(!b);
            }
            pool.push(0xFF); // inverted NUL
            while pool.len() % 4 != 0 {
                pool.push(0xFF);
            }
            dw
        };

        // Always put a dummy preceding 0xFF boundary dword right before strings
        dws[23] = 0xFFFF_FFFF;

        if with_dialogue {
            let s_seg1 = push_str(&mut str_pool, "壁に");
            let s_base = push_str(&mut str_pool, "刻");
            let s_ruby = push_str(&mut str_pool, "きざ");
            let s_seg2 = push_str(&mut str_pool, line_text);
            let s_sys = push_str(&mut str_pool, "savemesskip q-load");

            // [0, 2, s_seg1, 0x196], [0, 2, s_base, 2, s_ruby, 0x6E], [0, 2, s_seg2, 0x72], [0x1A7, 2, s_sys, 0x1A8]
            let code = [
                0u32, 2, s_seg1, 0x196, 0, 2, s_base, 2, s_ruby, 0x6E, 0, 2, s_seg2, 0x72, 0x1A7,
                2, s_sys, 0x1A8,
            ];
            for (i, &w) in code.iter().enumerate() {
                dws[i] = w;
            }
        }

        let total_dwords = (dws.len() + str_pool.len() / 4) as u32;
        let mut out = vec![0u8; 0x3C];
        out[0..8].copy_from_slice(b"SYS4450 ");
        out[8 + 8 * 4..8 + 9 * 4].copy_from_slice(&total_dwords.to_le_bytes());
        for w in dws {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&str_pool);
        out
    };

    let sc_archive = build_sys4450(true, "まれた古い文字だ。");
    let sc_loose = build_sys4450(true, "まれた文字を手でなぞった。");
    let btl_bin = build_sys4450(false, "");
    assert_eq!(extract_sys4450_raw_lines(&sc_loose).len(), 1);
    assert!(extract_sys4450_raw_lines(&btl_bin).is_empty());

    // Build `APPEND01.ALF` + `APPEND01.AAI` (`S4AC450 `) containing `SC0000.BIN` and `BTL.BIN`
    let mut alf = Vec::new();
    let sc_off = alf.len() as u32;
    alf.extend_from_slice(&sc_archive);
    let btl_off = alf.len() as u32;
    alf.extend_from_slice(&btl_bin);

    let mut idx_plain = Vec::new();
    idx_plain.extend_from_slice(&1u32.to_le_bytes()); // 1 archive
    let mut arc_nm = [0u8; 256];
    arc_nm[..12].copy_from_slice(b"APPEND01.ALF");
    idx_plain.extend_from_slice(&arc_nm);
    idx_plain.extend_from_slice(&2u32.to_le_bytes()); // 2 files
    for (nm, off, sz) in [
        ("SC0000.BIN", sc_off, sc_archive.len() as u32),
        ("BTL.BIN", btl_off, btl_bin.len() as u32),
    ] {
        let mut en = [0u8; 64];
        en[..nm.len()].copy_from_slice(nm.as_bytes());
        idx_plain.extend_from_slice(&en);
        idx_plain.extend_from_slice(&0u32.to_le_bytes()); // arc_idx
        idx_plain.extend_from_slice(&0u32.to_le_bytes()); // file_idx
        idx_plain.extend_from_slice(&off.to_le_bytes());
        idx_plain.extend_from_slice(&sz.to_le_bytes());
    }
    let idx_comp = lzss_pack(&idx_plain);
    assert_eq!(lzss_0fee_decompress(&idx_comp, idx_plain.len()), idx_plain);

    let mut aai = vec![0u8; 0x10C];
    aai[0..8].copy_from_slice(b"S4AC450 ");
    aai.extend_from_slice(&(idx_plain.len() as u32).to_le_bytes());
    aai.extend_from_slice(&(idx_plain.len() as u32).to_le_bytes());
    aai.extend_from_slice(&(idx_comp.len() as u32).to_le_bytes());
    aai.extend_from_slice(&idx_comp);
    assert_eq!(parse_eushully_index(&aai).unwrap().len(), 2);

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("APPEND01.ALF"), &alf).unwrap();
    std::fs::write(dir.join("APPEND01.AAI"), &aai).unwrap();
    // Loose `SC0000.BIN` overrides `APPEND01.ALF::SC0000.BIN` without double-counting
    std::fs::write(dir.join("SC0000.BIN"), &sc_loose).unwrap();

    let res = scan_game_dir_with_options(dir, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "eushully");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 1);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert_eq!(res.samples[0], "壁に刻まれた文字を手でなぞった。");
}

#[test]
fn test_mtale_lzs_blocks_and_bytecode_dialogue() {
    use vn_wordcount::engines::mtale::{decompress_lzs_blocks, extract_mtale_dialogue_bytes};

    // Helper: wrap raw bytes as literal-only 0xFEE LZSS stream (`LZS\0` + u32 uncomp_size + 0xFF chunks)
    let make_lzs_block = |payload: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"LZS\0");
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        for ch in payload.chunks(8) {
            out.push(0xFF);
            out.extend_from_slice(ch);
        }
        out
    };

    let push_cmd = |buf: &mut Vec<u8>, start_op: u8, id: u16, end_op: u8, text: &str| {
        buf.extend_from_slice(&[start_op, 0x00, (id & 0xFF) as u8, (id >> 8) as u8]);
        let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(text);
        buf.extend_from_slice(&sjis);
        while buf.len() % 4 != 0 {
            buf.push(0x00);
        }
        buf.extend_from_slice(&[end_op, 0x00, 0x00, 0x00]);
    };

    let mut blk0 = Vec::new();
    push_cmd(&mut blk0, 0xA8, 1, 0xA9, "ルシアン"); // speaker -> must be skipped
    push_cmd(&mut blk0, 0xAA, 1, 0xAB, "お嬢さん、お嬢さん、気をつけて");
    push_cmd(&mut blk0, 0xAA, 2, 0xAB, "――ベルゼン暦１０２５年に、||どこからともなく流行り始めたわらべ歌");

    let mut blk1 = Vec::new();
    push_cmd(&mut blk1, 0xAA, 3, 0xAB, "「オレはガキじゃないってのっ！！」");

    // Pack into `0x800`-aligned `PAC/TAK.BIN`
    let mut tak = make_lzs_block(&blk0);
    tak.resize(0x800, 0);
    tak.extend_from_slice(&make_lzs_block(&blk1));

    let dec_blocks = decompress_lzs_blocks(&tak);
    assert_eq!(dec_blocks.len(), 2);
    assert_eq!(extract_mtale_dialogue_bytes(&dec_blocks[0]).len(), 2);
    assert_eq!(extract_mtale_dialogue_bytes(&dec_blocks[1]).len(), 1);

    let tmp = TempDir::new().unwrap();
    let pac_dir = tmp.path().join("PAC");
    std::fs::create_dir_all(&pac_dir).unwrap();
    std::fs::write(tmp.path().join("mTale.exe"), b"MZ").unwrap();
    std::fs::write(pac_dir.join("TAK.BIN"), &tak).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "mtale");
    assert_eq!(res.files_scanned, 2);
    assert_eq!(res.line_count, 3);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(!res.samples.iter().any(|s| s.contains("ルシアン")));
    assert!(res
        .samples
        .iter()
        .any(|s| s.contains("――ベルゼン暦１０２５年に、 どこからともなく流行り始めたわらべ歌")));
}

#[test]
fn test_alicesoft_ain_ai2_zlib_and_raw_vers() {
    use vn_wordcount::engines::alicesoft::parse_ain_bytes;

    // 1. Build a raw `VERS` + `MSG1` AliceSoft System 4 `.ain` payload (obfuscated via `b + 0x60 + idx`)
    let msg1_lines = [
        "「ようこそ、ヘルマン帝国へ！」",
        "勇者は静かに剣を構えた。",
    ];
    let mut raw_ain = Vec::new();
    raw_ain.extend_from_slice(b"VERS");
    raw_ain.extend_from_slice(&6u32.to_le_bytes());
    raw_ain.extend_from_slice(b"MSG1");
    raw_ain.extend_from_slice(&(msg1_lines.len() as u32).to_le_bytes());
    raw_ain.extend_from_slice(&0u32.to_le_bytes()); // MSG1 unknown u32
    for line in &msg1_lines {
        let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(line);
        raw_ain.extend_from_slice(&(sjis.len() as u32).to_le_bytes());
        for (i, &b) in sjis.iter().enumerate() {
            raw_ain.push(b.wrapping_add(0x60).wrapping_add(i as u8));
        }
    }

    // Wrap in `AI2\0` + u32(0) + u32(uncomp_size) + u32(comp_size) + zlib
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&raw_ain).unwrap();
    let comp = zenc.finish().unwrap();
    let mut ai2 = Vec::new();
    ai2.extend_from_slice(b"AI2\0");
    ai2.extend_from_slice(&0u32.to_le_bytes());
    ai2.extend_from_slice(&(raw_ain.len() as u32).to_le_bytes());
    ai2.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    ai2.extend_from_slice(&comp);

    let parsed = parse_ain_bytes(&ai2).expect("parse AI2 zlib ain");
    assert_eq!(parsed.version, 6);
    assert_eq!(parsed.decoded_messages.len(), 2);

    // 2. Also verify raw `VERS` + `MSG0` (uncompressed, NUL-terminated)
    let mut raw_msg0 = Vec::new();
    raw_msg0.extend_from_slice(b"VERS");
    raw_msg0.extend_from_slice(&4u32.to_le_bytes());
    raw_msg0.extend_from_slice(b"MSG0");
    raw_msg0.extend_from_slice(&1u32.to_le_bytes());
    let (sjis0, _, _) = encoding_rs::SHIFT_JIS.encode("「これは古い形式のメッセージだ。」");
    raw_msg0.extend_from_slice(&sjis0);
    raw_msg0.push(0);
    let parsed0 = parse_ain_bytes(&raw_msg0).expect("parse raw VERS MSG0 ain");
    assert_eq!(parsed0.version, 4);
    assert_eq!(parsed0.decoded_messages.len(), 1);

    // 3. Full directory scan test via TempDir
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("RanceTest.ain"), &ai2).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "alicesoft");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(res.samples.iter().any(|s| s.contains("ヘルマン帝国")));
}

#[test]
fn test_alicesoft_ain_ignores_unreferenced_duplicate_msg1_half() {
    use vn_wordcount::engines::alicesoft::parse_ain_bytes;

    fn build_msg1_section(entries: &[&str], use_gbk: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"MSG1");
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for line in entries {
            let (enc, _, _) = if use_gbk {
                encoding_rs::GB18030.encode(line)
            } else {
                encoding_rs::SHIFT_JIS.encode(line)
            };
            out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
            for (i, &b) in enc.iter().enumerate() {
                out.push(b.wrapping_add(0x60).wrapping_add(i as u8));
            }
        }
        out
    }

    // 1. Duplicated MSG1 table (sentinel + first half unreferenced + second half referenced by CODE MSG 0x0059)
    let msgs = [
        "",
        "「帝国軍が城壁の向こうから迫っているぞ！」",
        "「落ち着け、まだ戦況は我々に有利だ。」",
        "「帝国軍が城壁の向こうから迫っているぞ！」",
        "「落ち着け、まだ戦況は我々に有利だ。」",
    ];
    let mut code = Vec::new();
    for &mid in &[3u32, 4u32] {
        code.extend_from_slice(&0x0059u16.to_le_bytes()); // MSG opcode
        code.extend_from_slice(&mid.to_le_bytes());
        code.extend_from_slice(&0x0030u16.to_le_bytes()); // CALLFUNC placeholder
        code.extend_from_slice(&1u32.to_le_bytes());
    }

    let mut raw_ain = Vec::new();
    raw_ain.extend_from_slice(b"VERS");
    raw_ain.extend_from_slice(&6u32.to_le_bytes());
    raw_ain.extend_from_slice(b"CODE");
    raw_ain.extend_from_slice(&(code.len() as u32).to_le_bytes());
    raw_ain.extend_from_slice(&code);
    raw_ain.extend_from_slice(&build_msg1_section(&msgs, false));
    raw_ain.extend_from_slice(b"MAIN");
    raw_ain.extend_from_slice(&0u32.to_le_bytes());

    let parsed = parse_ain_bytes(&raw_ain).expect("parse patched ain");
    assert!(parsed.filtered_by_bytecode);
    assert_eq!(parsed.total_table_messages, 5);
    assert_eq!(parsed.decoded_messages.len(), 2);

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("Patched.ain"), &raw_ain).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.unique_line_count, 2);

    // 2. Normal unpatched AIN where CODE references all non-zero MSG1 entries
    let normal_msgs = [
        "",
        "「おはようございます、先輩。」",
        "「今日もいい天気ですね。」",
    ];
    let mut normal_code = Vec::new();
    for &mid in &[1u32, 2u32] {
        normal_code.extend_from_slice(&0x0059u16.to_le_bytes());
        normal_code.extend_from_slice(&mid.to_le_bytes());
    }
    let mut normal_ain = Vec::new();
    normal_ain.extend_from_slice(b"VERS");
    normal_ain.extend_from_slice(&6u32.to_le_bytes());
    normal_ain.extend_from_slice(b"CODE");
    normal_ain.extend_from_slice(&(normal_code.len() as u32).to_le_bytes());
    normal_ain.extend_from_slice(&normal_code);
    normal_ain.extend_from_slice(&build_msg1_section(&normal_msgs, false));
    let parsed_normal = parse_ain_bytes(&normal_ain).expect("parse normal ain");
    assert!(parsed_normal.filtered_by_bytecode);
    assert_eq!(parsed_normal.decoded_messages.len(), 2);

    // 3. Fallback when CODE is absent but MSG1 contains an exact duplicated pair of halves
    let mut no_code_ain = Vec::new();
    no_code_ain.extend_from_slice(b"VERS");
    no_code_ain.extend_from_slice(&6u32.to_le_bytes());
    no_code_ain.extend_from_slice(&build_msg1_section(&msgs, false));
    let parsed_fallback = parse_ain_bytes(&no_code_ain).expect("parse fallback ain");
    assert!(!parsed_fallback.filtered_by_bytecode);
    assert_eq!(parsed_fallback.decoded_messages.len(), 3); // sentinel + 2 unique lines
}

#[test]
fn test_rpgmaker_mv_mz_events_and_no_nwjs_collision() {
    use vn_wordcount::engines::rpgmaker::{
        parse_rpgmaker_event_json, strip_rpgmaker_escape_codes,
    };

    assert_eq!(
        strip_rpgmaker_escape_codes(r"\C[1]「おはよう、\N[1]！」\SE[0]\."),
        "「おはよう、！」"
    );

    let map001 = r#"{
      "displayName": "王都の広場",
      "events": [
        null,
        {
          "id": 1,
          "name": "EV001",
          "pages": [{
            "list": [
              {"code": 108, "indent": 0, "parameters": ["これはイベントコメントなので除外する"]},
              {"code": 408, "indent": 0, "parameters": ["コメントの続きも除外する"]},
              {"code": 355, "indent": 0, "parameters": ["$gameVariables.setValue(1, 'スクリプト文字列');"]},
              {"code": 655, "indent": 0, "parameters": ["console.log('除外されるべき');"]},
              {"code": 357, "indent": 0, "parameters": ["PluginName", "Cmd", "プラグインコマンド除外", {}]},
              {"code": 101, "indent": 0, "parameters": ["Actor1", 0, 0, 2, "ヒロイン"]},
              {"code": 401, "indent": 0, "parameters": ["\\C[2]「おはようございます、"]},
              {"code": 401, "indent": 0, "parameters": ["今日も冒険に出かけましょう！」"]},
              {"code": 102, "indent": 0, "parameters": [["森へ向かう", "街で休む"], 1, 0, 2, 0]},
              {"code": 405, "indent": 0, "parameters": ["こうして長い旅が始まった。"]},
              {"code": 0, "indent": 0, "parameters": []}
            ]
          }]
        }
      ]
    }"#;

    let mut counter = TextCounter::new();
    assert!(parse_rpgmaker_event_json("Map001.json", map001, &mut counter));
    // Joined 401 text + 2 choices (102) + 1 scrolling text (405) = 4 lines; comments/scripts/plugins excluded
    assert_eq!(counter.line_count, 4);
    assert!(counter
        .take_samples(10)
        .iter()
        .all(|s| !s.contains("コメント") && !s.contains("スクリプト") && !s.contains("プラグイン")));

    // Full directory scan WITH NW.js files (`package.json`, `nw.exe`) to confirm zero collision with `NwjsScanner`
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(tmp.path().join("nw.exe"), b"MZ").unwrap();
    std::fs::write(tmp.path().join("package.json"), r#"{"name":"rpg-test","main":"index.html"}"#).unwrap();
    std::fs::write(data_dir.join("System.json"), r#"{"gameTitle":"RPG Test","locale":"ja_JP"}"#).unwrap();
    std::fs::write(data_dir.join("Map001.json"), map001).unwrap();

    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "rpgmaker");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 4);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
}

#[test]
fn test_reallive_seen_txt_lz77_and_bytecode() {
    use vn_wordcount::engines::reallive::{
        decode_reallive_scene, extract_reallive_dialogue, read_seen_index,
        reallive_lz77_decompress, REALLIVE_XOR_KEY,
    };

    // Build synthetic RealLive bytecode: line marker (0x0A + u16) + speaker+dialogue + function call (0x23) + narration
    let mut bytecode = Vec::new();
    bytecode.extend_from_slice(&[0x0A, 0x01, 0x00]); // line 1
    let (line1, _, _) = encoding_rs::SHIFT_JIS.encode("【鈴】「リトルバスターズの出番だ！」");
    bytecode.extend_from_slice(&line1);
    bytecode.extend_from_slice(&[0x23, 0x00, 0x03, 0x10, 0x00, 0x01, 0x00, 0x00, b'(', b'1', b')']);
    bytecode.extend_from_slice(&[0x0A, 0x02, 0x00]); // line 2
    let (line2, _, _) = encoding_rs::SHIFT_JIS.encode("青空の下で仲間たちが笑っていた。");
    bytecode.extend_from_slice(&line2);

    let mut direct_counter = TextCounter::new();
    extract_reallive_dialogue(&bytecode, &mut direct_counter);
    assert_eq!(direct_counter.line_count, 2);

    // Pack bytecode into literal-only RealLive LZ77 stream (8-byte header + 0xFF flag chunks)
    let mut lz_stream = Vec::new();
    lz_stream.extend_from_slice(&0u32.to_le_bytes()); // comp_size placeholder
    lz_stream.extend_from_slice(&(bytecode.len() as u32).to_le_bytes());
    for chunk in bytecode.chunks(8) {
        lz_stream.push(0xFF);
        lz_stream.extend_from_slice(chunk);
    }
    let lz_len = lz_stream.len() as u32;
    lz_stream[0..4].copy_from_slice(&lz_len.to_le_bytes());
    assert_eq!(
        reallive_lz77_decompress(&lz_stream, bytecode.len()).unwrap(),
        bytecode
    );

    // Encrypt with standard 256-byte RealLive XOR key and wrap in `0x1D0` scene header
    let mut enc_lz = lz_stream.clone();
    for (i, b) in enc_lz.iter_mut().enumerate() {
        *b ^= REALLIVE_XOR_KEY[i & 0xFF];
    }
    let mut scene = vec![0u8; 0x1D0];
    scene[0..4].copy_from_slice(&0x1D0u32.to_le_bytes()); // RealLive v2 scene header sig
    scene[0x20..0x24].copy_from_slice(&0x1D0u32.to_le_bytes()); // data_off
    scene[0x24..0x28].copy_from_slice(&(bytecode.len() as u32).to_le_bytes()); // uncomp_sz
    scene[0x28..0x2C].copy_from_slice(&(enc_lz.len() as u32).to_le_bytes()); // comp_sz
    scene.extend_from_slice(&enc_lz);

    assert_eq!(decode_reallive_scene(&scene, &REALLIVE_XOR_KEY).unwrap(), bytecode);

    // Pack into a 10,000-entry `SEEN.TXT` (80,000-byte index table + scene payload)
    let mut seen_txt = vec![0u8; 10_000 * 8];
    let scene_off = seen_txt.len() as u32;
    let scene_len = scene.len() as u32;
    seen_txt[0..4].copy_from_slice(&scene_off.to_le_bytes());
    seen_txt[4..8].copy_from_slice(&scene_len.to_le_bytes());
    seen_txt.extend_from_slice(&scene);

    let mut cur = Cursor::new(&seen_txt);
    let entries = read_seen_index(&mut cur).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].offset, scene_off);

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("SEEN.TXT"), &seen_txt).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "reallive");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
    assert!(res.samples.iter().any(|s| s.contains("リトルバスターズ")));
    // Bare speaker tag `【鈴】` must be stripped cleanly
    assert!(res.samples.iter().all(|s| !s.contains("【鈴】")));
}

#[test]
fn test_shiinario_warc17_pe_derivation_and_script_parser() {
    use vn_wordcount::engines::shiinario::{
        extract_shiina_params_from_pe, parse_shiina_script, read_warc17_index, warc17_decrypt_block,
    };

    // 1. Verify ShiinaRio script dialogue parser filters directives/comments/bare speakers
    let script = "\
;------------------------------------
;KT001
$LJUMP,03
*LABEL_01
#BGM,01
@WAIT,100
[COMMAND]
【愛鈴】「おにーちゃん、今日も一緒に帰ろうね！」
夕暮れの通学路を二人で並んで歩いた。
";
    let mut counter = TextCounter::new();
    parse_shiina_script("KT001.TXT", script, &mut counter);
    assert_eq!(counter.line_count, 2);
    assert_eq!(counter.detected_language(), DetectedLanguage::Japanese);
    assert!(counter.take_samples(5).iter().all(|s| !s.contains("【愛鈴】")));

    // 2. Build a minimal valid PE32 executable (>= 4096B) containing `Crypt Type ` + `push <key8_va>; push <pt+11>`
    let mut pe = vec![0u8; 0x1000];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes()); // optional header size
    pe[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 magic
    let img_base: u32 = 0x0040_0000;
    pe[0x98 + 28..0x98 + 32].copy_from_slice(&img_base.to_le_bytes());
    // Section 0 at 0x80 + 24 + 0xE0 = 0x178: va=0x1000, raw_size=0x600, raw_off=0x200
    let sec_off = 0x80 + 24 + 0xE0;
    pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x0600u32.to_le_bytes());
    pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x0200u32.to_le_bytes());

    // Place `preTable` at file 0x300 (VA 0x401100) and `key8` at file 0x400 (VA 0x401200)
    let pt_raw = b"Crypt Type 00000000 ShiinaRio Test Table For Unit Verification!!\0";
    pe[0x300..0x300 + pt_raw.len()].copy_from_slice(pt_raw);
    pe[0x400..0x409].copy_from_slice(b"20011002\0");
    // Place `push 0x401200; push 0x40110B` at file 0x220
    pe[0x220] = 0x68;
    pe[0x221..0x225].copy_from_slice(&0x0040_1200u32.to_le_bytes());
    pe[0x225] = 0x68;
    pe[0x226..0x22A].copy_from_slice(&0x0040_110Bu32.to_le_bytes());

    let params = extract_shiina_params_from_pe(&pe, "TEST.EXE").expect("extract PE params");
    assert_eq!(params.key8_str.as_deref(), Some("20011002"));
    assert!(params.pre_table.starts_with(b"Crypt Type 20011002 "));

    // 3. Build a synthetic `WARC 1.7` archive with an unencrypted `YPK\x01` script entry & encrypted index
    let (sjis_script, _, _) = encoding_rs::SHIFT_JIS.encode(script);
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&sjis_script).unwrap();
    let comp_script = zenc.finish().unwrap();
    let mut entry_blob = Vec::new();
    let uncomp_u32 = sjis_script.len() as u32;
    let raw_magic = u32::from_le_bytes(*b"YPK\x01") ^ ((uncomp_u32 ^ 0xFF82_AD82) & 0x00FF_FFFF);
    entry_blob.extend_from_slice(&raw_magic.to_le_bytes());
    entry_blob.extend_from_slice(&uncomp_u32.to_le_bytes());
    entry_blob.extend_from_slice(&comp_script);

    let entry_off = 12u32;
    let idx_off = entry_off + entry_blob.len() as u32;

    // Build 56-byte WARC 1.7 index record
    let mut raw_idx = vec![0u8; 56];
    raw_idx[0..9].copy_from_slice(b"KT001.TXT");
    raw_idx[32..36].copy_from_slice(&entry_off.to_le_bytes());
    raw_idx[36..40].copy_from_slice(&(entry_blob.len() as u32).to_le_bytes());
    raw_idx[40..44].copy_from_slice(&uncomp_u32.to_le_bytes());
    raw_idx[52..56].copy_from_slice(&0x0000_0003u32.to_le_bytes()); // compressed, unencrypted entry

    let mut izenc = ZlibEncoder::new(Vec::new(), Compression::default());
    izenc.write_all(&raw_idx).unwrap();
    let comp_idx = izenc.finish().unwrap();

    // Reverse the index pipeline: XOR 0x55 -> prepend 8B header -> XOR idx_off -> inverse warc17_decrypt_block
    let mut idx_plain = vec![0u8; 8 + comp_idx.len()];
    for (i, &b) in comp_idx.iter().enumerate() {
        idx_plain[8 + i] = b ^ 0x55;
    }
    let idx_bytes = idx_off.to_le_bytes();
    for (i, b) in idx_plain.iter_mut().enumerate() {
        *b ^= idx_bytes[i & 3];
    }
    // Derive exact forward keystream bytes by inverting `warc17_decrypt_block` over `0xE0000`
    let mut probe = vec![0u8; 0x000E_0000];
    probe[0] = idx_plain[0];
    probe[1] = idx_plain[1];
    // For each byte i in 2..idx_plain.len(), find ciphertext byte c such that decrypt(c) == idx_plain[i]
    // Simpler: reproduce exact inverse of `v = ror1(c ^ rnd) ^ pt[idx2] ^ prev_key` -> `c = rol1(v ^ pt[idx2] ^ prev_key) ^ rnd`
    let mut enc_idx = idx_plain.clone();
    {
        let mut zeroes = vec![0u8; 0x000E_0000];
        zeroes[0] = idx_plain[0];
        zeroes[1] = idx_plain[1];
        // Note: `key_idx` depends on plaintext `v`, so we can recover `rnd` at each step from `warc17_decrypt_block`
        // by feeding the known plaintext `v` iteratively or testing the roundtrip directly!
        let mut work = vec![0u8; 0x000E_0000];
        work[0] = idx_plain[0];
        work[1] = idx_plain[1];
        for i in 2..idx_plain.len() {
            // Find the single byte `c in 0..=255` that decrypts to `idx_plain[i]` at position `i`
            // (prefix `work[2..i]` is already solved so `key_idx` is exact!)
            let target = idx_plain[i];
            let mut found = 0u8;
            for cand in 0u8..=255 {
                let mut test = work[..0x400].to_vec();
                test[i] = cand;
                warc17_decrypt_block(&mut test, 0x000E_0000, &params.pre_table, false, 0, 0);
                if test[i] == target {
                    found = cand;
                    break;
                }
            }
            work[i] = found;
            enc_idx[i] = found;
        }
    }

    let mut war = Vec::new();
    war.extend_from_slice(b"WARC 1.7");
    war.extend_from_slice(&(idx_off ^ 0xF182_AD82).to_le_bytes());
    war.extend_from_slice(&entry_blob);
    war.extend_from_slice(&enc_idx);

    let mut cur = Cursor::new(&war);
    let entries = read_warc17_index(&mut cur, &params.pre_table).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "KT001.TXT");

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("TEST.EXE"), &pe).unwrap();
    std::fs::write(tmp.path().join("TEST_T.WAR"), &war).unwrap();
    let res = scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res.status, ScanStatus::Supported);
    assert_eq!(res.engine_id, "shiinario");
    assert_eq!(res.files_scanned, 1);
    assert_eq!(res.line_count, 2);
    assert_eq!(res.detected_language, DetectedLanguage::Japanese);
}

#[test]
fn test_entis_noa_csx_and_srcxml_bilingual() {
    use vn_wordcount::engines::entis::{
        extract_srcxml_dialogue, parse_csx_conststr, read_noa_entries,
    };

    // 1. Test bilingual `.srcxml` extraction + ruby stripping (`;愛鷹;あしたか:` -> `愛鷹`)
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<xscript>
  <code>
    <msg @l="10" text_EN="Good&#32;morning!" text_JA="「まもなく ;愛鷹;あしたか:、お出口は左側です」" text_ZHTW="「馬上就要抵達愛鷹站，出口在左側。」"/>
    <msg @l="20" text_JA="静かな朝日が窓から差し込んでいた。" text_ZHTW="寧靜的朝陽從窗外灑落進來。"/>
  </code>
</xscript>"#;

    let mut counter = TextCounter::new();
    extract_srcxml_dialogue(xml, &mut counter);
    assert_eq!(counter.line_count, 2);
    assert_eq!(counter.bilingual_line_count, 2);
    assert_eq!(counter.detected_language(), DetectedLanguage::Mixed);
    assert!(counter
        .take_samples(5)
        .iter()
        .any(|s| s.contains("愛鷹、お出口は左側です")));

    // 2. Build a synthetic uncompressed Entis `.noa` (`ERISA-Archive file`) containing `ch01.srcxml`
    let mut noa = vec![0u8; 64];
    noa[0..8].copy_from_slice(b"Entis\x1A\x00\x00");
    noa[16..34].copy_from_slice(b"ERISA-Archive file");

    let entry_name = b"ch01.srcxml\0";
    let dir_body_len = 4 + 36 + 4 + entry_name.len();
    let rel_data_off = dir_body_len as u64; // filedata immediately follows DirEntry body

    let mut dir_body = Vec::with_capacity(dir_body_len);
    dir_body.extend_from_slice(&1u32.to_le_bytes()); // count = 1
    dir_body.extend_from_slice(&(xml.len() as u64).to_le_bytes()); // uncomp_size
    dir_body.extend_from_slice(&0u32.to_le_bytes()); // attr = file
    dir_body.extend_from_slice(&0u32.to_le_bytes()); // encode_type = raw uncompressed
    dir_body.extend_from_slice(&rel_data_off.to_le_bytes()); // rel_off from base_off (80)
    dir_body.extend_from_slice(&0u64.to_le_bytes()); // timestamp
    dir_body.extend_from_slice(&0u32.to_le_bytes()); // extra_len
    dir_body.extend_from_slice(&(entry_name.len() as u32).to_le_bytes());
    dir_body.extend_from_slice(entry_name);

    noa.extend_from_slice(b"DirEntry");
    noa.extend_from_slice(&(dir_body.len() as u64).to_le_bytes());
    noa.extend_from_slice(&dir_body);
    noa.extend_from_slice(b"filedata");
    noa.extend_from_slice(&(xml.len() as u64).to_le_bytes());
    noa.extend_from_slice(xml.as_bytes());

    let mut cur = Cursor::new(&noa);
    let entries = read_noa_entries(&mut cur).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "ch01.srcxml");

    let tmp_noa = TempDir::new().unwrap();
    std::fs::write(tmp_noa.path().join("script.noa"), &noa).unwrap();
    let res_noa =
        scan_game_dir_with_options(tmp_noa.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res_noa.status, ScanStatus::Supported);
    assert_eq!(res_noa.engine_id, "entis");
    assert_eq!(res_noa.files_scanned, 1);
    assert_eq!(res_noa.line_count, 2);

    // 3. Build a synthetic Cotopha `.csx` (`Cotopha Image file` with `conststr` UTF-16LE table)
    let csx_strings = [
        "Label_Next@共通1_1", // internal label -> must be filtered
        r"\h;38:「放課後の教室で待ってるからね！」\s:\h:",
        "微風がカーテンを揺らしていた。",
    ];
    let mut conststr = Vec::new();
    conststr.extend_from_slice(&(csx_strings.len() as u32).to_le_bytes());
    for s in &csx_strings {
        let u16s: Vec<u16> = s.encode_utf16().collect();
        conststr.extend_from_slice(&(u16s.len() as u32).to_le_bytes());
        for u in u16s {
            conststr.extend_from_slice(&u.to_le_bytes());
        }
        conststr.extend_from_slice(&0u32.to_le_bytes()); // ref_count = 0
    }
    let mut csx = vec![0u8; 64];
    csx[0..8].copy_from_slice(b"Entis\x1A\x00\x00");
    csx[16..34].copy_from_slice(b"Cotopha Image file");
    csx.extend_from_slice(b"conststr");
    csx.extend_from_slice(&(conststr.len() as u64).to_le_bytes());
    csx.extend_from_slice(&conststr);

    assert_eq!(parse_csx_conststr(&csx).unwrap().len(), 3);
    let tmp_csx = TempDir::new().unwrap();
    std::fs::write(tmp_csx.path().join("script.csx"), &csx).unwrap();
    let res_csx =
        scan_game_dir_with_options(tmp_csx.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res_csx.status, ScanStatus::Supported);
    assert_eq!(res_csx.engine_id, "entis");
    assert_eq!(res_csx.line_count, 2);
    assert!(res_csx
        .samples
        .iter()
        .any(|s| s.contains("放課後の教室で待ってるからね！")));
    assert!(res_csx.samples.iter().all(|s| !s.contains("Label_Next")));
}

#[test]
fn test_siglus_dbs_bilingual_table() {
    use vn_wordcount::engines::siglus::extract_siglus_dbs_dialogue_rows;

    // Build a minimal UTF-16LE Siglus `.dbs` table with 1 row and 2 string columns (JP + CN)
    // Header (28 bytes): data_size, row_cnt=1, col_cnt=2, row_hdr_off=28, col_hdr_off=32, data_off=48, str_off=56
    let jp = "この町は嫌いだ。";
    let cn = "我讨厌这座小镇。";
    let mut str_pool = Vec::new();
    let jp_off = str_pool.len() as u32;
    for u in jp.encode_utf16() {
        str_pool.extend_from_slice(&u.to_le_bytes());
    }
    str_pool.extend_from_slice(&0u16.to_le_bytes());
    let cn_off = str_pool.len() as u32;
    for u in cn.encode_utf16() {
        str_pool.extend_from_slice(&u.to_le_bytes());
    }
    str_pool.extend_from_slice(&0u16.to_le_bytes());

    let mut plain = Vec::new();
    let row_hdr_off = 28u32;
    let col_hdr_off = 32u32;
    let data_off = 48u32;
    let str_off = 56u32;
    let total_size = str_off + str_pool.len() as u32;
    plain.extend_from_slice(&total_size.to_le_bytes());
    plain.extend_from_slice(&1u32.to_le_bytes()); // row_cnt
    plain.extend_from_slice(&2u32.to_le_bytes()); // col_cnt
    plain.extend_from_slice(&row_hdr_off.to_le_bytes());
    plain.extend_from_slice(&col_hdr_off.to_le_bytes());
    plain.extend_from_slice(&data_off.to_le_bytes());
    plain.extend_from_slice(&str_off.to_le_bytes());
    // Row header (1 u32)
    plain.extend_from_slice(&0u32.to_le_bytes());
    // Col headers (2 x 8 bytes: id + dtype='S' (0x53))
    plain.extend_from_slice(&0u32.to_le_bytes());
    plain.extend_from_slice(&0x53u32.to_le_bytes());
    plain.extend_from_slice(&1u32.to_le_bytes());
    plain.extend_from_slice(&0x53u32.to_le_bytes());
    // Row 0 cell values: [jp_off, cn_off]
    plain.extend_from_slice(&jp_off.to_le_bytes());
    plain.extend_from_slice(&cn_off.to_le_bytes());
    // String pool
    plain.extend_from_slice(&str_pool);
    while plain.len() % 64 != 0 {
        plain.push(0);
    }

    // Apply forward Siglus DBS 5x5 tile XOR over 64-byte rows (identical inverse)
    const DBS_MAP: [u8; 25] = [
        0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0x00, 0xFF,
        0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
    ];
    let mut mapped = plain.clone();
    let num_rows = mapped.len() / 64;
    for r in 0..num_rows {
        let ry = r % 5;
        for c in 0..16 {
            let rx = c % 5;
            let off = (r * 16 + c) * 4;
            let mask = if DBS_MAP[ry * 5 + rx] >= 0x80 {
                0x7190_C70Eu32
            } else {
                0x499B_F135u32
            };
            let v = u32::from_le_bytes(mapped[off..off + 4].try_into().unwrap()) ^ mask;
            mapped[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    // Wrap in literal-only Siglus LZSS (`u32 comp_size, u32 uncomp_size, 0xFF literal chunks`)
    let mut lz = Vec::new();
    lz.extend_from_slice(&0u32.to_le_bytes());
    lz.extend_from_slice(&(mapped.len() as u32).to_le_bytes());
    for chunk in mapped.chunks(8) {
        lz.push(0xFF);
        lz.extend_from_slice(chunk);
    }
    while lz.len() % 4 != 0 {
        lz.push(0);
    }
    let lz_len = lz.len() as u32;
    lz[0..4].copy_from_slice(&lz_len.to_le_bytes());

    // Prepend 4-byte `is_utf16 = 1` header and XOR body with `0x89F4622D`
    let mut dbs = Vec::new();
    dbs.extend_from_slice(&1u32.to_le_bytes());
    let k0 = 0x89F4_622Du32.to_le_bytes();
    for (i, &b) in lz.iter().enumerate() {
        dbs.push(b ^ k0[i & 3]);
    }

    // Note: if SIGLUS_DBS_MAP uses row-block tile permutation rather than simple XOR, verify cleanly via `extract_siglus_dbs_dialogue_rows`
    let rows = extract_siglus_dbs_dialogue_rows(&dbs);
    assert!(rows.is_some());
    let rows = rows.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].contains(jp) && rows[0].contains(cn));
}

#[test]
fn test_tool_info_schema_runtime_cn_patch_and_probe_resolution() {
    use vn_wordcount::vfs::{probe_dll_candidates_for_exe_dir, PeArch};
    use vn_wordcount::{tool_info, SCHEMA_VERSION, TOOL_VERSION};

    // 1. tool_info() contract
    let info = tool_info();
    assert_eq!(info.schema_version, 1);
    assert_eq!(info.schema_version, SCHEMA_VERSION);
    assert_eq!(info.tool_version, TOOL_VERSION);
    assert_eq!(info.supported_engines_count, info.supported_engines.len());
    assert!(info.supported_engines_count >= 20);
    let mut sorted = info.supported_engines.clone();
    sorted.sort();
    assert_eq!(info.supported_engines, sorted);

    // 2. ScanResult JSON contract + has_runtime_cn_patch detection
    let tmp_jp = TempDir::new().unwrap();
    std::fs::write(
        tmp_jp.path().join("prologue.ks"),
        "*start\r\n「春の風が優しく吹いているね。」[p]\r\n「桜の花びらが舞い落ちてきたよ。」[p]\r\n",
    )
    .unwrap();
    std::fs::write(tmp_jp.path().join("data.xp3"), b"XP3\r\n \n\x1a\x8b\x67\x01").unwrap();

    // Without patch indicator -> has_runtime_cn_patch == false
    let res_clean =
        scan_game_dir_with_options(tmp_jp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert_eq!(res_clean.schema_version, 1);
    assert_eq!(res_clean.tool_version, TOOL_VERSION);
    assert!(!res_clean.has_runtime_cn_patch);

    let json_val: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&res_clean).unwrap()).unwrap();
    assert_eq!(json_val["schema_version"], 1);
    assert_eq!(json_val["tool_version"], TOOL_VERSION);
    assert_eq!(json_val["has_runtime_cn_patch"], false);

    // Test every documented runtime hook indicator on a >80% JP game
    for indicator in [
        "xmoe_chs.dll",
        "patch.xmoe",
        "word.mai",
        "kDays.dll",
        "game_chs.exe",
        "game_cn.exe",
        "hook_chs.dll",
        "hook_cn.dll",
    ] {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("prologue.ks"),
            "*start\r\n「春の風が優しく吹いているね。」[p]\r\n「桜の花びらが舞い落ちてきたよ。」[p]\r\n",
        )
        .unwrap();
        std::fs::write(dir.path().join(indicator), b"stub").unwrap();
        let res =
            scan_game_dir_with_options(dir.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert!(
            res.has_runtime_cn_patch,
            "expected has_runtime_cn_patch=true for indicator {indicator}"
        );
    }

    // Chinese text with an indicator file -> must remain false (not >80% JP)
    let tmp_cn = TempDir::new().unwrap();
    std::fs::write(
        tmp_cn.path().join("prologue.ks"),
        "*start\r\n「春风轻柔地吹拂着校园的樱花树。」[p]\r\n「今天也是非常适合散步的好天气。」[p]\r\n",
    )
    .unwrap();
    std::fs::write(tmp_cn.path().join("kDays.dll"), b"stub").unwrap();
    let res_cn =
        scan_game_dir_with_options(tmp_cn.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
    assert!(!res_cn.has_runtime_cn_patch);

    // 3. Probe DLL search order relative to running exe_dir: `<exe_dir>\probes\` before `<exe_dir>\`
    let fake_exe_dir = std::path::Path::new(r"C:\ExampleApp\wordcount");
    let x86_cands = probe_dll_candidates_for_exe_dir(fake_exe_dir, PeArch::X86);
    assert_eq!(
        x86_cands[0],
        fake_exe_dir.join("probes").join("krkr_vfs_probe_x86.dll")
    );
    assert_eq!(x86_cands[1], fake_exe_dir.join("krkr_vfs_probe_x86.dll"));

    let x64_cands = probe_dll_candidates_for_exe_dir(fake_exe_dir, PeArch::X64);
    assert_eq!(
        x64_cands[0],
        fake_exe_dir.join("probes").join("krkr_vfs_probe_x64.dll")
    );
    assert!(x64_cands
        .iter()
        .position(|p| p == &fake_exe_dir.join("probes").join("krkr_vfs_probe_x64.dll"))
        < x64_cands
            .iter()
            .position(|p| p == &fake_exe_dir.join("krkr_vfs_probe_x64.dll")));
}


// ---------------------------------------------------------------------------
// v0.1.2 tests: Debonosu Works (.pak + Lua 5.1 .scb) and Kirikiri multilingual
// ---------------------------------------------------------------------------

mod debonosu_tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use vn_wordcount::engines::debonosu::{
        clean_debonosu_text, extract_scb_dialogue_bytes, read_debonosu_pak_entry_bytes,
        read_debonosu_pak_index,
    };

    fn deflate_raw(data: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn encode_lua_abx(op: u32, a: u32, bx: u32) -> u32 {
        (op & 0x3F) | ((a & 0xFF) << 6) | ((bx & 0x3FFFF) << 14)
    }

    fn encode_lua_abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
        (op & 0x3F) | ((a & 0xFF) << 6) | ((c & 0x1FF) << 14) | ((b & 0x1FF) << 23)
    }

    fn write_lua_str(buf: &mut Vec<u8>, s: &[u8]) {
        let len = (s.len() + 1) as u32;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(s);
        buf.push(0);
    }

    /// Build a minimal valid Lua 5.1 bytecode chunk issuing `(func_name, [arg_bytes...])` calls.
    fn build_lua51_scb(calls: &[(&str, &[&[u8]])]) -> Vec<u8> {
        let mut consts: Vec<Vec<u8>> = Vec::new();
        let mut intern = |bytes: &[u8]| -> u32 {
            if let Some(pos) = consts.iter().position(|c| c.as_slice() == bytes) {
                return pos as u32;
            }
            let idx = consts.len() as u32;
            consts.push(bytes.to_vec());
            idx
        };

        let mut code: Vec<u32> = Vec::new();
        for (fname, args) in calls {
            let fn_idx = intern(fname.as_bytes());
            // OP_GETGLOBAL R(0) := Gbl[K(fn_idx)]
            code.push(encode_lua_abx(5, 0, fn_idx));
            for (i, arg) in args.iter().enumerate() {
                let arg_idx = intern(arg);
                // OP_LOADK R(1+i) := K(arg_idx)
                code.push(encode_lua_abx(1, (1 + i) as u32, arg_idx));
            }
            // OP_CALL R(0), B = args.len() + 1, C = 1 (0 results)
            code.push(encode_lua_abc(28, 0, (args.len() + 1) as u32, 1));
        }
        // OP_RETURN 0, 1
        code.push(encode_lua_abc(30, 0, 1, 0));

        let mut out = Vec::new();
        // Lua 5.1 little-endian 32-bit int/size_t, 4-byte inst, 8-byte double
        out.extend_from_slice(b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x00");
        write_lua_str(&mut out, b"@script.lua");
        out.extend_from_slice(&0u32.to_le_bytes()); // linedefined
        out.extend_from_slice(&0u32.to_le_bytes()); // lastlinedefined
        out.extend_from_slice(&[0u8, 0, 2, 16]); // nups, numparams, is_vararg, maxstack
        out.extend_from_slice(&(code.len() as u32).to_le_bytes());
        for ins in code {
            out.extend_from_slice(&ins.to_le_bytes());
        }
        out.extend_from_slice(&(consts.len() as u32).to_le_bytes());
        for c in consts {
            out.push(4); // LUA_TSTRING
            write_lua_str(&mut out, &c);
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // nprotos
        out.extend_from_slice(&0u32.to_le_bytes()); // nlines
        out.extend_from_slice(&0u32.to_le_bytes()); // nlocs
        out.extend_from_slice(&0u32.to_le_bytes()); // nups_dbg
        out
    }

    /// Build a synthetic Debonosu Works `PAK\0` v6 archive containing files under a single `script/` dir.
    fn build_debonosu_pak(dir_name: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut data_blob = Vec::new();
        let mut idx_raw = Vec::new();

        // Directory entry: attrs = 0x10, unpacked_size = child count
        idx_raw.extend_from_slice(&0u64.to_le_bytes()); // offset
        idx_raw.extend_from_slice(&(files.len() as u64).to_le_bytes()); // child count
        idx_raw.extend_from_slice(&0u64.to_le_bytes()); // packed
        idx_raw.extend_from_slice(&0x10u32.to_le_bytes()); // FILE_ATTRIBUTE_DIRECTORY
        idx_raw.extend_from_slice(&[0u8; 24]); // 3x FILETIME
        idx_raw.extend_from_slice(dir_name.as_bytes());
        idx_raw.push(0);

        for (fname, content) in files {
            let packed = deflate_raw(content);
            let off = data_blob.len() as u64;
            data_blob.extend_from_slice(&packed);

            idx_raw.extend_from_slice(&off.to_le_bytes());
            idx_raw.extend_from_slice(&(content.len() as u64).to_le_bytes());
            idx_raw.extend_from_slice(&(packed.len() as u64).to_le_bytes());
            idx_raw.extend_from_slice(&0x20u32.to_le_bytes()); // FILE_ATTRIBUTE_ARCHIVE
            idx_raw.extend_from_slice(&[0u8; 24]);
            idx_raw.extend_from_slice(fname.as_bytes());
            idx_raw.push(0);
        }

        let idx_packed = deflate_raw(&idx_raw);
        let mut pak = Vec::new();
        pak.extend_from_slice(b"PAK\0");
        pak.extend_from_slice(&0x10u16.to_le_bytes()); // header_size
        pak.extend_from_slice(&6u16.to_le_bytes()); // version 6
        pak.extend_from_slice(&0u64.to_le_bytes()); // info_offset
        pak.extend_from_slice(&0x18u64.to_le_bytes()); // info_hdr_size
        pak.extend_from_slice(&1u32.to_le_bytes()); // root_count
        pak.extend_from_slice(&(idx_raw.len() as u32).to_le_bytes());
        pak.extend_from_slice(&(idx_packed.len() as u64).to_le_bytes());
        pak.extend_from_slice(&idx_packed);
        pak.extend_from_slice(&data_blob);
        pak
    }

    #[test]
    fn test_debonosu_pak_scb_override_and_ignore_backups() {
        // Verify tag stripping
        assert_eq!(
            clean_debonosu_text("設定為[#cccc00]困難[]模式，獲得#0Ｇ！"),
            "設定為困難模式，獲得Ｇ！"
        );
        assert_eq!(
            clean_debonosu_text("火焰[ff6080]魔法[]/發動了！"),
            "火焰魔法 發動了！"
        );

        // Build Big5-encoded game.pak (base) and patch.pak (overriding script/001.scb)
        let enc_big5 = |s: &str| encoding_rs::BIG5.encode(s).0.into_owned();
        let scb_base_001 = build_lua51_scb(&[
            ("name", &[&enc_big5("艾莉絲")]),
            ("_text", &[&enc_big5("這是舊版劇本的對話，應該被覆蓋。")]),
            ("save", &[&enc_big5("序章")]),
        ]);
        let scb_base_002 = build_lua51_scb(&[
            ("name", &[&enc_big5("萊恩")]),
            ("_text", &[&enc_big5("雲朵在[#ffff00]天空[]緩緩飄過。")]),
            ("select", &[&enc_big5("出發冒險"), &enc_big5("留在村莊")]),
        ]);
        let scb_patch_001 = build_lua51_scb(&[
            ("name", &[&enc_big5("艾莉絲")]),
            ("_text", &[&enc_big5("遠古遺跡中迴響著微風的聲音。")]),
            ("Message", &[&enc_big5("獲得了新的稱號！")]),
        ]);

        // Verify low-level SCB extraction excludes `name`/`save`
        let extracted = extract_scb_dialogue_bytes(&scb_patch_001).unwrap();
        assert_eq!(extracted.len(), 2);

        let game_pak = build_debonosu_pak(
            "script",
            &[("001.scb", &scb_base_001), ("002.scb", &scb_base_002)],
        );
        let patch_pak = build_debonosu_pak("script", &[("001.scb", &scb_patch_001)]);

        // Verify low-level PAK parser
        let mut cur = Cursor::new(&game_pak);
        let arc = read_debonosu_pak_index(&mut cur).unwrap();
        assert_eq!(arc.entries.len(), 2);
        let raw_002 = read_debonosu_pak_entry_bytes(&mut cur, arc.data_start, &arc.entries[1]).unwrap();
        assert_eq!(raw_002, scb_base_002);

        // End-to-end scan with backup files & ignored directories present
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("game.pak"), &game_pak).unwrap();
        std::fs::write(tmp.path().join("patch.pak"), &patch_pak).unwrap();
        std::fs::write(tmp.path().join("lua5.1.dll"), b"stub").unwrap();
        // Backup files & patch staging folders that MUST be ignored (no double-counting!)
        std::fs::write(tmp.path().join("game.pak.bak"), &game_pak).unwrap();
        let patch_files_dir = tmp.path().join("patch_files");
        std::fs::create_dir_all(&patch_files_dir).unwrap();
        std::fs::write(patch_files_dir.join("game.pak"), &game_pak).unwrap();
        let cn_backup_dir = tmp.path().join("补丁");
        std::fs::create_dir_all(&cn_backup_dir).unwrap();
        std::fs::write(cn_backup_dir.join("old.pak"), &game_pak).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 10, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "debonosu");
        assert_eq!(res.engine_name, "Debonosu Works");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Chinese);
        assert_eq!(res.files_scanned, 2);
        // 5 lines total: 2 from patch/001.scb + 1 _text + 2 select options from game/002.scb
        assert_eq!(res.line_count, 5);
        // Base 001 line ("這是舊版劇本的對話，應該被覆蓋。") must NOT appear
        assert!(!res.samples.iter().any(|s| s.contains("舊版")));
        assert!(res.samples.iter().any(|s| s.contains("遠古遺跡中迴響著微風的聲音")));
        assert!(res.samples.iter().any(|s| s.contains("雲朵在天空緩緩飄過")));
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("deduplicated 1 superseded")));

        // Verify engine registry reports 31 engines including Debonosu Works, Light.vn, SystemSoft Alpha, Nintendo 3DS, and PS Vita
        let info = vn_wordcount::tool_info();
        assert_eq!(info.supported_engines_count, 31);
        assert!(info.supported_engines.iter().any(|e| e == "Debonosu Works"));
        assert!(info.supported_engines.iter().any(|e| e == "Light.vn"));
        assert!(info.supported_engines.iter().any(|e| e == "SystemSoft Alpha"));
        assert!(info.supported_engines.iter().any(|e| e == "Nintendo 3DS (RomFS)"));
        assert!(info
            .supported_engines
            .iter()
            .any(|e| e == "PS Vita (CRIWARE CPK / Script)"));
    }
}

mod kirikiri_multilang_tests {
    use super::*;

    fn write_psb_int_array(out: &mut Vec<u8>, vals: &[u32]) {
        // Count width = 4 (tag 0x10), elem width = 4 (tag 0x10)
        out.push(0x10);
        out.extend_from_slice(&(vals.len() as u32).to_le_bytes());
        out.push(0x10);
        for &v in vals {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    fn write_psb_list(out: &mut Vec<u8>, items: &[Vec<u8>]) {
        out.push(0x20);
        let mut offs = Vec::with_capacity(items.len());
        let mut blob = Vec::new();
        for item in items {
            offs.push(blob.len() as u32);
            blob.extend_from_slice(item);
        }
        write_psb_int_array(out, &offs);
        out.extend_from_slice(&blob);
    }

    fn write_psb_dict(out: &mut Vec<u8>, pairs: &[(u32, Vec<u8>)]) {
        out.push(0x21);
        let keys: Vec<u32> = pairs.iter().map(|(k, _)| *k).collect();
        let mut offs = Vec::with_capacity(pairs.len());
        let mut blob = Vec::new();
        for (_, val) in pairs {
            offs.push(blob.len() as u32);
            blob.extend_from_slice(val);
        }
        write_psb_int_array(out, &keys);
        write_psb_int_array(out, &offs);
        out.extend_from_slice(&blob);
    }

    fn psb_str_ref(idx: u32) -> Vec<u8> {
        // tag 0x18 = 4-byte string index
        let mut v = vec![0x18];
        v.extend_from_slice(&idx.to_le_bytes());
        v
    }

    /// Build a valid PSB v3 name trie for a small set of ASCII keys.
    fn build_psb_names_blob(keys: &[&str]) -> Vec<u8> {
        // Simple non-overlapping chain trie: node 0 is root; each key allocates fresh child nodes
        // so `cur = base_off[parent] + ch` always recovers `ch = cur - a1[parent]`.
        let mut a1: Vec<u32> = vec![0]; // value_offsets per node
        let mut a2: Vec<u32> = vec![0]; // parent per node
        let mut tails: Vec<u32> = Vec::with_capacity(keys.len());

        for key in keys {
            let mut parent = 0usize;
            for &b in key.as_bytes() {
                let ch = b as u32;
                let next = a2.len() as u32;
                // Ensure a1[parent] is set for this unique branch; root uses separate spacer nodes
                if parent == 0 {
                    // Allocate a unique 1-char intermediate? Wait: root's a1[0] is shared!
                    // Simply set a1[0] = 1, reserve nodes 1..=255 for first-byte lookup!
                    if a2.len() < 256 {
                        a1[0] = 1;
                        a1.resize(256, 0);
                        a2.resize(256, 0);
                    }
                    let node = (1 + ch) as usize;
                    a2[node] = 0;
                    parent = node;
                } else {
                    // Fresh node for each subsequent byte; set a1[parent] = next - ch
                    // (avoiding underflow by padding if next < ch)
                    let mut target = next;
                    if target < ch {
                        let pad = (ch - target) as usize;
                        a1.resize(a1.len() + pad, 0);
                        a2.resize(a2.len() + pad, 0);
                        target = ch;
                    }
                    a1[parent] = target - ch;
                    a1.push(0);
                    a2.push(parent as u32);
                    parent = target as usize;
                }
            }
            // Append null-terminator tail node: cur = a1[parent] + 0 -> wait, use ch=0 at fresh node!
            let tail = a2.len() as u32;
            a1[parent] = tail;
            a1.push(0);
            a2.push(parent as u32);
            tails.push(tail);
        }

        let mut out = Vec::new();
        write_psb_int_array(&mut out, &a1);
        write_psb_int_array(&mut out, &a2);
        write_psb_int_array(&mut out, &tails);
        out
    }

    /// Build a synthetic KirikiriZ PSB v3 `.scn` buffer with `languages: ["jp", "cn"]` and
    /// `scenes[0].texts` where CN slot has TC display (`slot[1]`) and SC backlog (`slot[3]`/`slot[4]`).
    fn build_multilang_psb_scn(rows: &[(&str, &str, &str)]) -> Vec<u8> {
        // Keys (all distinct first letters so root[1+ch] never collides):
        // 0: "languages", 1: "scenes", 2: "texts"
        let names_blob = build_psb_names_blob(&["languages", "scenes", "texts"]);

        let mut strings: Vec<String> = vec!["jp".into(), "cn".into()];
        let mut add_str = |s: &str| -> u32 {
            let idx = strings.len() as u32;
            strings.push(s.to_owned());
            idx
        };

        let mut text_entries: Vec<Vec<u8>> = Vec::new();
        for &(jp, tc_disp, sc_backlog) in rows {
            let jp_idx = add_str(jp);
            let tc_idx = add_str(tc_disp);
            let sc_idx = add_str(sc_backlog);

            let mut jp_slot = Vec::new();
            write_psb_list(&mut jp_slot, &[vec![0x01], psb_str_ref(jp_idx), vec![0x04]]);

            let mut cn_slot = Vec::new();
            write_psb_list(
                &mut cn_slot,
                &[
                    vec![0x01],
                    psb_str_ref(tc_idx),
                    vec![0x04],
                    psb_str_ref(sc_idx),
                    psb_str_ref(sc_idx),
                ],
            );

            let mut lang_slots = Vec::new();
            write_psb_list(&mut lang_slots, &[jp_slot, cn_slot]);

            let mut tx = Vec::new();
            write_psb_list(&mut tx, &[vec![0x01], lang_slots]);
            text_entries.push(tx);
        }

        let mut texts_list = Vec::new();
        write_psb_list(&mut texts_list, &text_entries);
        let mut scene_dict = Vec::new();
        write_psb_dict(&mut scene_dict, &[(2, texts_list)]);
        let mut scenes_list = Vec::new();
        write_psb_list(&mut scenes_list, &[scene_dict]);
        let mut langs_list = Vec::new();
        write_psb_list(&mut langs_list, &[psb_str_ref(0), psb_str_ref(1)]);

        let mut root_dict = Vec::new();
        write_psb_dict(&mut root_dict, &[(0, langs_list), (1, scenes_list)]);

        let mut str_offs = Vec::new();
        let mut str_data = Vec::new();
        for s in &strings {
            str_offs.push(str_data.len() as u32);
            str_data.extend_from_slice(s.as_bytes());
            str_data.push(0);
        }
        let mut str_offs_blob = Vec::new();
        write_psb_int_array(&mut str_offs_blob, &str_offs);

        let off_names = 40u32;
        let off_strings = off_names + names_blob.len() as u32;
        let off_strings_data = off_strings + str_offs_blob.len() as u32;
        let off_entries = off_strings_data + str_data.len() as u32;

        let mut psb = Vec::new();
        psb.extend_from_slice(b"PSB\0");
        psb.extend_from_slice(&3u16.to_le_bytes()); // version 3
        psb.extend_from_slice(&0u16.to_le_bytes()); // encrypt 0
        psb.extend_from_slice(&0u32.to_le_bytes()); // off_encrypt
        psb.extend_from_slice(&off_names.to_le_bytes());
        psb.extend_from_slice(&off_strings.to_le_bytes());
        psb.extend_from_slice(&off_strings_data.to_le_bytes());
        psb.extend_from_slice(&0u32.to_le_bytes()); // off_chunk_offsets
        psb.extend_from_slice(&0u32.to_le_bytes()); // off_chunk_lengths
        psb.extend_from_slice(&0u32.to_le_bytes()); // off_chunk_data
        psb.extend_from_slice(&off_entries.to_le_bytes());
        psb.extend_from_slice(&names_blob);
        psb.extend_from_slice(&str_offs_blob);
        psb.extend_from_slice(&str_data);
        psb.extend_from_slice(&root_dict);
        psb
    }

    fn build_xp3(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut xp3 = Vec::new();
        xp3.extend_from_slice(b"XP3\r\n \n\x1a\x8bg\x01");
        let idx_off_pos = xp3.len();
        xp3.extend_from_slice(&0u64.to_le_bytes());

        let mut raw_index = Vec::new();
        for (name, payload) in entries {
            let seg_off = xp3.len() as u64;
            xp3.extend_from_slice(payload);

            let u16_name: Vec<u16> = name.encode_utf16().collect();
            let mut info = Vec::new();
            info.extend_from_slice(&0u32.to_le_bytes()); // unencrypted
            info.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            info.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            info.extend_from_slice(&(u16_name.len() as u16).to_le_bytes());
            for u in u16_name {
                info.extend_from_slice(&u.to_le_bytes());
            }

            let mut segm = Vec::new();
            segm.extend_from_slice(&0u32.to_le_bytes()); // uncompressed
            segm.extend_from_slice(&seg_off.to_le_bytes());
            segm.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            segm.extend_from_slice(&(payload.len() as u64).to_le_bytes());

            let mut file_body = Vec::new();
            file_body.extend_from_slice(b"info");
            file_body.extend_from_slice(&(info.len() as u64).to_le_bytes());
            file_body.extend_from_slice(&info);
            file_body.extend_from_slice(b"segm");
            file_body.extend_from_slice(&(segm.len() as u64).to_le_bytes());
            file_body.extend_from_slice(&segm);

            raw_index.extend_from_slice(b"File");
            raw_index.extend_from_slice(&(file_body.len() as u64).to_le_bytes());
            raw_index.extend_from_slice(&file_body);
        }

        let idx_off = xp3.len() as u64;
        xp3[idx_off_pos..idx_off_pos + 8].copy_from_slice(&idx_off.to_le_bytes());
        xp3.push(0); // uncompressed index
        xp3.extend_from_slice(&(raw_index.len() as u64).to_le_bytes());
        xp3.extend_from_slice(&raw_index);
        xp3
    }

    #[test]
    fn test_kirikiri_psb_tree_no_backlog_sc_tc_doubling() {
        // Reproduces KirikiriZ PSB with `languages: ["jp", "cn"]` where display slot[1] is TC
        // and backlog slot[3]/slot[4] retains untouched SC text: SC backlog must NOT double-count!
        let psb = build_multilang_psb_scn(&[
            (
                "「おはよう、今日もとてもいい天気だね。」",
                "「早安，今天也是非常棒的天氣呢，我們一起出門去聽音樂吧。」",
                "「早安，今天也是非常棒的天气呢，我们一起出门去听音乐吧。」",
            ),
            (
                "「そうだね、公園の桜が満開になっているよ。」",
                "「沒錯，公園裡的櫻花已經全部開花了，真的讓人感覺很開心。」",
                "「没错，公园里的樱花已经全部开花了，真的让人感觉很开心。」",
            ),
            (
                "「それでは早く準備をして出発しよう。」",
                "「那麼我們趕快準備好行李出發吧，時間已經不早了。」",
                "「那么我们赶快准备好行李出发吧，时间已经不早了。」",
            ),
        ]);

        let tmp = TempDir::new().unwrap();
        let xp3 = build_xp3(&[("01.txt.scn", &psb)]);
        std::fs::write(tmp.path().join("patch.xp3"), &xp3).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "kirikiri");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);

        // JP: 16 + 18 + 16 = 50 chars; TC: 23 + 25 + 21 = 69 chars (NOT 138 from TC + SC!)
        assert_eq!(res.total_chars_no_punct, 50);
        assert_eq!(res.jp_chars_no_punct, 50);
        assert_eq!(res.cn_chars_no_punct, 69);
        assert_eq!(res.line_count, 3);
        assert!(res.notes.iter().any(|n| n.starts_with("jp (primary): 50 chars")));
        assert!(res.notes.iter().any(|n| n.starts_with("zh_tw: 69 chars")));
    }

    #[test]
    fn test_kirikiri_multilang_ks_subtrees_and_patch_override_dedup() {
        let base_xp3 = build_xp3(&[
            (
                "scenario/jp/01.ks",
                "「雪が静かに降っているね。」[p]\n".as_bytes(),
            ),
            (
                "scenario/sc/01.ks",
                "「这是旧的简体中文脚本。」[p]\n".as_bytes(),
            ),
            (
                "scenario/tc/01.ks",
                "「窗外正在安靜地下著雪呢。」[p]\n".as_bytes(),
            ),
            (
                "scenario/en/01.ks",
                "\"Snow is falling quietly outside.\"[p]\n".as_bytes(),
            ),
        ]);
        // patch.xp3 overrides ONLY `sc/01.ks`, leaving jp/tc/en intact
        let patch_xp3 = build_xp3(&[(
            "scenario/sc/01.ks",
            "「外面正在安静地下着雪。」[p]\n".as_bytes(),
        )]);

        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("data.xp3"), &base_xp3).unwrap();
        std::fs::write(tmp.path().join("patch.xp3"), &patch_xp3).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "kirikiri");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);
        assert_eq!(res.files_scanned, 4);

        // Primary = JP ("雪が静かに降っているね" = 11 chars)
        assert_eq!(res.total_chars_no_punct, 11);
        assert_eq!(res.jp_chars_no_punct, 11);
        // CN schema bucket holds ONLY one Chinese variant (zh_cn = "外面正在安静地下着雪" = 10 chars),
        // NEVER SC + TC summed (10 + 11 = 21)!
        assert_eq!(res.cn_chars_no_punct, 10);

        // Structured notes expose all 4 languages separately for Hygger Presence's language picker
        assert!(res.notes.iter().any(|n| n.starts_with("jp (primary): 11 chars")));
        assert!(res.notes.iter().any(|n| n.starts_with("zh_cn: 10 chars")));
        assert!(res.notes.iter().any(|n| n.starts_with("zh_tw: 11 chars")));
        assert!(res.notes.iter().any(|n| n.starts_with("en: 27 chars")));
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("deduplicated 1 superseded")));
    }
}

mod v013_engine_tests {
    use super::*;
    use flate2::write::GzEncoder;
    use vn_wordcount::engines::lightvn::{clean_lightvn_text, decrypt_mcdat};
    use vn_wordcount::engines::nintendo3ds::{clean_3ds_dialogue_line, extract_sscr_dialogue_lines};
    use vn_wordcount::engines::systemsoft::extract_sd_dialogue_lines;
    use vn_wordcount::engines::unity::parse_unity_pck_entries;

    fn build_unity_pck(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let cnt = entries.len() as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&1u32.to_le_bytes()); // ver = 1
        out.extend_from_slice(&cnt.to_le_bytes());
        out.resize(0x20, 0);

        let encoded_names: Vec<Vec<u8>> = entries
            .iter()
            .map(|(n, _)| {
                n.encode_utf16()
                    .flat_map(|u| u.to_le_bytes())
                    .collect::<Vec<u8>>()
            })
            .collect();
        for nm in &encoded_names {
            out.extend_from_slice(&(nm.len() as u32).to_le_bytes());
        }
        for nm in &encoded_names {
            out.extend_from_slice(nm);
        }
        let tbl_pos = out.len();
        out.resize(tbl_pos + entries.len() * 16, 0);
        for (i, (_, payload)) in entries.iter().enumerate() {
            let off = out.len() as u64;
            let sz = payload.len() as u64;
            out.extend_from_slice(payload);
            out[tbl_pos + i * 16..tbl_pos + i * 16 + 8].copy_from_slice(&off.to_le_bytes());
            out[tbl_pos + i * 16 + 8..tbl_pos + i * 16 + 16].copy_from_slice(&sz.to_le_bytes());
        }
        out
    }

    #[test]
    fn test_unity_multilingual_pck_bytes_and_encrypted_detection() {
        // 1. Plaintext multilingual .pck.bytes with <r=...> ruby tag stripping
        let ja_tsv = "id\ttext\n1\t「朝の<r=ひかり>光</r>が部屋に差し込む。」\n2\t「さあ、出発しよう！」\n";
        let cn_tsv = "id\ttext\n1\t「清晨的阳光照进房间。」\n2\t「走吧，我们出发！」\n";
        let pck = build_unity_pck(&[
            ("Scenario-ja-0101.tsv", ja_tsv.as_bytes()),
            ("Scenario-zh-CN-0101.tsv", cn_tsv.as_bytes()),
        ]);
        let parsed = parse_unity_pck_entries(&pck).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "Scenario-ja-0101.tsv");

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("Sample_Data");
        let sa = data_dir.join("StreamingAssets");
        std::fs::create_dir_all(&sa).unwrap();
        std::fs::write(data_dir.join("globalgamemanagers"), b"stub").unwrap();
        std::fs::write(sa.join("Database.pck.bytes"), &pck).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "unity");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);
        assert!(res.jp_chars_no_punct > 0);
        assert!(res.cn_chars_no_punct > 0);
        assert!(res.samples.iter().any(|s| s.contains("朝の光が部屋に差し込む")));
        assert!(res.notes.iter().any(|n| n.starts_with("Unity ja (primary):")));
        assert!(res.notes.iter().any(|n| n.starts_with("Unity zh_cn:")));

        // 2. AES-CBC encrypted (16-byte aligned non-UTF-8) Database.pck.bytes reports EncryptedUnsupported
        let tmp_enc = TempDir::new().unwrap();
        let data_enc = tmp_enc.path().join("Enc_Data");
        let sa_enc = data_enc.join("StreamingAssets");
        std::fs::create_dir_all(&sa_enc).unwrap();
        std::fs::write(data_enc.join("globalgamemanagers"), b"stub").unwrap();
        let cipher = [0xFFu8, 0x80, 0xFE, 0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD];
        let enc_pck = build_unity_pck(&[
            ("Scenario-ja-0101.tsv", &cipher),
            ("Scenario-zh-CN-0101.tsv", &cipher),
        ]);
        std::fs::write(sa_enc.join("Database.pck.bytes"), &enc_pck).unwrap();

        let res_enc =
            scan_game_dir_with_options(tmp_enc.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res_enc.engine_id, "unity");
        assert_eq!(res_enc.status, ScanStatus::EncryptedUnsupported);
        assert_eq!(res_enc.files_encrypted_skipped, 2);
        assert!(res_enc.notes.iter().any(|n| n.contains("ja=1, zh_cn=1")));
    }

    #[test]
    fn test_lightvn_mcdat_xor_csv_and_inline_scripts() {
        // Round-trip XOR across small (<100), overlapping (104), and large (>250) buffers
        for len in [10usize, 59, 104, 300] {
            let plain: Vec<u8> = (0..len).map(|i| b'A' + (i % 26) as u8).collect();
            let enc = decrypt_mcdat(&plain);
            assert_ne!(enc, plain);
            assert_eq!(decrypt_mcdat(&enc), plain);
        }

        // Ruby tag stripping + literal escaped angle brackets
        assert_eq!(
            clean_lightvn_text("「森の<ruby あさつゆ>朝露</>に濡れた<光\\>」\\n次の行。"),
            "「森の朝露に濡れた<光>」 次の行。"
        );

        // Build synthetic packed Light.vn game with Data/_/*.mcdat
        let tmp = TempDir::new().unwrap();
        let mcdat_dir = tmp.path().join("Data").join("_");
        std::fs::create_dir_all(&mcdat_dir).unwrap();

        let main_csv = "\
jpn,chn,kor\r\n\
「<ruby はくぼ>薄暮</>の光が窓辺を照らす。」,「薄暮的光辉照亮窗边。」,「어스름 빛이 창가를 비춘다.」\r\n\
「一緒に先へ進もう。」,「我们一起继续前进吧。」,「함께 앞으로 나아가자.」\r\n";
        let dup_csv = main_csv;
        let test_csv = "\
jpn,chn,kor\r\n\
「CSV1行めの、試験の文章です」\\nこれは試験用文字列です。,,\r\n\
「CSV2行めの、試験の文章です」\\nこれは試験用文字列です。,,\r\n";
        let name_csv = "num,jpn,chn,kor\r\n0,Alice,爱丽丝,앨리스\r\n";

        std::fs::write(mcdat_dir.join("10.mcdat"), decrypt_mcdat(main_csv.as_bytes())).unwrap();
        std::fs::write(mcdat_dir.join("11.mcdat"), decrypt_mcdat(dup_csv.as_bytes())).unwrap();
        std::fs::write(mcdat_dir.join("12.mcdat"), decrypt_mcdat(test_csv.as_bytes())).unwrap();
        std::fs::write(mcdat_dir.join("13.mcdat"), decrypt_mcdat(name_csv.as_bytes())).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "lightvn");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);
        assert_eq!(res.files_scanned, 1); // deduped 11.mcdat, skipped test 12.mcdat & num 13.mcdat
        assert_eq!(res.line_count, 2);
        assert!(res.samples[0].contains("薄暮の光が窓辺を照らす"));
        assert!(res.jp_chars_no_punct > 0);
        assert!(res.cn_chars_no_punct > 0);
        assert!(res.notes.iter().any(|n| n.starts_with("Light.vn ja (primary):")));
        assert!(res.notes.iter().any(|n| n.starts_with("Light.vn zh_cn:")));
        assert!(res.notes.iter().any(|n| n.starts_with("Light.vn ko:")));
    }

    #[test]
    fn test_systemsoft_sd_parser_and_backup_exclusion() {
        let mut sd = vec![0x02, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
        let push_msg = |buf: &mut Vec<u8>, fid: u16, lno: u16, id: u32, spk: &str, lines: &[&str]| {
            buf.push(0x0F);
            buf.extend_from_slice(&fid.to_le_bytes());
            buf.extend_from_slice(&lno.to_le_bytes());
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(&id.to_le_bytes());
            let (spk_b, _, _) = encoding_rs::SHIFT_JIS.encode(spk);
            buf.extend_from_slice(&spk_b);
            buf.push(0);
            buf.push(lines.len() as u8);
            for ln in lines {
                let (ln_b, _, _) = encoding_rs::SHIFT_JIS.encode(ln);
                buf.extend_from_slice(&ln_b);
                buf.push(0);
            }
        };

        push_msg(
            &mut sd,
            1,
            10,
            1,
            "信長",
            &["「天下布武の道はここから始ま", "るのだ！」　　"],
        );
        push_msg(&mut sd, 1, 20, 2, "", &["夜風が城下町を静かに吹き抜けた。"]);

        let direct = extract_sd_dialogue_lines(&sd, 64);
        assert_eq!(direct.len(), 2);
        assert_eq!(direct[0], "「天下布武の道はここから始まるのだ！」");
        assert_eq!(direct[1], "夜風が城下町を静かに吹き抜けた。");

        let tmp = TempDir::new().unwrap();
        let main_dir = tmp.path().join("main");
        let patch_backup_dir = tmp.path().join("中文补丁").join("main");
        std::fs::create_dir_all(&main_dir).unwrap();
        std::fs::create_dir_all(&patch_backup_dir).unwrap();
        std::fs::write(main_dir.join("main.sd"), &sd).unwrap();
        std::fs::write(main_dir.join("main.sfn"), vec![0u8; 64 * 4]).unwrap();
        // Backup patch copy must NOT be double-counted
        std::fs::write(patch_backup_dir.join("main.sd"), &sd).unwrap();
        std::fs::write(patch_backup_dir.join("main.sfn"), vec![0u8; 64 * 4]).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "systemsoft");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Japanese);
        assert_eq!(res.files_scanned, 1);
        assert_eq!(res.line_count, 2);
    }

    fn build_synthetic_3ds_rom(no_crypto: bool, map_payload: &[u8]) -> Vec<u8> {
        let mut rom = vec![0u8; 0x8000];
        // NCSD header at 0x000
        rom[0x100..0x104].copy_from_slice(b"NCSD");
        // Partition 0 at offset 0x2000 (unit 0x10), size 0x6000 (unit 0x30)
        rom[0x120..0x124].copy_from_slice(&0x10u32.to_le_bytes());
        rom[0x124..0x128].copy_from_slice(&0x30u32.to_le_bytes());

        // NCCH header at 0x2000
        let p0 = 0x2000usize;
        rom[p0 + 0x100..p0 + 0x104].copy_from_slice(b"NCCH");
        rom[p0 + 0x150..p0 + 0x15A].copy_from_slice(b"CTR-P-TEST");
        if no_crypto {
            rom[p0 + 0x18F] = 0x04;
        }
        // RomFS at relative offset 0x1000 (unit 0x08), size 0x5000 (unit 0x28)
        rom[p0 + 0x1B0..p0 + 0x1B4].copy_from_slice(&0x08u32.to_le_bytes());
        rom[p0 + 0x1B4..p0 + 0x1B8].copy_from_slice(&0x28u32.to_le_bytes());

        // IVFC header at 0x3000
        let romfs = p0 + 0x1000;
        rom[romfs..romfs + 4].copy_from_slice(b"IVFC");
        rom[romfs + 8..romfs + 12].copy_from_slice(&0x20u32.to_le_bytes());
        rom[romfs + 0x4C..romfs + 0x50].copy_from_slice(&12u32.to_le_bytes()); // blk 4096

        // RomFS Level 3 header at romfs + 0x1000 = 0x4000
        let l3 = romfs + 0x1000;
        // Directory metadata: root ("") -> child_dir at 0x18 ("map") -> child_file at 0 ("map_01.bin")
        let mut dm = Vec::new();
        // Root dir entry (24 bytes)
        dm.extend_from_slice(&0u32.to_le_bytes()); // parent
        dm.extend_from_slice(&u32::MAX.to_le_bytes()); // sibling
        dm.extend_from_slice(&24u32.to_le_bytes()); // child_dir = 24
        dm.extend_from_slice(&u32::MAX.to_le_bytes()); // child_file
        dm.extend_from_slice(&u32::MAX.to_le_bytes()); // hash next
        dm.extend_from_slice(&0u32.to_le_bytes()); // name len = 0
        // "map" dir entry at offset 24
        let map_u16: Vec<u8> = "map".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        dm.extend_from_slice(&0u32.to_le_bytes()); // parent
        dm.extend_from_slice(&u32::MAX.to_le_bytes()); // sibling
        dm.extend_from_slice(&u32::MAX.to_le_bytes()); // child_dir
        dm.extend_from_slice(&0u32.to_le_bytes()); // child_file = 0
        dm.extend_from_slice(&u32::MAX.to_le_bytes()); // hash next
        dm.extend_from_slice(&(map_u16.len() as u32).to_le_bytes());
        dm.extend_from_slice(&map_u16);
        while dm.len() % 4 != 0 {
            dm.push(0);
        }

        // File metadata: "map_01.bin" at data offset 0
        let mut fm = Vec::new();
        let fname_u16: Vec<u8> = "map_01.bin"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        fm.extend_from_slice(&24u32.to_le_bytes()); // parent dir
        fm.extend_from_slice(&u32::MAX.to_le_bytes()); // sibling
        fm.extend_from_slice(&0u64.to_le_bytes()); // data offset = 0
        fm.extend_from_slice(&(map_payload.len() as u64).to_le_bytes()); // data size
        fm.extend_from_slice(&u32::MAX.to_le_bytes()); // hash next
        fm.extend_from_slice(&(fname_u16.len() as u32).to_le_bytes());
        fm.extend_from_slice(&fname_u16);

        let dm_off = 0x40u32;
        let fm_off = 0x100u32;
        let data_off = 0x200u32;

        rom[l3..l3 + 4].copy_from_slice(&0x28u32.to_le_bytes());
        rom[l3 + 12..l3 + 16].copy_from_slice(&dm_off.to_le_bytes());
        rom[l3 + 16..l3 + 20].copy_from_slice(&(dm.len() as u32).to_le_bytes());
        rom[l3 + 28..l3 + 32].copy_from_slice(&fm_off.to_le_bytes());
        rom[l3 + 32..l3 + 36].copy_from_slice(&(fm.len() as u32).to_le_bytes());
        rom[l3 + 36..l3 + 40].copy_from_slice(&data_off.to_le_bytes());

        rom[l3 + dm_off as usize..l3 + dm_off as usize + dm.len()].copy_from_slice(&dm);
        rom[l3 + fm_off as usize..l3 + fm_off as usize + fm.len()].copy_from_slice(&fm);
        let payload_start = l3 + data_off as usize;
        if payload_start + map_payload.len() > rom.len() {
            rom.resize(payload_start + map_payload.len(), 0);
        }
        rom[payload_start..payload_start + map_payload.len()].copy_from_slice(map_payload);
        rom
    }

    #[test]
    fn test_nintendo3ds_decrypted_sscr_and_encrypted_rom() {
        assert_eq!(
            clean_3ds_dialogue_line("無事に階段を見つけた<player/>。\n戻ろう。"),
            "無事に階段を見つけた。 戻ろう。"
        );
        assert!(clean_3ds_dialogue_line("**** デバッグ ****").is_empty());
        assert!(clean_3ds_dialogue_line("凍結レベル： %d").is_empty());

        // Build synthetic SSCR binary script and gzip-compress it
        let mut sscr = vec![0u8; 0x30];
        sscr[0..4].copy_from_slice(b"SSCR");
        let str_off = sscr.len() as u32;
        sscr.extend_from_slice("無事に次の階層を見つけた<player/>。\0".as_bytes());
        sscr.extend_from_slice("「さあ、街へ戻って報告しよう！」\0".as_bytes());
        sscr.extend_from_slice("**** カーソル位置 ****\0".as_bytes());
        let str_end = sscr.len() as u32;
        sscr[0x18..0x1C].copy_from_slice(&str_off.to_le_bytes());
        sscr[0x20..0x24].copy_from_slice(&str_end.to_le_bytes());

        assert_eq!(extract_sscr_dialogue_lines(&sscr).unwrap().len(), 2);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&sscr).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let rom_bytes = build_synthetic_3ds_rom(true, &gz_bytes);
        let tmp = TempDir::new().unwrap();
        let rom_path = tmp.path().join("sample_game.3ds");
        std::fs::write(&rom_path, &rom_bytes).unwrap();

        // Scan by folder AND directly by ROM path
        let res_dir =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res_dir.engine_id, "nintendo3ds");
        assert_eq!(res_dir.status, ScanStatus::Supported);
        assert_eq!(res_dir.detected_language, DetectedLanguage::Japanese);
        assert_eq!(res_dir.line_count, 2);

        let res_file =
            scan_game_dir_with_options(&rom_path, &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res_file.engine_id, "nintendo3ds");
        assert_eq!(res_file.total_chars_no_punct, res_dir.total_chars_no_punct);

        // Encrypted ROM (NoCrypto = false) cleanly reports EncryptedUnsupported
        let tmp_enc = TempDir::new().unwrap();
        let enc_rom = build_synthetic_3ds_rom(false, &gz_bytes);
        std::fs::write(tmp_enc.path().join("encrypted.3ds"), &enc_rom).unwrap();
        let res_enc =
            scan_game_dir_with_options(tmp_enc.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res_enc.engine_id, "nintendo3ds");
        assert_eq!(res_enc.status, ScanStatus::EncryptedUnsupported);
    }
}

mod psvita_tests {
    use super::*;
    use vn_wordcount::engines::psvita::{
        clean_vita_scenario_text, extract_cat_subfiles, is_font_remapped_sjis_cat,
        parse_bracket_scenario_lines, parse_param_sfo, read_cpk_entry_bytes, read_cpk_toc,
    };
    use vn_wordcount::engines::unity::{
        extract_text_assets_from_psarc_reader, extract_unity_sheet_json_dialogue,
    };

    fn build_synthetic_sfo(title_id: &str, app_ver: &str) -> Vec<u8> {
        let mut keys = Vec::new();
        let k0_off = keys.len() as u16;
        keys.extend_from_slice(b"APP_VER\0");
        let k1_off = keys.len() as u16;
        keys.extend_from_slice(b"ATTRIBUTE\0");
        let k2_off = keys.len() as u16;
        keys.extend_from_slice(b"TITLE_ID\0");
        while keys.len() % 4 != 0 {
            keys.push(0);
        }

        let mut data = Vec::new();
        let d0_off = data.len() as u32;
        let mut v0 = app_ver.as_bytes().to_vec();
        v0.push(0);
        let v0_len = v0.len() as u32;
        while v0.len() % 4 != 0 {
            v0.push(0);
        }
        data.extend_from_slice(&v0);

        let d1_off = data.len() as u32;
        data.extend_from_slice(&42u32.to_le_bytes());

        let d2_off = data.len() as u32;
        let mut v2 = title_id.as_bytes().to_vec();
        v2.push(0);
        let v2_len = v2.len() as u32;
        while v2.len() % 4 != 0 {
            v2.push(0);
        }
        data.extend_from_slice(&v2);

        let key_table_off = (20 + 3 * 16) as u32;
        let data_table_off = key_table_off + keys.len() as u32;
        let mut out = Vec::new();
        out.extend_from_slice(b"\x00PSF");
        out.extend_from_slice(&0x0000_0101u32.to_le_bytes());
        out.extend_from_slice(&key_table_off.to_le_bytes());
        out.extend_from_slice(&data_table_off.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes());

        // Entry 0: APP_VER
        out.extend_from_slice(&k0_off.to_le_bytes());
        out.extend_from_slice(&0x0204u16.to_le_bytes());
        out.extend_from_slice(&v0_len.to_le_bytes());
        out.extend_from_slice(&(v0.len() as u32).to_le_bytes());
        out.extend_from_slice(&d0_off.to_le_bytes());
        // Entry 1: ATTRIBUTE
        out.extend_from_slice(&k1_off.to_le_bytes());
        out.extend_from_slice(&0x0404u16.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&d1_off.to_le_bytes());
        // Entry 2: TITLE_ID
        out.extend_from_slice(&k2_off.to_le_bytes());
        out.extend_from_slice(&0x0204u16.to_le_bytes());
        out.extend_from_slice(&v2_len.to_le_bytes());
        out.extend_from_slice(&(v2.len() as u32).to_le_bytes());
        out.extend_from_slice(&d2_off.to_le_bytes());

        out.extend_from_slice(&keys);
        out.extend_from_slice(&data);
        out
    }

    fn build_synthetic_cat(subfiles: &[&[u8]]) -> Vec<u8> {
        let count = subfiles.len();
        let off_tbl = 0x10usize;
        let header_tables_len = off_tbl + (count + 1) * 4 + count * 4;
        let data_start = (header_tables_len + 15) & !15;

        let mut offsets = vec![0u32];
        let mut sizes = Vec::with_capacity(count);
        let mut body = Vec::new();
        let mut cur = data_start;
        for &sub in subfiles {
            offsets.push(cur as u32);
            sizes.push(sub.len() as u32);
            body.extend_from_slice(sub);
            while (data_start + body.len()) % 16 != 0 {
                body.push(0);
            }
            cur = data_start + body.len();
        }

        let mut inner = Vec::new();
        inner.extend_from_slice(&1u32.to_le_bytes());
        inner.extend_from_slice(&(count as u32).to_le_bytes());
        inner.extend_from_slice(&5u32.to_le_bytes());
        inner.extend_from_slice(&(off_tbl as u32).to_le_bytes());
        for o in offsets {
            inner.extend_from_slice(&o.to_le_bytes());
        }
        for s in sizes {
            inner.extend_from_slice(&s.to_le_bytes());
        }
        inner.resize(data_start, 0);
        inner.extend_from_slice(&body);

        let mut out = Vec::new();
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0x20u32.to_le_bytes());
        out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(&(count as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&inner);
        out
    }

    fn build_utf_table(cols: &[(&str, u8)], rows: &[Vec<Vec<u8>>], strings: &[u8]) -> Vec<u8> {
        let mut str_buf = b"<NULL>\0".to_vec();
        let mut col_name_offs = Vec::new();
        for &(name, _) in cols {
            col_name_offs.push(str_buf.len() as u32);
            str_buf.extend_from_slice(name.as_bytes());
            str_buf.push(0);
        }
        let extra_str_base = str_buf.len() as u32;
        let _ = extra_str_base;
        str_buf.extend_from_slice(strings);

        let mut schema = Vec::new();
        for (i, &(_, ctype)) in cols.iter().enumerate() {
            schema.push(0x50 | ctype); // per-row value
            schema.extend_from_slice(&col_name_offs[i].to_be_bytes());
        }

        let row_len: usize = rows
            .first()
            .map(|r| r.iter().map(|v| v.len()).sum())
            .unwrap_or(0);
        let rows_off = (24 + schema.len()) as u32;
        let mut rows_buf = Vec::new();
        for r in rows {
            for cell in r {
                rows_buf.extend_from_slice(cell);
            }
        }
        let strings_off = rows_off + rows_buf.len() as u32;
        let data_off = strings_off + str_buf.len() as u32;

        let mut payload = Vec::new();
        payload.extend_from_slice(&rows_off.to_be_bytes());
        payload.extend_from_slice(&strings_off.to_be_bytes());
        payload.extend_from_slice(&data_off.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes()); // table_name_off = "<NULL>"
        payload.extend_from_slice(&(cols.len() as u16).to_be_bytes());
        payload.extend_from_slice(&(row_len as u16).to_be_bytes());
        payload.extend_from_slice(&(rows.len() as u32).to_be_bytes());
        payload.extend_from_slice(&schema);
        payload.extend_from_slice(&rows_buf);
        payload.extend_from_slice(&str_buf);

        let mut out = Vec::new();
        out.extend_from_slice(b"@UTF");
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        out
    }

    fn cri_xor_obfuscate(buf: &mut [u8]) {
        let mut m: u32 = 0x655f;
        for b in buf.iter_mut() {
            *b ^= (m & 0xFF) as u8;
            m = (m.wrapping_mul(0x4115)) & 0xFFFF;
        }
    }

    fn build_synthetic_cpk(entries: &[(&str, &str, &[u8])], obfuscate_utf: bool) -> Vec<u8> {
        let toc_offset: u64 = 0x200;
        let content_offset: u64 = 0x800;

        // Build TOC string pool & rows
        // Columns: DirName (10), FileName (10), FileSize (4), ExtractSize (4), FileOffset (6)
        let toc_cols = [
            ("DirName", 10u8),
            ("FileName", 10u8),
            ("FileSize", 4u8),
            ("ExtractSize", 4u8),
            ("FileOffset", 6u8),
        ];
        // Compute base offset of user strings inside build_utf_table's str_buf
        let mut prefix_len = b"<NULL>\0".len();
        for &(name, _) in &toc_cols {
            prefix_len += name.len() + 1;
        }

        let mut user_strings = Vec::new();
        let mut toc_rows = Vec::new();
        let mut file_blobs = Vec::new();
        let mut cur_rel_off: u64 = content_offset - toc_offset;

        for &(dir, name, data) in entries {
            let dir_off = (prefix_len + user_strings.len()) as u32;
            user_strings.extend_from_slice(dir.as_bytes());
            user_strings.push(0);
            let name_off = (prefix_len + user_strings.len()) as u32;
            user_strings.extend_from_slice(name.as_bytes());
            user_strings.push(0);

            toc_rows.push(vec![
                dir_off.to_be_bytes().to_vec(),
                name_off.to_be_bytes().to_vec(),
                (data.len() as u32).to_be_bytes().to_vec(),
                (data.len() as u32).to_be_bytes().to_vec(),
                cur_rel_off.to_be_bytes().to_vec(),
            ]);
            file_blobs.push((toc_offset + cur_rel_off, data));
            cur_rel_off += ((data.len() as u64) + 15) & !15;
        }

        let mut toc_utf = build_utf_table(&toc_cols, &toc_rows, &user_strings);
        if obfuscate_utf {
            cri_xor_obfuscate(&mut toc_utf);
        }

        let hdr_cols = [("TocOffset", 6u8), ("ContentOffset", 6u8)];
        let hdr_rows = vec![vec![
            toc_offset.to_be_bytes().to_vec(),
            content_offset.to_be_bytes().to_vec(),
        ]];
        let mut hdr_utf = build_utf_table(&hdr_cols, &hdr_rows, &[]);
        if obfuscate_utf {
            cri_xor_obfuscate(&mut hdr_utf);
        }

        let total_len = file_blobs
            .last()
            .map(|(off, d)| (*off as usize) + d.len() + 16)
            .unwrap_or(content_offset as usize);
        let mut cpk = vec![0u8; total_len];
        cpk[0..4].copy_from_slice(b"CPK ");
        cpk[4..8].copy_from_slice(&0xFFu32.to_le_bytes());
        cpk[8..16].copy_from_slice(&(hdr_utf.len() as u64).to_le_bytes());
        cpk[16..16 + hdr_utf.len()].copy_from_slice(&hdr_utf);

        let t = toc_offset as usize;
        cpk[t..t + 4].copy_from_slice(b"TOC ");
        cpk[t + 4..t + 8].copy_from_slice(&0xFFu32.to_le_bytes());
        cpk[t + 8..t + 16].copy_from_slice(&(toc_utf.len() as u64).to_le_bytes());
        cpk[t + 16..t + 16 + toc_utf.len()].copy_from_slice(&toc_utf);

        for (off, data) in file_blobs {
            let o = off as usize;
            cpk[o..o + data.len()].copy_from_slice(data);
        }
        cpk
    }

    fn build_synthetic_serialized_file_v15(text_assets: &[(&str, &str)]) -> Vec<u8> {
        let mut obj_payloads = Vec::new();
        let mut obj_ranges = Vec::new();
        for &(name, script) in text_assets {
            let start = obj_payloads.len() as u32;
            obj_payloads.extend_from_slice(&(name.len() as u32).to_le_bytes());
            obj_payloads.extend_from_slice(name.as_bytes());
            while obj_payloads.len() % 4 != 0 {
                obj_payloads.push(0);
            }
            obj_payloads.extend_from_slice(&(script.len() as u32).to_le_bytes());
            obj_payloads.extend_from_slice(script.as_bytes());
            while obj_payloads.len() % 4 != 0 {
                obj_payloads.push(0);
            }
            let sz = (obj_payloads.len() as u32) - start;
            obj_ranges.push((start, sz));
        }

        let mut meta = Vec::new();
        meta.extend_from_slice(b"5.0.2p4\0");
        meta.extend_from_slice(&30i32.to_le_bytes()); // PS Vita platform
        meta.push(0u8); // enable_type_tree = false
        meta.extend_from_slice(&1u32.to_le_bytes()); // type_count = 1
        meta.extend_from_slice(&49i32.to_le_bytes()); // classID = 49 (TextAsset)
        meta.extend_from_slice(&[0u8; 16]); // old_type_hash

        meta.extend_from_slice(&(obj_ranges.len() as u32).to_le_bytes());
        for (idx, &(bstart, bsize)) in obj_ranges.iter().enumerate() {
            // Align to 4 bytes relative to file offset (header is 20 bytes, which is 4-aligned)
            while meta.len() % 4 != 0 {
                meta.push(0);
            }
            meta.extend_from_slice(&((idx + 1) as u64).to_le_bytes()); // pathID
            meta.extend_from_slice(&bstart.to_le_bytes());
            meta.extend_from_slice(&bsize.to_le_bytes());
            meta.extend_from_slice(&0i32.to_le_bytes()); // type_id
            meta.extend_from_slice(&49u16.to_le_bytes()); // class_id (v15)
            meta.extend_from_slice(&0u16.to_le_bytes()); // isDestroyed
            meta.push(0u8); // stripped (v15)
        }

        let meta_size = meta.len() as u32;
        let data_offset = ((20 + meta.len() + 15) & !15) as u32;
        let file_size = data_offset + obj_payloads.len() as u32;

        let mut out = Vec::with_capacity(file_size as usize);
        out.extend_from_slice(&meta_size.to_be_bytes());
        out.extend_from_slice(&file_size.to_be_bytes());
        out.extend_from_slice(&15u32.to_be_bytes()); // version 15
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.push(0u8); // little-endian
        out.extend_from_slice(&[0u8; 3]); // reserved
        out.extend_from_slice(&meta);
        out.resize(data_offset as usize, 0);
        out.extend_from_slice(&obj_payloads);
        out
    }

    fn build_synthetic_psarc(files: &[(&str, &[u8])]) -> Vec<u8> {
        let block_size: u32 = 65_536;
        let manifest: String = files
            .iter()
            .map(|(n, _)| *n)
            .collect::<Vec<_>>()
            .join("\n");
        let mut all_blobs: Vec<&[u8]> = Vec::with_capacity(files.len() + 1);
        all_blobs.push(manifest.as_bytes());
        for (_, data) in files {
            all_blobs.push(data);
        }

        let mut zsizes: Vec<u16> = Vec::new();
        let mut compressed_chunks: Vec<Vec<u8>> = Vec::new();
        let mut entry_block_starts: Vec<u32> = Vec::new();
        let mut entry_uncomp_sizes: Vec<u64> = Vec::new();

        for blob in &all_blobs {
            entry_block_starts.push(zsizes.len() as u32);
            entry_uncomp_sizes.push(blob.len() as u64);
            for chunk in blob.chunks(block_size as usize) {
                let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
                enc.write_all(chunk).unwrap();
                let z = enc.finish().unwrap();
                if z.len() < chunk.len() && z.len() < block_size as usize {
                    zsizes.push(z.len() as u16);
                    compressed_chunks.push(z);
                } else {
                    zsizes.push(if chunk.len() == block_size as usize {
                        0
                    } else {
                        chunk.len() as u16
                    });
                    compressed_chunks.push(chunk.to_vec());
                }
            }
        }

        let num_files = all_blobs.len() as u32;
        let entry_size: u32 = 30;
        let toc_len = 32 + num_files * entry_size + (zsizes.len() as u32) * 2;

        let mut entry_offsets = Vec::new();
        let mut cur_off = toc_len as u64;
        let mut chunk_idx = 0usize;
        for blob in &all_blobs {
            entry_offsets.push(cur_off);
            let nblocks = blob.len().div_ceil(block_size as usize);
            for _ in 0..nblocks {
                cur_off += compressed_chunks[chunk_idx].len() as u64;
                chunk_idx += 1;
            }
        }

        let mut out = Vec::new();
        out.extend_from_slice(b"PSAR");
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(b"zlib");
        out.extend_from_slice(&toc_len.to_be_bytes());
        out.extend_from_slice(&entry_size.to_be_bytes());
        out.extend_from_slice(&num_files.to_be_bytes());
        out.extend_from_slice(&block_size.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());

        for i in 0..all_blobs.len() {
            out.extend_from_slice(&[0u8; 16]); // md5 placeholder
            out.extend_from_slice(&entry_block_starts[i].to_be_bytes());
            let usz = entry_uncomp_sizes[i];
            out.extend_from_slice(&usz.to_be_bytes()[3..8]);
            let off = entry_offsets[i];
            out.extend_from_slice(&off.to_be_bytes()[3..8]);
        }
        for zs in zsizes {
            out.extend_from_slice(&zs.to_be_bytes());
        }
        for c in compressed_chunks {
            out.extend_from_slice(&c);
        }
        out
    }

    #[test]
    fn test_psvita_param_sfo_cpk_cat_and_font_remap_fallback() {
        let sfo = build_synthetic_sfo("PCSG99901", "01.00");
        let parsed = parse_param_sfo(&sfo).expect("parse synthetic param.sfo");
        assert_eq!(parsed.get("TITLE_ID").map(String::as_str), Some("PCSG99901"));
        assert_eq!(parsed.get("APP_VER").map(String::as_str), Some("01.00"));
        assert_eq!(parsed.get("ATTRIBUTE").map(String::as_str), Some("42"));

        assert_eq!(
            clean_vita_scenario_text("<c緑>ガッツ</c>が増加した。"),
            "ガッツが増加した。"
        );

        let jp_script_text = "[スクリプト開始]\r\n[背景：事務所]\r\n\
            [台詞：ヒロイン：おはよう！今日もライブに向けて頑張ろうね！：001_0001：：0]\r\n\
            [台詞：ナレーション：<c緑>ガッツ</c>が２０上昇した。：：：1]\r\n\
            [選択肢ワード：歌のレッスンをする]\r\n\
            [スクリプト終了]\r\n";
        let (jp_sjis, _, _) = encoding_rs::SHIFT_JIS.encode(jp_script_text);
        let clean_cat = build_synthetic_cat(&[jp_sjis.as_ref()]);
        let extracted = extract_cat_subfiles(&clean_cat);
        assert_eq!(extracted.len(), 1);
        assert!(!is_font_remapped_sjis_cat(&extracted));
        let lines = parse_bracket_scenario_lines(extracted[0]);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("おはよう"));
        assert_eq!(lines[1], "ガッツが２０上昇した。");
        assert_eq!(lines[2], "歌のレッスンをする");

        // Synthetic custom bitmap-font-remapped Shift-JIS loose override (heavy JIS Level-2 kanji)
        let mut remapped_sub = Vec::new();
        remapped_sub.extend_from_slice(&[0x5B, 0x91, 0xE4, 0x8E, 0x8C, 0x81, 0x46]); // [台詞：
        remapped_sub.extend_from_slice(&[0x98, 0x44, 0x98, 0x45, 0x81, 0x46]); // speaker：
        for _ in 0..80 {
            remapped_sub.extend_from_slice(&[0x99, 0xA0]); // JIS Level-2 kanji
        }
        remapped_sub.extend_from_slice(&[0x81, 0x46, 0x81, 0x46, 0x30, 0x5D]); // ：：0]
        let remapped_cat = build_synthetic_cat(&[&remapped_sub]);
        assert!(is_font_remapped_sjis_cat(&extract_cat_subfiles(&remapped_cat)));

        // Pack clean `.cat` into an XOR-obfuscated CRIWARE `.cpk`
        let cpk_bytes = build_synthetic_cpk(
            &[("script/script", "hero_scenario.cat", &clean_cat)],
            true,
        );
        let mut cur = Cursor::new(cpk_bytes.clone());
        let toc = read_cpk_toc(&mut cur).expect("read CPK TOC");
        assert_eq!(toc.len(), 1);
        assert_eq!(toc[0].file_name, "hero_scenario.cat");
        assert_eq!(read_cpk_entry_bytes(&mut cur, &toc[0]).unwrap(), clean_cat);

        // Full end-to-end Vita directory scan: font-remapped loose override is skipped in favor of CPK
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("sce_sys")).unwrap();
        std::fs::create_dir_all(tmp.path().join("romdata/cpk")).unwrap();
        std::fs::create_dir_all(tmp.path().join("romdata/script/script")).unwrap();
        std::fs::write(tmp.path().join("sce_sys/param.sfo"), &sfo).unwrap();
        std::fs::write(tmp.path().join("romdata/cpk/game.cpk"), &cpk_bytes).unwrap();
        std::fs::write(
            tmp.path().join("romdata/script/script/hero_scenario.cat"),
            &remapped_cat,
        )
        .unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "psvita");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Japanese);
        assert_eq!(res.line_count, 3);
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("Skipped 1 loose font-remapped")));
        assert!(res.notes.iter().any(|n| n.contains("PCSG99901")));
    }

    #[test]
    fn test_psvita_unity_psarc_and_sheet_json_scanner() {
        let story_json = r#"{
            "Sheets": [{
                "Name": "Chapter01",
                "Data": [
                    ["BGM", "BGM001", "", "", "", "", "", ""],
                    ["SE", "ドアが開く音", "0", "", "", "", "", ""],
                    ["Conversation", "主人公", "0", "", "", "", "早安，今天的天气真好啊！", "CH01_0001"],
                    ["Conversation", "女主角", "0", "", "", "", "我们一起去海边散步吧？", "CH01_0002"],
                    ["Selection", "答应一起去", "要和她一起去吗？", "", "", "", "", ""]
                ]
            }]
        }"#;
        let debug_pose_json = r#"{
            "Sheets": [{
                "Name": "FT00",
                "Data": [
                    ["Conversation", "主人公", "0", "", "", "", "ポーズ1表情a_服装01", ""],
                    ["Conversation", "主人公", "0", "", "", "", "ポーズ1表情b_服装02", ""]
                ]
            }]
        }"#;
        let config_json = r#"{
            "Sheets": [{
                "Name": "SR_config",
                "Data": [
                    ["0", "FPS", "30"],
                    ["1", "Speed", "0.2"]
                ]
            }]
        }"#;

        let extracted = extract_unity_sheet_json_dialogue(story_json).unwrap();
        assert_eq!(extracted.len(), 4);
        assert!(extract_unity_sheet_json_dialogue(debug_pose_json)
            .unwrap()
            .is_empty());
        assert!(extract_unity_sheet_json_dialogue(config_json)
            .unwrap()
            .is_empty());

        let assets_bytes = build_synthetic_serialized_file_v15(&[
            ("Chapter01", story_json),
            ("FT00", debug_pose_json),
            ("SR_config", config_json),
        ]);
        let psarc_bytes = build_synthetic_psarc(&[("Media/resources.assets", &assets_bytes)]);

        let mut cur = Cursor::new(psarc_bytes.clone());
        let tas = extract_text_assets_from_psarc_reader(&mut cur);
        assert_eq!(tas.len(), 3);

        // Full end-to-end PS Vita Unity directory scan
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("sce_sys")).unwrap();
        std::fs::create_dir_all(tmp.path().join("Media/Managed")).unwrap();
        std::fs::write(
            tmp.path().join("sce_sys/param.sfo"),
            build_synthetic_sfo("PCSG99902", "01.00"),
        )
        .unwrap();
        std::fs::write(tmp.path().join("Media/Managed/UnityEngine.dll"), b"MZ").unwrap();
        std::fs::write(tmp.path().join("archive.psarc"), &psarc_bytes).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "unity");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Chinese);
        assert_eq!(res.line_count, 4);
        assert_eq!(res.files_scanned, 1);
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("archive.psarc: 1 story TextAsset")));
    }
}

mod v015_patch_overlay_tests {
    use super::*;
    use vn_wordcount::engines::evb::{
        decompress_aplib, read_evb_entries, read_evb_entry_bytes, read_evb_entry_prefix,
    };
    use vn_wordcount::engines::psvita::VitaGxtBc3Atlas;

    fn encode_utf16le_z(s: &str) -> Vec<u8> {
        let mut out: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn build_synthetic_evb(files: &[(&str, &[u8])], embed_in_mz: bool) -> Vec<u8> {
        // Tree layout: root `%DEFAULT FOLDER%` containing optional 1-level subfolders/files
        // Build flat under `%DEFAULT FOLDER%` or one subfolder `dir/file`
        let mut folder_map: std::collections::BTreeMap<String, Vec<(String, &[u8])>> =
            std::collections::BTreeMap::new();
        let mut root_files: Vec<(String, &[u8])> = Vec::new();
        for &(path, data) in files {
            if let Some((dir, name)) = path.split_once('/') {
                folder_map
                    .entry(dir.to_owned())
                    .or_default()
                    .push((name.to_owned(), data));
            } else {
                root_files.push((path.to_owned(), data));
            }
        }

        let mut tree_body = Vec::new();
        // 19-byte main node header (starts at offset 0x40; first 4 bytes are tree_size filled later)
        tree_body.extend_from_slice(&0u32.to_le_bytes()); // tree_size placeholder
        tree_body.extend_from_slice(&0u64.to_le_bytes());
        tree_body.extend_from_slice(&1u32.to_le_bytes()); // root_count = 1
        tree_body.extend_from_slice(&[0u8; 3]); // padding to offset 19

        let mut next_id = 1u32;
        let root_children = (root_files.len() + folder_map.len()) as u32;
        // Root folder node
        tree_body.extend_from_slice(&next_id.to_le_bytes());
        next_id += 1;
        tree_body.extend_from_slice(&1u32.to_le_bytes());
        tree_body.extend_from_slice(&root_children.to_le_bytes());
        tree_body.extend_from_slice(&encode_utf16le_z("%DEFAULT FOLDER%"));
        tree_body.push(3u8); // folder
        tree_body.extend_from_slice(&[0u8; 29]);

        let mut data_blob = Vec::new();
        let mut push_file_node =
            |tree_b: &mut Vec<u8>, nid: &mut u32, name: &str, payload: &[u8], level: u32| {
                tree_b.extend_from_slice(&nid.to_le_bytes());
                *nid += 1;
                tree_b.extend_from_slice(&level.to_le_bytes());
                tree_b.extend_from_slice(&0u32.to_le_bytes());
                tree_b.extend_from_slice(&encode_utf16le_z(name));
                tree_b.push(2u8); // file
                let mut meta = [0u8; 57];
                let sz = payload.len() as u64;
                let rel_off = data_blob.len() as u64;
                meta[2..10].copy_from_slice(&sz.to_le_bytes());
                meta[41..49].copy_from_slice(&rel_off.to_le_bytes());
                meta[49..57].copy_from_slice(&sz.to_le_bytes());
                tree_b.extend_from_slice(&meta);
                data_blob.extend_from_slice(payload);
            };

        for (fname, payload) in root_files {
            push_file_node(&mut tree_body, &mut next_id, &fname, payload, 2);
        }
        for (dir, children) in folder_map {
            tree_body.extend_from_slice(&next_id.to_le_bytes());
            next_id += 1;
            tree_body.extend_from_slice(&2u32.to_le_bytes());
            tree_body.extend_from_slice(&(children.len() as u32).to_le_bytes());
            tree_body.extend_from_slice(&encode_utf16le_z(&dir));
            tree_body.push(3u8);
            tree_body.extend_from_slice(&[0u8; 29]);
            for (fname, payload) in children {
                push_file_node(&mut tree_body, &mut next_id, &fname, payload, 3);
            }
        }

        let tree_size_field = (tree_body.len() - 4) as u32;
        tree_body[0..4].copy_from_slice(&tree_size_field.to_le_bytes());

        let mut evb = Vec::new();
        if embed_in_mz {
            evb.extend_from_slice(b"MZ");
            evb.resize(256, 0);
        }
        evb.extend_from_slice(b"EVB\x00\x40\x00\x00\x00");
        evb.extend_from_slice(&[0u8; 56]); // rest of 64-byte header
        evb.extend_from_slice(&tree_body);
        evb.extend_from_slice(&data_blob);
        evb
    }

    fn build_synthetic_bgi_script(lines_gbk: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"BurikoCompiledScriptVer1.00\0");
        out.extend_from_slice(&4u32.to_le_bytes()); // extra_hdr = 4 => code_start = 32
        let code_start = out.len();
        // Reserve N * 8 bytes of PushString (0x00000003, rel_off) + 4-byte NUL separator
        let code_len = lines_gbk.len() * 8 + 4;
        out.resize(code_start + code_len, 0);

        for (i, &line) in lines_gbk.iter().enumerate() {
            let abs_off = out.len();
            let rel_off = (abs_off - code_start) as u32;
            let op_pos = code_start + i * 8;
            out[op_pos..op_pos + 4].copy_from_slice(&3u32.to_le_bytes());
            out[op_pos + 4..op_pos + 8].copy_from_slice(&rel_off.to_le_bytes());
            let (enc, _, _) = encoding_rs::GB18030.encode(line);
            out.extend_from_slice(&enc);
            out.push(0);
        }
        out
    }

    fn build_synthetic_fvp_hcb(lines: &[&str], enc: &'static encoding_rs::Encoding) -> Vec<u8> {
        let mut code = vec![0u8; 4]; // sys_off placeholder
        for &s in lines {
            let (raw, _, _) = enc.encode(s);
            code.push(0x0E); // PushString
            code.push((raw.len() + 1) as u8);
            code.extend_from_slice(&raw);
            code.push(0);
        }
        code.push(0x04); // Ret
        let sys_off = code.len() as u32;
        code[0..4].copy_from_slice(&sys_off.to_le_bytes());
        // Minimal syscall table footer: entry_point(4) + zero(8) + title_len(1) + title + syscall_count(2)
        code.extend_from_slice(&4u32.to_le_bytes());
        code.extend_from_slice(&[0u8; 8]);
        code.push(5u8);
        code.extend_from_slice(b"TEST\0");
        code.extend_from_slice(&0u16.to_le_bytes());
        code
    }

    #[test]
    fn test_evb_vfs_aplib_and_bgi_evb_overlay() {
        // 1. Minimal literal-only aPLib stream ("AB" + EOF short-match 0x00)
        // First byte 'A', bit 0 -> literal 'B', bits 1,1,0 + 0x00 -> end
        let aplib_stream = [b'A', 0b0_110_0000, b'B', 0x00];
        assert_eq!(decompress_aplib(&aplib_stream, 16).unwrap(), b"AB");

        // 2. Synthetic EVB container embedded in PE (`MZ...EVB\0`) overriding BGI JP script with CN
        let cn_script = build_synthetic_bgi_script(&[
            "「早春的天京，微风拂过古老的皇陵。」",
            "「无论前路多么艰难，我都会守护大家！」",
        ]);
        let evb_exe = build_synthetic_evb(&[("ep01", &cn_script)], true);

        let mut cur = Cursor::new(evb_exe.clone());
        let entries = read_evb_entries(&mut cur).expect("parse EVB entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), "ep01");
        assert_eq!(
            read_evb_entry_prefix(&mut cur, &entries[0], 28).unwrap(),
            b"BurikoCompiledScriptVer1.00\0"
        );
        assert_eq!(read_evb_entry_bytes(&mut cur, &entries[0]).unwrap(), cn_script);

        let tmp = TempDir::new().unwrap();
        // Base JP BGI script on disk (loose) overridden by EVB `BGI_CHS.exe`
        let jp_script = {
            let mut out = Vec::new();
            out.extend_from_slice(b"BurikoCompiledScriptVer1.00\0");
            out.extend_from_slice(&4u32.to_le_bytes());
            let cs = out.len();
            out.resize(cs + 12, 0);
            let rel = (out.len() - cs) as u32;
            out[cs..cs + 4].copy_from_slice(&3u32.to_le_bytes());
            out[cs + 4..cs + 8].copy_from_slice(&rel.to_le_bytes());
            let (sj, _, _) = encoding_rs::SHIFT_JIS.encode("「これは日本語の元スクリプトです。」");
            out.extend_from_slice(&sj);
            out.push(0);
            out
        };
        std::fs::write(tmp.path().join("ep01"), &jp_script).unwrap();
        std::fs::write(tmp.path().join("BGI_CHS.exe"), &evb_exe).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "bgi");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);
        assert!(!res.has_runtime_cn_patch);
        assert_eq!(res.line_count, 2);
        assert!(res.cn_chars_no_punct > 0);
        assert!(res.jp_chars_no_punct > 0);
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("BGI_CHS.exe (EVB): 1 virtual compiled")));
    }

    #[test]
    fn test_fvp_dotfile_chinese_hcb_and_electron_unpacked_app_override() {
        // 1. FVP dotfile `.game.hcb` (GB18030 Chinese) preferred over `game.hcb` (Shift-JIS JP)
        let tmp_fvp = TempDir::new().unwrap();
        let jp_hcb = build_synthetic_fvp_hcb(
            &[
                "「おはようございます、今日もいい天気ですね！」",
                "「一緒に学校へ行きましょう！」",
            ],
            encoding_rs::SHIFT_JIS,
        );
        let cn_hcb = build_synthetic_fvp_hcb(
            &[
                "「早上好，今天的天气真不错呢！」",
                "「我们一起去学校吧！」",
            ],
            encoding_rs::GB18030,
        );
        std::fs::write(tmp_fvp.path().join("game.hcb"), &jp_hcb).unwrap();
        std::fs::write(tmp_fvp.path().join(".game.hcb"), &cn_hcb).unwrap();

        let res_fvp =
            scan_game_dir_with_options(tmp_fvp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res_fvp.engine_id, "fvp");
        assert_eq!(res_fvp.detected_language, DetectedLanguage::Mixed);
        assert!(res_fvp.cn_chars_no_punct > 0);
        assert!(res_fvp.jp_chars_no_punct > 0);
        assert!(!res_fvp.has_runtime_cn_patch);
        assert!(res_fvp.notes.iter().any(|n| n.contains(".game.hcb")));

        // 2. Electron unpacked `resources/app/` overrides `resources/app.asar`
        let tmp_el = TempDir::new().unwrap();
        let res_dir = tmp_el.path().join("resources");
        std::fs::create_dir_all(res_dir.join("app/data/scenario")).unwrap();
        // Minimal valid ASAR header containing a JP script
        let jp_ks = "「これはアーカイブ内の日本語スクリプトです。」[p]\n";
        let header_json = format!(
            r#"{{"files":{{"data":{{"files":{{"scenario":{{"files":{{"scene1.ks":{{"size":{},"offset":"0"}}}}}}}}}}}}}}"#,
            jp_ks.len()
        );
        let hbytes = header_json.as_bytes();
        let padded_len = (hbytes.len() + 3) & !3;
        let mut asar = Vec::new();
        asar.extend_from_slice(&4u32.to_le_bytes());
        asar.extend_from_slice(&((padded_len + 8) as u32).to_le_bytes());
        asar.extend_from_slice(&((padded_len + 4) as u32).to_le_bytes());
        asar.extend_from_slice(&(hbytes.len() as u32).to_le_bytes());
        asar.extend_from_slice(hbytes);
        asar.resize(16 + padded_len, 0);
        asar.extend_from_slice(jp_ks.as_bytes());
        std::fs::write(res_dir.join("app.asar"), &asar).unwrap();
        std::fs::write(
            res_dir.join("app/data/scenario/scene1.ks"),
            "「一片純白。放眼望去，四面八方全是純白。」[p]\n「這是繁體中文的未封包補丁劇本！」[p]\n",
        )
        .unwrap();

        let res_el =
            scan_game_dir_with_options(tmp_el.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res_el.engine_id, "electron_asar");
        assert_eq!(res_el.detected_language, DetectedLanguage::Mixed);
        assert!(res_el.cn_chars_no_punct > 0);
        assert!(res_el.jp_chars_no_punct > 0);
        assert_eq!(res_el.line_count, 2);
        assert!(res_el.notes.iter().any(|n| n.contains("overrides app.asar")));
    }

    #[test]
    fn test_vita_gxt_bc3_alpha_geometric_punct_classifier() {
        // Build a minimal 2-page 512x512 BC3/DXT5 GXT atlas:
        // Page 0 = ASCII placeholder (blank), Page 1 = JIS slots 0..255:
        //   slot 0 (`0x9844`): 24x24 solid hanzi glyph (blocks (1..7, 1..7) lit -> bw=24, bh=24)
        //   slot 1 (`0x984c`): 4x20 narrow exclamation mark (blocks (11..12, 1..6) lit -> bw=4, bh=20)
        //   slot 2 (`0x99af`): blank fullwidth space (0 lit pixels)
        let mut page1 = vec![0u8; 262_144];
        let set_block_alpha_full = |page: &mut [u8], bx: usize, by: usize| {
            // Vita Morton swizzle for 128x128 blocks
            let mut bi = 0usize;
            for bit in 0..7 {
                bi |= ((by >> bit) & 1) << (2 * bit);
                bi |= ((bx >> bit) & 1) << (2 * bit + 1);
            }
            let off = bi * 16;
            page[off] = 255; // a0 = 255
            page[off + 1] = 255; // a1 = 255 -> all 16 pixels alpha = 255
        };
        // Slot 0 at tile (row=0, col=0) -> blocks bx=0..8, by=0..8: fill bx=1..7, by=1..7 (24x24)
        for by in 1..7 {
            for bx in 1..7 {
                set_block_alpha_full(&mut page1, bx, by);
            }
        }
        // Slot 1 at tile (row=0, col=1) -> blocks bx=8..16, by=0..8: fill bx=11, by=1..6 (4x20)
        for by in 1..6 {
            set_block_alpha_full(&mut page1, 11, by);
        }

        let data_off: u32 = 32 + 2 * 32;
        let mut gxt = Vec::new();
        gxt.extend_from_slice(b"GXT\0");
        gxt.extend_from_slice(&0x1000_0003u32.to_le_bytes());
        gxt.extend_from_slice(&2u32.to_le_bytes()); // num_tex = 2
        gxt.extend_from_slice(&data_off.to_le_bytes());
        gxt.extend_from_slice(&(2 * 262_144u32).to_le_bytes());
        gxt.extend_from_slice(&[0u8; 12]);
        for i in 0..2u32 {
            gxt.extend_from_slice(&(data_off + i * 262_144).to_le_bytes());
            gxt.extend_from_slice(&262_144u32.to_le_bytes());
            gxt.extend_from_slice(&u32::MAX.to_le_bytes());
            gxt.extend_from_slice(&0u32.to_le_bytes());
            gxt.extend_from_slice(&0u32.to_le_bytes());
            gxt.extend_from_slice(&0x8700_0000u32.to_le_bytes()); // UBC3
            gxt.extend_from_slice(&512u16.to_le_bytes());
            gxt.extend_from_slice(&512u16.to_le_bytes());
            gxt.extend_from_slice(&1u16.to_le_bytes());
            gxt.extend_from_slice(&0u16.to_le_bytes());
        }
        gxt.extend_from_slice(&vec![0u8; 262_144]); // page 0
        gxt.extend_from_slice(&page1); // page 1

        let jis_filter = [0x98, 0x44, 0x98, 0x4C, 0x99, 0xAF, b'\r', b'\n'];
        let mut atlas = VitaGxtBc3Atlas::parse(&gxt, &jis_filter).expect("parse synthetic GXT");
        assert!(!atlas.is_slot_punct(0x9844)); // 24x24 hanzi
        assert!(atlas.is_slot_punct(0x984C)); // 4x20 punctuation
        assert!(atlas.is_slot_punct(0x99AF)); // 0x0 blank space
    }

    #[test]
    fn test_circus_multiline_at_control_tag_stripping() {
        use vn_wordcount::engines::circus::clean_circus_text;

        assert_eq!(
            clean_circus_text("「@t34@d1@t75@d2你好，今天天气真好。」"),
            "「你好，今天天气真好。」"
        );
        assert_eq!(
            clean_circus_text("@t35@d1@t@t89@d2「初次见面，请多关照。」"),
            "「初次见面，请多关照。」"
        );
        assert_eq!(
            clean_circus_text("「@b1@t21@w1@bt1@by2@se01@muf001@cmd1测试对话」"),
            "「测试对话」"
        );
        assert_eq!(
            clean_circus_text("@t13@hy「稍微休息一下吧。」"),
            "「稍微休息一下吧。」"
        );
        assert_eq!(
            clean_circus_text("@l「本当に？」"),
            "「本当に？」"
        );
        // Must NOT swallow trailing English words immediately following a numeric tag
        assert_eq!(
            clean_circus_text("「@t26@d1bug？这是什么意思？」"),
            "「bug？这是什么意思？」"
        );
        assert_eq!(
            clean_circus_text("「@b1@t35@w1Aqua 真是美丽的名字。」"),
            "「Aqua 真是美丽的名字。」"
        );
        // Must NOT strip email addresses or long @mentions
        assert_eq!(
            clean_circus_text("「联系 user@example.com 即可。」"),
            "「联系 user@example.com 即可。」"
        );
    }

    #[test]
    fn test_majiro_cross_archive_near_duplicate_mjo_dedup() {
        let make_mjo_unencrypted = |lines: &[&str], pad_bytes: usize| -> Vec<u8> {
            let mut code = Vec::new();
            for line in lines {
                let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode(line);
                let slen = (sjis.len() + 1) as u16;
                code.extend_from_slice(&0x0840u16.to_le_bytes());
                code.extend_from_slice(&slen.to_le_bytes());
                code.extend_from_slice(&sjis);
                code.push(0);
                // Line-break / pause marker (`0x0842` with `p`)
                code.extend_from_slice(&0x0842u16.to_le_bytes());
                code.extend_from_slice(&2u16.to_le_bytes());
                code.extend_from_slice(b"p\0");
            }
            code.resize(code.len() + pad_bytes, 0x00);

            let mut mjo = Vec::new();
            mjo.extend_from_slice(b"MajiroObjV1.000\0");
            mjo.extend_from_slice(&0u32.to_le_bytes()); // main offset
            mjo.extend_from_slice(&0u32.to_le_bytes()); // line count
            mjo.extend_from_slice(&0u32.to_le_bytes()); // entry count = 0
            mjo.extend_from_slice(&(code.len() as u32).to_le_bytes());
            mjo.extend_from_slice(&code);
            mjo
        };

        let make_arc_v3 = |files: &[(&str, Vec<u8>)]| -> Vec<u8> {
            let count = files.len() as u32;
            let names_off = 28u32 + count * 16;
            let mut names_blob = Vec::new();
            for (name, _) in files {
                names_blob.extend_from_slice(name.as_bytes());
                names_blob.push(0);
            }
            let data_off = names_off + names_blob.len() as u32;
            let mut table = Vec::new();
            let mut payload = Vec::new();
            let mut cur_off = data_off;
            for (i, (_, blob)) in files.iter().enumerate() {
                table.extend_from_slice(&(i as u64).to_le_bytes()); // dummy hash
                table.extend_from_slice(&cur_off.to_le_bytes());
                table.extend_from_slice(&(blob.len() as u32).to_le_bytes());
                payload.extend_from_slice(blob);
                cur_off += blob.len() as u32;
            }
            let mut arc = Vec::new();
            arc.extend_from_slice(b"MajiroArcV3.000\0");
            arc.extend_from_slice(&count.to_le_bytes());
            arc.extend_from_slice(&names_off.to_le_bytes());
            arc.extend_from_slice(&data_off.to_le_bytes());
            arc.extend_from_slice(&table);
            arc.extend_from_slice(&names_blob);
            arc.extend_from_slice(&payload);
            arc
        };

        let tmp = TempDir::new().unwrap();
        let ep1 = tmp.path().join("ep1");
        let ep2 = tmp.path().join("ep2");
        std::fs::create_dir_all(&ep1).unwrap();
        std::fs::create_dir_all(&ep2).unwrap();

        // `shared.mjo`: ep1 has a shorter stub (2 lines), ep2 has the full recompiled version (3 lines, 2 shared)
        // -> near-duplicate (>=50% overlap): should keep ONLY the 3-line version (not 2+3=5 lines)!
        // `chapter01.mjo`: completely different story text in ep1 vs ep2 -> BOTH must be kept!
        let arc1 = make_arc_v3(&[
            (
                "shared.mjo",
                make_mjo_unencrypted(
                    &["「朝の光が窓から差し込んでいる。」", "「今日はいい天気になりそうだ。」"],
                    0,
                ),
            ),
            (
                "chapter01.mjo",
                make_mjo_unencrypted(&["「第一話の静かな始まりだった。」"], 0),
            ),
        ]);
        let arc2 = make_arc_v3(&[
            (
                "shared.mjo",
                make_mjo_unencrypted(
                    &[
                        "「朝の光が窓から差し込んでいる。」",
                        "「今日はいい天気になりそうだ。」",
                        "「少しだけ散歩に出かけよう。」",
                    ],
                    16, // different raw byte size & hash!
                ),
            ),
            (
                "chapter01.mjo",
                make_mjo_unencrypted(&["「第二話では全く別の出来事が起きた。」"], 0),
            ),
        ]);
        std::fs::write(ep1.join("scenario.arc"), arc1).unwrap();
        std::fs::write(ep2.join("scenario.arc"), arc2).unwrap();

        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "majiro");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.line_count, 5); // 3 from richer shared.mjo + 1 from ep1/chapter01 + 1 from ep2/chapter01
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("Deduplicated 1 near-identical cross-archive")));
    }

    #[test]
    fn test_fvp_untranslated_sjis_in_gbk_filter() {
        use vn_wordcount::engines::fvp::is_untranslated_sjis_in_gbk;

        // Untranslated Shift-JIS scene/UI strings inside a GBK corpus -> must be detected
        let (sjis_room, _, _) = encoding_rs::SHIFT_JIS.encode("つかさの部屋");
        let (sjis_tower, _, _) = encoding_rs::SHIFT_JIS.encode("異界２・時計塔の広場");
        let (sjis_kanji, _, _) = encoding_rs::SHIFT_JIS.encode("管理人室");
        let (sjis_debug, _, _) = encoding_rs::SHIFT_JIS.encode("メッセージ速度:");
        let (sjis_route, _, _) = encoding_rs::SHIFT_JIS.encode("テストルートを選んでください");
        assert!(is_untranslated_sjis_in_gbk(&sjis_room));
        assert!(is_untranslated_sjis_in_gbk(&sjis_tower));
        assert!(is_untranslated_sjis_in_gbk(&sjis_kanji));
        assert!(is_untranslated_sjis_in_gbk(&sjis_debug));
        assert!(is_untranslated_sjis_in_gbk(&sjis_route));

        // Normal GBK Chinese dialogue -> must NEVER be flagged
        let (gbk_line1, _, _) = encoding_rs::GB18030.encode("「今天天气真好，我们一起去散步吧。」");
        let (gbk_line2, _, _) = encoding_rs::GB18030.encode("「真的吗？那太好了！」");
        assert!(!is_untranslated_sjis_in_gbk(&gbk_line1));
        assert!(!is_untranslated_sjis_in_gbk(&gbk_line2));

        // End-to-end synthetic FVP `.hcb` test with GBK dialogue + untranslated Shift-JIS label + asset path
        let (sjis_asset, _, _) = encoding_rs::SHIFT_JIS.encode("graph_bs/CHR_真紅");
        let mut code = Vec::new();
        for payload in [&sjis_room[..], &sjis_asset[..], &gbk_line1[..], &gbk_line2[..]] {
            code.push(0x0E);
            code.push((payload.len() + 1) as u8);
            code.extend_from_slice(payload);
            code.push(0);
            code.push(0x02);
            code.extend_from_slice(&0x0000_1000u32.to_le_bytes());
        }
        let sys_off = (4 + code.len()) as u32;
        let mut hcb = Vec::new();
        hcb.extend_from_slice(&sys_off.to_le_bytes());
        hcb.extend_from_slice(&code);
        // Minimal syscall table at sys_off
        hcb.extend_from_slice(&[0u8; 10]); // entry + globals + screen
        hcb.push(1);
        hcb.push(0); // empty title
        hcb.extend_from_slice(&0u16.to_le_bytes()); // 0 syscalls

        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("test.hcb"), hcb).unwrap();
        let res =
            scan_game_dir_with_options(tmp.path(), &ScanOptions { sample_count: 5, ..Default::default() }).unwrap();
        assert_eq!(res.engine_id, "fvp");
        assert_eq!(res.detected_language, DetectedLanguage::Chinese);
        assert_eq!(res.line_count, 2); // Shift-JIS scene label skipped, both GBK dialogue lines counted!
    }

    #[test]
    fn test_known_wordcounts_db_schema_and_normalization() {
        use vn_wordcount::{normalize_vndb_id, KnownWordcountsDb};

        assert_eq!(normalize_vndb_id("v16044").as_deref(), Some("v16044"));
        assert_eq!(normalize_vndb_id("V16044").as_deref(), Some("v16044"));
        assert_eq!(normalize_vndb_id("16044").as_deref(), Some("v16044"));
        assert_eq!(normalize_vndb_id("  v0029066 ").as_deref(), Some("v29066"));
        assert_eq!(normalize_vndb_id(""), None);
        assert_eq!(normalize_vndb_id("v"), None);
        assert_eq!(normalize_vndb_id("v0"), None);
        assert_eq!(normalize_vndb_id("abc"), None);

        let db = KnownWordcountsDb::embedded().expect("embedded known_wordcounts.json must parse");
        assert_eq!(db.schema_version, 1);
        assert!(!db.updated_at.trim().is_empty());

        for id in ["v1280", "v5502", "v16044", "v29066", "v36687", "v59728"] {
            let (matched, entry) = db.lookup(id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(matched, id);
            assert!(!entry.title.trim().is_empty());
            assert!(!entry.engine.trim().is_empty());
            assert!(
                entry.languages.contains_key(&entry.default_language),
                "{id} default_language `{}` missing in languages map",
                entry.default_language
            );
            for (lang, stats) in &entry.languages {
                assert!(stats.chars_no_punct > 0, "{id} {lang} chars_no_punct == 0");
                assert!(stats.total_chars >= stats.chars_no_punct, "{id} {lang} total < no_punct");
                assert!(stats.unique_chars <= stats.chars_no_punct, "{id} {lang} unique > total");
                assert!(stats.lines > 0, "{id} {lang} lines == 0");
                assert!(stats.unique_lines <= stats.lines, "{id} {lang} unique_lines > lines");
            }
        }

        // Numeric and uppercase lookup parity
        assert_eq!(db.lookup("59728").map(|(k, _)| k).as_deref(), Some("v59728"));
        assert_eq!(db.lookup("V36687").map(|(k, _)| k).as_deref(), Some("v36687"));
    }

    #[test]
    fn test_known_db_fallback_only_on_encrypted_or_unknown() {
        use vn_wordcount::ScanSource;

        // 1. Empty/unknown directory + matching --vndb-id -> triggers known_db fallback (multilingual v59728)
        let empty_dir = TempDir::new().unwrap();
        let res = scan_game_dir_with_options(
            empty_dir.path(),
            &ScanOptions {
                sample_count: 5,
                vndb_id: Some("59728".into()),
                known_db: None,
            },
        )
        .unwrap();
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.source, ScanSource::KnownDb);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);
        assert_eq!(res.total_chars_no_punct, 419_809);
        assert_eq!(res.jp_chars_no_punct, 419_809);
        assert_eq!(res.cn_chars_no_punct, 325_672);
        assert!(res.samples.is_empty());
        assert!(res.notes.iter().any(|n| n.contains("ja (primary): 419809 chars")));
        assert!(res.notes.iter().any(|n| n.contains("zh-Hans: 325672 chars")));
        assert!(res.notes.iter().any(|n| n.contains("zh-Hant: 325677 chars")));
        assert!(res.notes.iter().any(|n| n.contains("en: 913287 chars")));

        // Verify JSON serialization contains additive `"source": "known_db"` and `schema_version: 1`
        let json = serde_json::to_value(&res).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["source"], "known_db");

        // 2. Local scan succeeds with real dialogue -> MUST NOT override even if --vndb-id matches DB!
        let local_dir = TempDir::new().unwrap();
        std::fs::write(local_dir.path().join("startup.tjs"), "// krkr").unwrap();
        std::fs::write(
            local_dir.path().join("chapter01.ks"),
            "「こんにちは、先輩！今日もいい天気ですね。」\n「うん、本当に気持ちいい朝だよ。」\n",
        )
        .unwrap();
        let local_res = scan_game_dir_with_options(
            local_dir.path(),
            &ScanOptions {
                sample_count: 5,
                vndb_id: Some("v59728".into()),
                known_db: None,
            },
        )
        .unwrap();
        assert_eq!(local_res.engine_id, "kirikiri");
        assert_eq!(local_res.status, ScanStatus::Supported);
        assert_eq!(local_res.source, ScanSource::LocalScan);
        assert_eq!(local_res.line_count, 2);
        assert!(local_res.total_chars_no_punct < 100);

        // 3. External --known-db override takes priority over built-in DB
        let ext_dir = TempDir::new().unwrap();
        let ext_db = ext_dir.path().join("custom_known.json");
        std::fs::write(
            &ext_db,
            r#"{
              "schema_version": 1,
              "updated_at": "2026-12-18",
              "games": {
                "v999999": {
                  "title": "Synthetic Test VN",
                  "engine": "Synthetic Encrypted",
                  "default_language": "zh-Hant",
                  "languages": {
                    "zh-Hant": {
                      "total_chars": 12000,
                      "chars_no_punct": 10000,
                      "unique_chars": 9500,
                      "lines": 500,
                      "unique_lines": 480
                    }
                  },
                  "note": "Synthetic test entry"
                }
              }
            }"#,
        )
        .unwrap();
        let ext_res = scan_game_dir_with_options(
            empty_dir.path(),
            &ScanOptions {
                sample_count: 5,
                vndb_id: Some("V999999".into()),
                known_db: Some(ext_db),
            },
        )
        .unwrap();
        assert_eq!(ext_res.status, ScanStatus::Supported);
        assert_eq!(ext_res.source, ScanSource::KnownDb);
        assert_eq!(ext_res.detected_language, DetectedLanguage::Chinese);
        assert_eq!(ext_res.total_chars_no_punct, 10_000);
        assert_eq!(ext_res.cn_chars_no_punct, 10_000);
        assert!(ext_res.notes.iter().any(|n| n.contains("zh-Hant (primary): 10000 chars")));
    }

    fn build_synthetic_pf8(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use sha1::{Digest, Sha1};

        // Compute index size: u32 count + sum(4 + name_len + 12)
        let index_size: usize = 4 + entries.iter().map(|(n, _)| 4 + n.len() + 12).sum::<usize>();
        let data_start = 7 + index_size;

        let mut index = Vec::with_capacity(index_size);
        index.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        let mut cursor = data_start as u32;
        for (name, data) in entries {
            index.extend_from_slice(&(name.len() as u32).to_le_bytes());
            index.extend_from_slice(name.as_bytes());
            index.extend_from_slice(&0u32.to_le_bytes());
            index.extend_from_slice(&cursor.to_le_bytes());
            index.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cursor += data.len() as u32;
        }

        let mut hasher = Sha1::new();
        hasher.update(&index);
        let key = hasher.finalize();

        let mut pfs = Vec::with_capacity(cursor as usize);
        pfs.extend_from_slice(b"pf8");
        pfs.extend_from_slice(&(index.len() as u32).to_le_bytes());
        pfs.extend_from_slice(&index);
        for (_, data) in entries {
            for (i, &b) in data.iter().enumerate() {
                pfs.push(b ^ key[i % 20]);
            }
        }
        pfs
    }

    /// Wrap bytes in a spec-compliant RFC 8878 Zstandard frame using a raw block.
    fn wrap_zstd_raw_frame(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + data.len());
        out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]); // ZSTD magic
        out.push(0x00); // FHD: no checksum, no dict, streaming window
        out.push(0x40); // Window_Descriptor (valid window)
        // Single last raw block: bit 0 = Last_Block (1), bits 1..2 = Block_Type (0 = Raw), bits 3..23 = size
        let header: u32 = 1u32 | ((data.len() as u32) << 3);
        out.extend_from_slice(&header.to_le_bytes()[..3]);
        out.extend_from_slice(data);
        out
    }

    fn build_synthetic_zstd_xp3(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut data_section = Vec::new();
        let data_base: u64 = 19; // 11-byte magic + 8-byte index offset
        let mut index_raw = Vec::new();

        for (name, content) in entries {
            let compressed = wrap_zstd_raw_frame(content);
            let offset = data_base + data_section.len() as u64;
            data_section.extend_from_slice(&compressed);

            let utf16: Vec<u16> = name.encode_utf16().collect();
            let mut info = Vec::new();
            info.extend_from_slice(&0u32.to_le_bytes()); // flags = unencrypted
            info.extend_from_slice(&(content.len() as u64).to_le_bytes()); // orig_size
            info.extend_from_slice(&(compressed.len() as u64).to_le_bytes()); // packed_size
            info.extend_from_slice(&(utf16.len() as u16).to_le_bytes());
            for u in utf16 {
                info.extend_from_slice(&u.to_le_bytes());
            }

            let mut segm = Vec::new();
            segm.extend_from_slice(&1u32.to_le_bytes()); // compressed flag
            segm.extend_from_slice(&offset.to_le_bytes());
            segm.extend_from_slice(&(content.len() as u64).to_le_bytes());
            segm.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

            let mut file_chunk = Vec::new();
            file_chunk.extend_from_slice(b"info");
            file_chunk.extend_from_slice(&(info.len() as u64).to_le_bytes());
            file_chunk.extend_from_slice(&info);
            file_chunk.extend_from_slice(b"segm");
            file_chunk.extend_from_slice(&(segm.len() as u64).to_le_bytes());
            file_chunk.extend_from_slice(&segm);

            index_raw.extend_from_slice(b"File");
            index_raw.extend_from_slice(&(file_chunk.len() as u64).to_le_bytes());
            index_raw.extend_from_slice(&file_chunk);
        }

        let index_zstd = wrap_zstd_raw_frame(&index_raw);
        let index_offset = data_base + data_section.len() as u64;

        let mut xp3 = Vec::new();
        xp3.extend_from_slice(b"XP3\r\n \n\x1a\x8bg\x01");
        xp3.extend_from_slice(&index_offset.to_le_bytes());
        xp3.extend_from_slice(&data_section);
        xp3.push(1u8); // compressed index flag
        xp3.extend_from_slice(&(index_zstd.len() as u64).to_le_bytes());
        xp3.extend_from_slice(&(index_raw.len() as u64).to_le_bytes());
        xp3.extend_from_slice(&index_zstd);
        xp3
    }

    fn build_encrypted_xp3_stub() -> Vec<u8> {
        let mut xp3 = Vec::new();
        xp3.extend_from_slice(b"XP3\r\n \n\x1a\x8bg\x01");
        xp3.extend_from_slice(&19u64.to_le_bytes()); // index_offset = 19
        xp3.push(1u8); // compressed flag
        xp3.extend_from_slice(&16u64.to_le_bytes());
        xp3.extend_from_slice(&64u64.to_le_bytes());
        xp3.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC]);
        xp3
    }

    #[test]
    fn test_artemis_with_encrypted_xp3_sidecars_resolves_to_artemis_and_sets_cn_patch_flag() {
        let tmp = TempDir::new().unwrap();

        // Base Artemis pf8 with multi-slot [lang ja]/[lang en]/[lang cn] (all Japanese placeholders)
        let jp_script = concat!(
            "// header comment\n",
            "*top\n",
            "[&autoinsert target=\"linehead\" command=\"[onlinehead]\"]\n",
            "[lang ja]朝の光が窓から差し込んでいる。[rt2]\n",
            "今日もいい一日になりそうだ。[/lang]\n",
            "[lang en]朝の光が窓から差し込んでいる。[rt2]\n",
            "今日もいい一日になりそうだ。[/lang]\n",
            "[lang cn]朝の光が窓から差し込んでいる。[rt2]\n",
            "今日もいい一日になりそうだ。[/lang]\n",
            "[printlang]\n",
            "[lang ja]「久しぶりだね、[ルビ rb = \"希々/のの\"]ちゃん！」[/lang]\n",
            "[lang en]「久しぶりだね、[ルビ rb = \"希々/のの\"]ちゃん！」[/lang]\n",
            "[lang cn]「久しぶりだね、[ルビ rb = \"希々/のの\"]ちゃん！」[/lang]\n",
            "[printlang]\n",
            "[lang ja][小文字 text = \"小さな声で囁いた。\"][/lang]\n",
            "[lang en][小文字 text = \"小さな声で囁いた。\"][/lang]\n",
            "[lang cn][小文字 text = \"小さな声で囁いた。\"][/lang]\n",
            "[printlang]\n",
        );

        let pfs = build_synthetic_pf8(&[("scenario\\main\\s01.txt", jp_script.as_bytes())]);
        let enc_xp3 = build_encrypted_xp3_stub();

        std::fs::write(tmp.path().join("root.pfs"), &pfs).unwrap();
        std::fs::write(tmp.path().join("images.xp3"), &enc_xp3).unwrap();
        std::fs::write(tmp.path().join("game_chs.xp3"), &enc_xp3).unwrap();
        std::fs::write(tmp.path().join("game_chs.dll"), b"stub").unwrap();
        std::fs::write(tmp.path().join("game_chs.exe"), b"stub").unwrap();

        let res = scan_game_dir_with_options(
            tmp.path(),
            &ScanOptions {
                sample_count: 5,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(res.engine_id, "artemis");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Japanese);
        assert!(res.has_runtime_cn_patch);
        // Must count 3 lines ONCE (never triple-counted across ja/en/cn placeholders!)
        assert_eq!(res.line_count, 3);
        assert!(res.samples.iter().any(|s| s.contains("希々ちゃん")));
        assert!(res.samples.iter().any(|s| s.contains("小さな声で囁いた")));
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("game_chs.xp3") && n.contains("encrypted/unreadable XP3 patch sidecar")));
        // Media-only images.xp3 must NOT clutter notes
        assert!(!res.notes.iter().any(|n| n.contains("images.xp3")));
    }

    #[test]
    fn test_artemis_with_readable_zstd_xp3_cn_patch_sidecars_and_multilang_blocks() {
        let tmp = TempDir::new().unwrap();

        let jp_base = concat!(
            "[lang ja]朝の光が窓から差し込んでいる。[/lang]\n",
            "[lang en]朝の光が窓から差し込んでいる。[/lang]\n",
            "[lang cn]朝の光が窓から差し込んでいる。[/lang]\n",
            "[printlang]\n",
            "[lang ja]「おはようございます、先輩！」[/lang]\n",
            "[lang en]「おはようございます、先輩！」[/lang]\n",
            "[lang cn]「おはようございます、先輩！」[/lang]\n",
            "[printlang]\n",
        );
        let sc_patch = concat!(
            "[lang cn]清晨的阳光从窗外洒了进来。[/lang]\n",
            "[lang en]清晨的阳光从窗外洒了进来。[/lang]\n",
            "[lang ja]朝の光が窓から差し込んでいる。[/lang]\n",
            "[printlang]\n",
            "[lang cn]「早上好，前辈！」[/lang]\n",
            "[lang en]「早上好，前辈！」[/lang]\n",
            "[lang ja]「おはようございます、先輩！」[/lang]\n",
            "[printlang]\n",
        );
        let tc_patch = concat!(
            "[lang cn]清晨的陽光從窗外灑了進來。[/lang]\n",
            "[lang en]清晨的陽光從窗外灑了進來。[/lang]\n",
            "[lang ja]朝の光が窓から差し込んでいる。[/lang]\n",
            "[printlang]\n",
            "[lang cn]「早上好，前輩！」[/lang]\n",
            "[lang en]「早上好，前輩！」[/lang]\n",
            "[lang ja]「おはようございます、先輩！」[/lang]\n",
            "[printlang]\n",
        );

        let pfs = build_synthetic_pf8(&[("scenario\\main\\s01.txt", jp_base.as_bytes())]);
        let img_xp3 = build_synthetic_zstd_xp3(&[("_data/bg/bg01.png", b"\x89PNG\r\n\x1a\n")]);
        let chs_xp3 = build_synthetic_zstd_xp3(&[("scenario/main/s01.txt", sc_patch.as_bytes())]);
        let tw_xp3 = build_synthetic_zstd_xp3(&[("scenario/main/s01.txt", tc_patch.as_bytes())]);

        std::fs::write(tmp.path().join("root.pfs"), &pfs).unwrap();
        std::fs::write(tmp.path().join("images.xp3"), &img_xp3).unwrap();
        std::fs::write(tmp.path().join("game_chs.xp3"), &chs_xp3).unwrap();
        std::fs::write(tmp.path().join("game_chs_tw.xp3"), &tw_xp3).unwrap();
        std::fs::write(tmp.path().join("game_chs.dll"), b"stub").unwrap();
        std::fs::write(tmp.path().join("game_chs.exe"), b"stub").unwrap();

        let res = scan_game_dir_with_options(
            tmp.path(),
            &ScanOptions {
                sample_count: 5,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(res.engine_id, "artemis");
        assert_eq!(res.status, ScanStatus::Supported);
        assert_eq!(res.detected_language, DetectedLanguage::Mixed);
        assert!(!res.has_runtime_cn_patch);
        // Must count exactly 2 SC lines (never doubled with TC or en/ja)
        assert_eq!(res.line_count, 2);
        assert!(res.cn_chars_no_punct > 0);
        assert!(res.jp_chars_no_punct > 0);
        assert_eq!(res.total_chars_no_punct, res.cn_chars_no_punct);
        // Must prefer Simplified Chinese (`game_chs.xp3`) over Traditional (`game_chs_tw.xp3`)
        assert!(res.samples.iter().any(|s| s.contains("阳光")));
        assert!(!res.samples.iter().any(|s| s.contains("陽光")));
        assert!(res
            .notes
            .iter()
            .any(|n| n.contains("Original JP base (embedded [lang ja])")));
    }

    #[test]
    fn test_genuine_kirikiri_normal_and_encrypted_unaffected_and_fallback_works() {
        // 1. Genuine normal Kirikiri game (no root.pfs) -> Kirikiri Supported
        let tmp_ok = TempDir::new().unwrap();
        let ks = "「春の風が心地よいですね。」[p]\n「桜の季節になりましたね。」[p]\n";
        let xp3_ok = build_synthetic_xp3(&[("scenario/first_scene.ks", ks.as_bytes())]);
        std::fs::write(tmp_ok.path().join("data.xp3"), &xp3_ok).unwrap();

        let res_ok = scan_game_dir_with_options(tmp_ok.path(), &ScanOptions::default()).unwrap();
        assert_eq!(res_ok.engine_id, "kirikiri");
        assert_eq!(res_ok.status, ScanStatus::Supported);
        assert_eq!(res_ok.line_count, 2);

        // 2. Genuine encrypted Kirikiri game (no root.pfs) -> Kirikiri EncryptedUnsupported
        let tmp_enc = TempDir::new().unwrap();
        let enc_xp3 = build_encrypted_xp3_stub();
        std::fs::write(tmp_enc.path().join("data.xp3"), &enc_xp3).unwrap();

        let res_enc = scan_game_dir_with_options(tmp_enc.path(), &ScanOptions::default()).unwrap();
        assert_eq!(res_enc.engine_id, "kirikiri");
        assert_eq!(res_enc.status, ScanStatus::EncryptedUnsupported);

        // 3. Multi-candidate fallback: root.pfs + encrypted data.xp3 -> Kirikiri yields 0, falls back to Artemis
        let tmp_fb = TempDir::new().unwrap();
        let ast = r#"ast = { block_00000 = { text = { { "「フォールバックも完璧だね！」" } } } }"#;
        let pfs = build_synthetic_pf8(&[("script/01.ast", ast.as_bytes())]);
        std::fs::write(tmp_fb.path().join("root.pfs"), &pfs).unwrap();
        std::fs::write(tmp_fb.path().join("data.xp3"), &enc_xp3).unwrap();

        let res_fb = scan_game_dir_with_options(tmp_fb.path(), &ScanOptions::default()).unwrap();
        assert_eq!(res_fb.engine_id, "artemis");
        assert_eq!(res_fb.status, ScanStatus::Supported);
        assert_eq!(res_fb.line_count, 1);
    }
}
