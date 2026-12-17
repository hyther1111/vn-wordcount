//! Read-only Ren'Py compiled scripts and per-language dialogue accounting.

pub(super) mod pickle;

use super::rpa::clean_renpy_text;
use crate::count::{DetectedLanguage, TextCounter};
use crate::ScanResult;
use pickle::{Pickle, Value};
use std::collections::{BTreeMap, HashSet};

const RPC2: &[u8] = b"RENPY RPC2";

pub(super) fn compiled_header(b: &[u8]) -> bool {
    b.starts_with(RPC2)
        || (b.len() >= 2 && b[0] == 0x78 && u16::from_be_bytes([b[0], b[1]]) % 31 == 0)
}

fn slot(bytes: &[u8], number: u32) -> Option<&[u8]> {
    let Some(table) = bytes.strip_prefix(RPC2) else {
        // Legacy files contain one zlib stream, sometimes followed by a digest.
        return (number == 1).then_some(bytes);
    };
    for entry in table.chunks_exact(12).take(3) {
        let word = |i| u32::from_le_bytes(entry[i..i + 4].try_into().unwrap());
        match word(0) {
            0 => break,
            n if n == number => {
                let offset = word(4) as usize;
                return bytes.get(offset..offset.checked_add(word(8) as usize)?);
            }
            _ => (),
        }
    }
    None
}

#[derive(Default)]
pub(super) struct Dialogue {
    counts: BTreeMap<String, TextCounter>,
    // A strings table also contains the entire UI. Resolve only captions
    // actually referenced by the original story, including repeated choices.
    choices: Vec<String>,
    // Original caption -> locale -> translated caption.
    translations: BTreeMap<String, BTreeMap<String, String>>,
}

pub(super) enum ScriptText<'a> {
    Line(&'a str, bool),
    Translation(&'a str, &'a str),
}

fn locale(value: &str) -> String {
    value.to_ascii_lowercase().replace('-', "_")
}

pub(super) fn path_language(path: &str) -> &str {
    let mut parts = path.split('/');
    while let Some(p) = parts.next() {
        if p == "tl" {
            return parts.next().unwrap_or_default();
        }
    }
    ""
}

impl Dialogue {
    pub fn record(&mut self, language: &str, event: ScriptText<'_>) {
        match event {
            ScriptText::Line(raw, choice) => self.line(language, raw, choice),
            ScriptText::Translation(old, new) => self.translation(language, old, new),
        }
    }

    fn line(&mut self, language: &str, raw: &str, choice: bool) {
        if language.is_empty() && choice {
            self.choices.push(raw.to_owned());
        }
        let text = clean_renpy_text(raw);
        let counter = self.counts.entry(locale(language)).or_default();
        // An explicit choice may be a single English word.
        if choice && text.chars().all(char::is_alphabetic) && !text.is_empty() {
            counter.push_cleaned_line(text);
        } else {
            counter.push_line(&text);
        }
    }

    fn translation(&mut self, language: &str, old: &str, new: &str) {
        if !language.is_empty() && !new.is_empty() {
            self.translations
                .entry(old.to_owned())
                .or_default()
                .insert(locale(language), new.to_owned());
        }
    }

    pub fn compiled(&mut self, path: &str, bytes: &[u8]) -> bool {
        // Slot 2 is the transformed version of the same script, never additional lines.
        for number in [1, 2] {
            let Some(data) = slot(bytes, number).and_then(pickle::inflate) else {
                continue;
            };
            let Some(tree) = pickle::parse(&data) else {
                continue;
            };
            if let Some(events) = Self::walk(&tree, path_language(path)) {
                for (language, event) in events {
                    self.record(language, event);
                }
                return true;
            }
        }
        false
    }

    fn walk<'a>(p: &Pickle<'a>, language: &'a str) -> Option<Vec<(&'a str, ScriptText<'a>)>> {
        // Compilers normally save (metadata, statements). Some save a bare list.
        let root = match p.seq(p.root) {
            [meta, body] if matches!(p.values[*meta], Value::Dict(_)) => *body,
            _ => p.root,
        };
        if !matches!(p.values[root], Value::Seq(_) | Value::Object { .. }) {
            return None;
        }
        // Bound expanded output independently of compressed and pickle sizes.
        // A memoized string may appear in many different nodes.
        let mut events = Vec::new();
        let mut budget = 64usize << 20;
        let mut emit = |lang: &'a str, event: ScriptText<'a>| {
            let size = match event {
                ScriptText::Line(s, _) => s.len(),
                ScriptText::Translation(old, new) => old.len() + new.len(),
            };
            budget = budget.checked_sub(size + lang.len() + 64)?;
            events.push((lang, event));
            Some(())
        };
        let mut pending = vec![(root, language, false)];
        let mut seen = HashSet::new();
        while let Some((id, lang, init)) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let Value::Object {
                class,
                state: Some(state),
            } = p.values[id]
            else {
                pending.extend(p.seq(id).iter().rev().map(|&child| (child, lang, init)));
                continue;
            };
            let field = |key| p.field(state, key);
            let text = |key| field(key).and_then(|v| p.text(v));
            let lang = if class.starts_with("Translate") {
                text("language").filter(|s| !s.is_empty()).unwrap_or(lang)
            } else {
                lang
            };
            match class {
                "TranslateString" => {
                    if let (Some(old), Some(new)) = (text("old"), text("new")) {
                        emit(lang, ScriptText::Translation(old, new))?;
                    }
                }
                "Init" | "Translate" | "Label" | "While" => {
                    if let Some(block) = field("block") {
                        pending.push((block, lang, init || class == "Init"));
                    }
                }
                _ if init => (),
                "Say" | "TranslateSay" => {
                    if let Some(what) = text("what") {
                        emit(lang, ScriptText::Line(what, false))?;
                    }
                }
                "Menu" => {
                    if let Some(items) = field("items").filter(|&id| seen.insert(id)) {
                        let start = pending.len();
                        for &item in p.seq(items) {
                            if let [caption, _, block, ..] = p.seq(item) {
                                if let Some(s) = p.text(*caption) {
                                    emit(lang, ScriptText::Line(s, true))?;
                                }
                                pending.push((*block, lang, false));
                            }
                        }
                        pending[start..].reverse();
                    }
                }
                "If" => {
                    if let Some(entries) = field("entries").filter(|&id| seen.insert(id)) {
                        for &entry in p.seq(entries).iter().rev() {
                            if let [_, block] = p.seq(entry) {
                                pending.push((*block, lang, false));
                            }
                        }
                    }
                }
                // Never follow arbitrary state, code, screen definitions or next pointers.
                _ => (),
            }
        }
        Some(events)
    }

    pub fn finish(mut self) -> Languages {
        let tables = std::mem::take(&mut self.translations);
        let mut budget = 64usize << 20;
        'choices: for old in std::mem::take(&mut self.choices) {
            if let Some(table) = tables.get(&old) {
                for (lang, new) in table {
                    let Some(left) = budget.checked_sub(lang.len() + new.len() + 64) else {
                        break 'choices;
                    };
                    budget = left;
                    self.line(lang, new, true);
                }
            }
        }
        self.counts.retain(|_, c| c.total_chars_no_punct > 0);
        let primary = if self.counts.contains_key("") {
            String::new()
        } else {
            self.counts
                .iter()
                .max_by_key(|(_, c)| c.line_count)
                .map(|(lang, _)| lang.clone())
                .unwrap_or_default()
        };
        let counter = self.counts.remove(&primary).unwrap_or_default();
        Languages {
            primary,
            counter,
            others: self.counts,
        }
    }
}

pub(super) struct Languages {
    primary: String,
    pub counter: TextCounter,
    others: BTreeMap<String, TextCounter>,
}

impl Languages {
    pub fn report(&self, result: &mut ScanResult) {
        if self.others.is_empty() && self.primary.is_empty() {
            return;
        }
        let mut jp = None;
        let mut cn = None;
        for (name, c) in std::iter::once((&self.primary, &self.counter)).chain(&self.others) {
            let lang = match name.split('_').next().unwrap_or_default() {
                "ja" | "jp" | "japanese" => DetectedLanguage::Japanese,
                "zh" | "cn" | "chinese" | "schinese" | "tchinese" | "chs" | "cht" => {
                    DetectedLanguage::Chinese
                }
                "en" | "english" => DetectedLanguage::English,
                _ => c.detected_language(),
            };
            let label = if name.is_empty() {
                "base"
            } else {
                name.as_str()
            };
            let total = c.total_chars_no_punct;
            let unique = c.unique_chars_no_punct;
            let primary = if *name == self.primary {
                result.detected_language = lang;
                " (primary)"
            } else {
                ""
            };
            result.notes.push(format!(
                "Ren'Py {label}{primary}: {total} chars, {unique} unique, {} lines",
                c.line_count
            ));
            // Choose one variant for each schema-1 script bucket, preferring
            // the original and then deterministic locale order (zh_cn before zh_tw).
            match lang {
                DetectedLanguage::Japanese if jp.is_none() => jp = Some((total, unique)),
                DetectedLanguage::Chinese if cn.is_none() => cn = Some((total, unique)),
                _ => (),
            }
        }
        if let Some((total, unique)) = jp {
            result.jp_chars_no_punct = total;
            result.unique_jp_chars_no_punct = unique;
        }
        if let Some((total, unique)) = cn {
            result.cn_chars_no_punct = total;
            result.unique_cn_chars_no_punct = unique;
        }
        if jp.is_some() && cn.is_some() {
            result.detected_language = DetectedLanguage::Mixed;
        }
    }
}
