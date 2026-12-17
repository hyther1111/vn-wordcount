//! Data-only pickle subset shared by RPA indexes and compiled scripts.
//! References are arena indices. Memo aliases see later mutations, cycles need
//! no recursion, and a GET never copies a tree. No imports or calls are made.

use flate2::{Decompress, FlushDecompress, Status};
use std::collections::HashMap;

pub type Id = usize;
const MAX_VALUES: usize = 2_000_000;
const MAX_BYTES: usize = 64 << 20;

pub fn inflate(input: &[u8]) -> Option<Vec<u8>> {
    let mut z = Decompress::new(true);
    let mut bytes = Vec::new();
    let mut buf = [0; 16384];
    loop {
        let before = z.total_in() as usize;
        let status = z
            .decompress(&input[before..], &mut buf, FlushDecompress::None)
            .ok()?;
        let n = z.total_out() as usize - bytes.len();
        if bytes.len() + n > MAX_BYTES {
            return None;
        }
        bytes.extend_from_slice(&buf[..n]);
        if status == Status::StreamEnd {
            return Some(bytes);
        }
        if n == 0 && before == z.total_in() as usize {
            return None;
        }
    }
}

pub enum Value<'a> {
    Other,
    Int(u64),
    Bytes(&'a [u8]),
    Seq(Vec<Id>),
    Dict(Vec<Id>),
    Class(&'a str),
    Object { class: &'a str, state: Option<Id> },
}

pub struct Pickle<'a> {
    pub values: Vec<Value<'a>>,
    pub root: Id,
}

impl<'a> Pickle<'a> {
    pub fn seq(&self, id: Id) -> &[Id] {
        match &self.values[id] {
            Value::Seq(v) => v,
            _ => &[],
        }
    }

    pub fn bytes(&self, id: Id) -> Option<&'a [u8]> {
        match self.values[id] {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn text(&self, id: Id) -> Option<&'a str> {
        std::str::from_utf8(self.bytes(id)?).ok()
    }

    pub fn field(&self, state: Id, key: &str) -> Option<Id> {
        // __getstate__ can return a dict or a (dict, slotdict) pair.
        let dicts = match &self.values[state] {
            Value::Seq(items) if items.len() == 2 => items.as_slice(),
            _ => std::slice::from_ref(&state),
        };
        for &id in dicts.iter().rev() {
            if let Value::Dict(fields) = &self.values[id] {
                for pair in fields.rchunks_exact(2) {
                    if self.bytes(pair[0]) == Some(key.as_bytes()) {
                        return Some(pair[1]);
                    }
                }
            }
        }
        None
    }
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = input.split_at_checked(n)?;
    *input = tail;
    Some(head)
}

fn number(input: &mut &[u8], n: usize) -> Option<usize> {
    let mut buf = [0; 8];
    buf[..n].copy_from_slice(take(input, n)?);
    usize::try_from(u64::from_le_bytes(buf)).ok()
}

fn line<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = memchr::memchr(b'\n', input)?;
    Some(&take(input, n + 1)?[..n])
}

fn class<'a>(module: &[u8], name: &'a [u8]) -> Value<'a> {
    if module == b"renpy.ast" {
        Value::Class(std::str::from_utf8(name).unwrap_or_default())
    } else {
        Value::Other
    }
}

pub fn parse(mut input: &[u8]) -> Option<Pickle<'_>> {
    use Value::*;
    let mut p = Pickle {
        values: Vec::new(),
        root: 0,
    };
    let mut stack = Vec::<Id>::new();
    let mut marks = Vec::new();
    let mut memo = HashMap::<usize, Id>::new();
    let mut frame_end = None;
    let mut refs = 0;
    while !input.is_empty() {
        if p.values.len() >= MAX_VALUES
            || refs >= MAX_VALUES * 4
            || marks.len() > 4096
            || memo.len() > MAX_VALUES
        {
            return None;
        }
        if let Some(end) = frame_end {
            if input.len() < end {
                return None;
            }
            if input.len() == end {
                frame_end = None;
            }
        }
        let op = take(&mut input, 1)?[0];
        let value = match op {
            0x80 => {
                if number(&mut input, 1)? > 5 {
                    return None;
                }
                continue;
            }
            0x95 => {
                if frame_end.is_some() {
                    return None;
                }
                let size = number(&mut input, 8)?;
                frame_end = Some(input.len().checked_sub(size)?);
                continue;
            }
            b'.' => {
                if !marks.is_empty()
                    || stack.len() != 1
                    || frame_end.is_some_and(|end| end != input.len())
                {
                    return None;
                }
                p.root = stack.pop()?;
                return Some(p);
            }
            b'(' => {
                marks.push(stack.len());
                continue;
            }
            b'0' => {
                if marks.last() == Some(&stack.len()) {
                    marks.pop();
                } else {
                    stack.pop()?;
                }
                continue;
            }
            b'1' => {
                stack.truncate(marks.pop()?);
                continue;
            }
            b'2' => {
                stack.push(*stack.last()?);
                refs += 1;
                continue;
            }
            b'p' | b'q' | b'r' | 0x94 | b'g' | b'h' | b'j' => {
                let key = match op {
                    b'p' | b'g' => std::str::from_utf8(line(&mut input)?).ok()?.parse().ok()?,
                    b'q' | b'h' => number(&mut input, 1)?,
                    0x94 => memo.len(),
                    _ => number(&mut input, 4)?,
                };
                if matches!(op, b'g' | b'h' | b'j') {
                    stack.push(*memo.get(&key)?);
                    refs += 1;
                } else {
                    memo.insert(key, *stack.last()?);
                }
                continue;
            }
            b'N' | 0x88 | 0x89 => Other,
            b'G' => {
                take(&mut input, 8)?;
                Other
            }
            b'F' => {
                line(&mut input)?;
                Other
            }
            b'K' | b'M' | b'J' => Int(number(
                &mut input,
                match op {
                    b'K' => 1,
                    b'M' => 2,
                    _ => 4,
                },
            )? as u64),
            b'I' | b'L' => std::str::from_utf8(line(&mut input)?)
                .ok()?
                .trim_end_matches('L')
                .parse()
                .map(Int)
                .unwrap_or(Other),
            0x8a | 0x8b => {
                let n = number(&mut input, if op == 0x8a { 1 } else { 4 })?;
                if n <= 8 {
                    Int(number(&mut input, n)? as u64)
                } else {
                    take(&mut input, n)?;
                    Other
                }
            }
            b'S' | b'V' => {
                let s = line(&mut input)?;
                Bytes(if op == b'S' && s.len() >= 2 {
                    &s[1..s.len() - 1]
                } else {
                    s
                })
            }
            b'U' | b'C' | 0x8c | b'X' | b'B' | b'T' | 0x8d | 0x8e | 0x96 => {
                let width = match op {
                    b'U' | b'C' | 0x8c => 1,
                    b'X' | b'B' | b'T' => 4,
                    _ => 8,
                };
                let n = number(&mut input, width)?;
                Bytes(take(&mut input, n)?)
            }
            b'}' => Dict(Vec::new()),
            b']' | b')' | 0x8f => Seq(Vec::new()),
            b'l' | b't' | b'd' | 0x91 | 0x85..=0x87 => {
                let start = if (0x85..=0x87).contains(&op) {
                    stack.len().checked_sub((op - 0x84) as usize)?
                } else {
                    marks.pop()?
                };
                if start > stack.len() {
                    return None;
                }
                let items = stack.split_off(start);
                if op == b'd' {
                    if items.len() % 2 != 0 {
                        return None;
                    }
                    Dict(items)
                } else {
                    Seq(items)
                }
            }
            b'a' | b'e' | b's' | b'u' | 0x90 => {
                let start = match op {
                    b'a' => stack.len().checked_sub(1)?,
                    b's' => stack.len().checked_sub(2)?,
                    _ => marks.pop()?,
                };
                if start > stack.len() {
                    return None;
                }
                let target = *stack.get(start.checked_sub(1)?)?;
                match &mut p.values[target] {
                    Dict(items) if matches!(op, b's' | b'u') && (stack.len() - start) % 2 == 0 => {
                        items.extend(stack.drain(start..))
                    }
                    Seq(items) if matches!(op, b'a' | b'e' | 0x90) => {
                        items.extend(stack.drain(start..))
                    }
                    // Opaque custom containers such as defaultdict.
                    Object { .. } => stack.truncate(start),
                    _ => return None,
                }
                continue;
            }
            b'c' => class(line(&mut input)?, line(&mut input)?),
            0x93 => {
                let name = p.bytes(stack.pop()?)?;
                class(p.bytes(stack.pop()?)?, name)
            }
            // NEWOBJ, NEWOBJ_EX and REDUCE are inert records. Never resolve a callable.
            0x81 | 0x92 | b'R' => {
                if op == 0x92 {
                    stack.pop()?;
                }
                stack.pop()?;
                let class = match p.values[stack.pop()?] {
                    Class(name) => name,
                    _ => "",
                };
                Object { class, state: None }
            }
            b'b' => {
                let id = stack.pop()?;
                let Object { state, .. } = &mut p.values[*stack.last()?] else {
                    return None;
                };
                *state = Some(id);
                continue;
            }
            _ => return None,
        };
        stack.push(p.values.len());
        refs += 1;
        p.values.push(value);
    }
    None
}
