//! What one event means, read from the strict tree. The rules are those of `sn46_wire::classify`, written a
//! second time against a general parser.

use sn46_types::units::{TokenCounts, Tokens};
use sn46_wire::classify::{Signal, UsageError, UsageSeen};

use crate::tree::{self, Entry, Node};

pub const DEPTH_MAX: u32 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub signal: Signal,
    pub unreadable: bool,
    pub usage: UsageSeen,
    pub finished: bool,
    /// The first top-level `model` string, decoded.
    pub model: Option<String>,
    pub visible_chars: u32,
    pub reasoning_chars: u32,
    pub tool_calls_bytes: u32,
}

impl Read {
    fn plain(signal: Signal, unreadable: bool) -> Self {
        Self { signal, unreadable, usage: UsageSeen::Absent, finished: false, model: None, visible_chars: 0, reasoning_chars: 0, tool_calls_bytes: 0 }
    }
}

fn once<'a>(entries: &'a [Entry], key: &str) -> Result<Option<&'a Entry>, ()> {
    let mut found = entries.iter().filter(|e| e.key == key);
    let first = found.next();
    if found.next().is_some() { Err(()) } else { Ok(first) }
}

/// `Ok(None)` for null or absent, the string for a string, `Err` for anything else or a duplicate.
fn text<'a>(entries: &'a [Entry], key: &str) -> Result<Option<&'a str>, ()> {
    match once(entries, key)?.map(|e| &e.value) {
        None | Some(Node::Null) => Ok(None),
        Some(Node::Str(s)) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

fn chars(s: &str) -> u32 {
    s.chars().count() as u32
}

fn delta(entries: &[Entry], read: &mut Read, token: &mut bool) -> Result<(), ()> {
    let content = text(entries, "content")?;
    let reasoning_content = text(entries, "reasoning_content")?;
    let reasoning = text(entries, "reasoning")?;
    for s in [content, reasoning_content, reasoning].into_iter().flatten() {
        *token |= !s.is_empty();
    }
    read.visible_chars += content.map_or(0, chars);
    read.reasoning_chars += reasoning_content.or(reasoning).map_or(0, chars);
    match once(entries, "tool_calls")? {
        None => {}
        Some(e) => match &e.value {
            Node::Null => {}
            Node::Arr(calls) => {
                if !calls.is_empty() {
                    *token = true;
                    read.tool_calls_bytes += (e.value_end - e.value_at) as u32;
                }
            }
            _ => return Err(()),
        },
    }
    Ok(())
}

fn count(entries: &[Entry], key: &str, flaws: &mut (bool, bool)) -> Option<u64> {
    let mut found = entries.iter().filter(|e| e.key == key);
    let first = found.next()?;
    flaws.0 |= found.next().is_some();
    match &first.value {
        Node::Null => None,
        Node::Num(n) if n.bytes().all(|b| b.is_ascii_digit()) => {
            let value = n.parse::<u64>().ok();
            flaws.1 |= value.is_none();
            value
        }
        _ => {
            flaws.1 = true;
            None
        }
    }
}

fn details(entries: &[Entry], key: &str, inner: &str, flaws: &mut (bool, bool)) -> Option<u64> {
    let mut found = entries.iter().filter(|e| e.key == key);
    let first = found.next()?;
    flaws.0 |= found.next().is_some();
    match &first.value {
        Node::Null => None,
        Node::Obj(members) => count(members, inner, flaws),
        _ => {
            flaws.1 = true;
            None
        }
    }
}

/// The counts of a usage object. Flaws are reported most basic first: duplicate, not a count, missing,
/// disagreeing spellings, impossible.
pub fn usage(entries: &[Entry]) -> Result<Tokens, UsageError> {
    let mut flaws = (false, false);
    let prompt = count(entries, "prompt_tokens", &mut flaws);
    let completion = count(entries, "completion_tokens", &mut flaws);
    let vendor = count(entries, "prompt_cache_hit_tokens", &mut flaws);
    let standard = details(entries, "prompt_tokens_details", "cached_tokens", &mut flaws);
    let reasoning = details(entries, "completion_tokens_details", "reasoning_tokens", &mut flaws);
    if flaws.0 {
        return Err(UsageError::Duplicate);
    }
    if flaws.1 {
        return Err(UsageError::NotACount);
    }
    let (Some(prompt), Some(completion)) = (prompt, completion) else { return Err(UsageError::Missing) };
    let cached = match (standard, vendor) {
        (Some(standard), Some(vendor)) if standard != vendor => return Err(UsageError::CachedDisagree { standard, vendor }),
        (Some(standard), _) => standard,
        (None, vendor) => vendor.unwrap_or(0),
    };
    let counts = TokenCounts { prompt, cached, completion, reasoning: reasoning.unwrap_or(0) };
    Tokens::new(counts).map_err(|_| UsageError::Impossible(counts))
}

fn chunk(top: &[Entry]) -> Result<Read, ()> {
    let mut read = Read::plain(Signal::Other, false);
    let (mut token, mut terminal) = (false, false);
    if let Some(entry) = once(top, "choices")? {
        let Node::Arr(choices) = &entry.value else { return Err(()) };
        for choice in choices {
            let Node::Obj(members) = choice else { return Err(()) };
            read.finished |= text(members, "finish_reason")?.is_some();
            // A message is an object or null, every time it occurs.
            if members.iter().any(|e| e.key == "message" && !matches!(e.value, Node::Obj(_) | Node::Null)) {
                return Err(());
            }
            match once(members, "delta")?.map(|e| &e.value) {
                None | Some(Node::Null) => {}
                Some(Node::Obj(d)) => delta(d, &mut read, &mut token)?,
                Some(_) => return Err(()),
            }
        }
    }
    terminal |= read.finished;
    let error = once(top, "error")?.is_some_and(|e| e.value != Node::Null);
    match once(top, "usage")?.map(|e| &e.value) {
        None | Some(Node::Null) => {}
        Some(Node::Obj(members)) => {
            terminal = true;
            read.usage = UsageSeen::Object(usage(members));
        }
        Some(_) => {
            terminal = true;
            read.usage = UsageSeen::NotAnObject;
        }
    }
    read.model = top.iter().filter(|e| e.key == "model").find_map(|e| e.value.as_str()).map(str::to_owned);
    read.signal = match (error, token, terminal) {
        (true, _, _) => Signal::Error,
        (false, true, true) => Signal::TokenTerminal,
        (false, true, false) => Signal::Token,
        (false, false, true) => Signal::Terminal,
        (false, false, false) => Signal::Other,
    };
    Ok(read)
}

/// Reads the data of one event.
pub fn read(data: &[u8]) -> Read {
    let trimmed = json_trimmed(data);
    if trimmed == b"[DONE]" {
        return Read::plain(Signal::Done, false);
    }
    let Some(Node::Obj(top)) = tree::parse(trimmed, DEPTH_MAX) else { return Read::plain(Signal::Other, true) };
    chunk(&top).unwrap_or(Read::plain(Signal::Other, true))
}

/// Why v1 may read an event differently from the strict reading: the documented leniencies of
/// `relaycore::sse::classify` (serde skipping values it does not need, and serde's derive reading a struct from an
/// array by position).
pub fn v1_leniency(data: &[u8]) -> Option<&'static str> {
    if json_trimmed(data) != data.trim_ascii() {
        return Some("a form feed around the data, which v1 trims and JSON does not read");
    }
    if message_not_an_object(data) {
        return Some("a message that is neither object nor null, which v1 skips");
    }
    let trimmed = data.trim_ascii();
    let Ok(text) = std::str::from_utf8(trimmed) else { return Some("invalid UTF-8 in a skipped string") };
    let depth = text.bytes().fold((0i64, 0i64), |(now, max), b| match b {
        b'{' | b'[' => (now + 1, max.max(now + 1)),
        b'}' | b']' => (now - 1, max),
        _ => (now, max),
    });
    if depth.1 > i64::from(DEPTH_MAX) {
        return Some("nesting deeper than the limit");
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("\\ud") {
        return Some("a lone surrogate in a skipped string");
    }
    // serde's derive reads a struct from a JSON array, field by field: the chunk, a choice or a delta.
    if text.starts_with('[') || text.contains('[') && positional(trimmed) {
        return Some("an array read as a struct by position");
    }
    None
}

fn positional(data: &[u8]) -> bool {
    let Some(node) = tree::parse(data, DEPTH_MAX) else { return false };
    let Node::Obj(top) = &node else { return matches!(node, Node::Arr(_)) };
    top.iter().filter(|e| e.key == "choices").any(|e| match &e.value {
        Node::Arr(choices) => choices.iter().any(|choice| match choice {
            Node::Arr(_) => true,
            Node::Obj(members) => members.iter().any(|m| m.key == "delta" && matches!(m.value, Node::Arr(_))),
            _ => false,
        }),
        _ => false,
    })
}

/// JSON's whitespace only (RFC 8259: space, tab, LF, CR), written out apart from the walker's.
fn json_trimmed(data: &[u8]) -> &[u8] {
    let json_space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
    let start = data.iter().position(|b| !json_space(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !json_space(b)).map_or(start, |at| at + 1);
    &data[start..end]
}

/// Whether some choice holds a `message` that is neither an object nor null (v1's serde skips the value).
fn message_not_an_object(data: &[u8]) -> bool {
    let Some(Node::Obj(top)) = tree::parse(json_trimmed(data), DEPTH_MAX) else { return false };
    top.iter().filter(|e| e.key == "choices").filter_map(|e| match &e.value {
        Node::Arr(choices) => Some(choices),
        _ => None,
    }).flatten().filter_map(|choice| choice.entries()).flatten().any(|e| e.key == "message" && !matches!(e.value, Node::Obj(_) | Node::Null))
}
