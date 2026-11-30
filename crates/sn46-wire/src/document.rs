//! One `chat.completion` assembled from a cleaned stream (C9). The proxy always streams from the
//! provider (`stream: true` is forced); a customer who asked without streaming gets this document,
//! built from the events [`crate::stream::ProxyStream`] forwarded, so it holds nothing the
//! cleaner would not have let through.
//!
//! Text is joined as written: the content of every delta, and the arguments of every tool call,
//! are appended between one pair of quotes with their escapes as they are. Each piece is a whole
//! JSON string body, so the joined text is one too. Nothing is decoded and nothing re-encoded.
//!
//! One choice only: the router and the proxy both refuse `n` other than 1 (S1, W6).

use sn46_types::json::{self, Elements, Item, KeyBuf, Members, Step};

use crate::classify::EVENT_DEPTH_MAX;
use crate::sse::{SplitError, Splitter};

/// Most tool calls one answer may hold.
pub const TOOL_CALLS_MAX: usize = 128;
/// Most bytes of text one answer may hold: content, refusal, and every part of every tool-call
/// piece (id, type, name, arguments) together, as written. 65,536 output tokens fit many times
/// over; a provider that ignores the output limit cannot grow the document without end (Codex gate
/// pass 1).
pub const TEXT_BYTES_MAX: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssembleError {
    #[error("an event that is not a strict chat chunk")]
    Unreadable,
    #[error("a choice other than the first")]
    SecondChoice,
    #[error("more tool calls than an answer may hold")]
    TooManyToolCalls,
    #[error("more text than an answer may hold")]
    TooLarge,
    #[error("the stream could not be split")]
    Split,
}

impl From<SplitError> for AssembleError {
    fn from(_: SplitError) -> Self {
        Self::Split
    }
}

/// One tool call as it is built: the bytes of its parts, as written. Its `Debug` shows lengths
/// only: names and arguments are customer text.
#[derive(Default, Clone)]
struct ToolCall {
    index: u64,
    /// The JSON string tokens, quotes included; empty when not sent.
    id: Vec<u8>,
    kind: Vec<u8>,
    /// String bodies, joined.
    name: Vec<u8>,
    arguments: Vec<u8>,
}

/// The parts of the document as they arrive. Its `Debug` shows lengths only: content, refusal
/// and tool calls are customer text (AGENTS.md, Codex gate pass 3).
#[derive(Default)]
pub struct Assembler {
    /// JSON tokens as written (string or number), first one wins; empty when not sent.
    id: Vec<u8>,
    created: Vec<u8>,
    model: Vec<u8>,
    /// String bodies of the deltas' `content`, joined; `None` when no delta had any.
    content: Option<Vec<u8>>,
    /// The same for `refusal` (an allowed field: a streaming customer reads it).
    refusal: Option<Vec<u8>>,
    /// Bytes of text taken so far, against [`TEXT_BYTES_MAX`].
    text_bytes: usize,
    tool_calls: Vec<ToolCall>,
    /// The legacy `function_call` (name and arguments joined), when a delta carried one.
    function_call: Option<ToolCall>,
    /// The last non-null finish reason, as written.
    finish_reason: Vec<u8>,
    /// The last usage object, as written.
    usage: Vec<u8>,
}

impl std::fmt::Debug for ToolCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolCall")
            .field("index", &self.index)
            .field("id_bytes", &self.id.len())
            .field("name_bytes", &self.name.len())
            .field("arguments_bytes", &self.arguments.len())
            .finish()
    }
}

impl std::fmt::Debug for Assembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assembler")
            .field("content_bytes", &self.content.as_ref().map(Vec::len))
            .field("refusal_bytes", &self.refusal.as_ref().map(Vec::len))
            .field("tool_calls", &self.tool_calls)
            .field("function_call", &self.function_call)
            .field("text_bytes", &self.text_bytes)
            .field("has_usage", &!self.usage.is_empty())
            .finish_non_exhaustive()
    }
}

/// The JSON string token at `at`, quotes included, and its body.
fn string_at(d: &[u8], at: usize) -> Option<(&[u8], &[u8])> {
    let quoted = json::string(d, at)?;
    let token = d.get(at..quoted.end)?;
    let body = d.get(at.checked_add(1)?..quoted.end.checked_sub(1)?)?;
    Some((token, body))
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds a cleaned stream (whole events), as the proxy stream wrote it.
    pub fn stream(&mut self, cleaned: &[u8]) -> Result<(), AssembleError> {
        let mut splitter = Splitter::new(cleaned.len().saturating_add(1));
        let mut failed = None;
        let mut take = |event: crate::sse::Event<'_>| {
            if failed.is_some() {
                return;
            }
            if let Some(data) = event.data
                && let Err(error) = self.event(data)
            {
                failed = Some(error);
            }
        };
        splitter.feed(cleaned, &mut take)?;
        splitter.finish(&mut take)?;
        failed.map_or(Ok(()), Err)
    }

    /// Feeds the data of one cleaned event. `[DONE]` is skipped.
    pub fn event(&mut self, data: &[u8]) -> Result<(), AssembleError> {
        let (_, d) = crate::classify::trim_json(data);
        if d == b"[DONE]" {
            return Ok(());
        }
        let mut members = Members::open(d, 0).ok_or(AssembleError::Unreadable)?;
        let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
        // Bounded by the event: every member consumes bytes of it.
        loop {
            let member = match members.next().ok_or(AssembleError::Unreadable)? {
                Step::End(_) => return Ok(()),
                Step::Member(member) => member,
            };
            let at = member.value;
            let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(1))
                .ok_or(AssembleError::Unreadable)?;
            let value = d.get(at..end).ok_or(AssembleError::Unreadable)?;
            match json::key_name(d, &member, &mut buffer) {
                b"id" if self.id.is_empty() && json::null(d, at).is_none() => {
                    self.id = value.to_vec();
                }
                b"created" if self.created.is_empty() && json::count(d, at).is_some() => {
                    self.created = value.to_vec();
                }
                b"model" if self.model.is_empty() && json::string(d, at).is_some() => {
                    self.model = value.to_vec();
                }
                b"usage" if json::null(d, at).is_none() && d.get(at) == Some(&b'{') => {
                    self.usage = value.to_vec();
                }
                b"choices" => self.choices(d, at)?,
                _ => {}
            }
            members.keep(end);
        }
    }

    fn choices(&mut self, d: &[u8], at: usize) -> Result<(), AssembleError> {
        let mut elements = Elements::open(d, at).ok_or(AssembleError::Unreadable)?;
        // Bounded by the event: every element consumes bytes of it.
        loop {
            match elements.next().ok_or(AssembleError::Unreadable)? {
                Item::End(_) => return Ok(()),
                Item::At(element) => {
                    let end = self.choice(d, element)?;
                    elements.advance(end);
                }
            }
        }
    }

    /// One choice: its index must be 0 (or absent). Returns its end.
    fn choice(&mut self, d: &[u8], at: usize) -> Result<usize, AssembleError> {
        let mut members = Members::open(d, at).ok_or(AssembleError::Unreadable)?;
        let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
        // Bounded by the event: every member consumes bytes of it.
        loop {
            let member = match members.next().ok_or(AssembleError::Unreadable)? {
                Step::End(after) => return Ok(after),
                Step::Member(member) => member,
            };
            let value = member.value;
            let end = json::skip(d, value, EVENT_DEPTH_MAX.saturating_sub(3))
                .ok_or(AssembleError::Unreadable)?;
            match json::key_name(d, &member, &mut buffer) {
                b"index" if json::count(d, value).is_some_and(|index| index != 0) => {
                    return Err(AssembleError::SecondChoice);
                }
                b"finish_reason" if json::string(d, value).is_some() => {
                    self.finish_reason = d.get(value..end).unwrap_or(&[]).to_vec();
                }
                b"delta" if d.get(value) == Some(&b'{') => self.delta(d, value)?,
                _ => {}
            }
            members.keep(end);
        }
    }

    fn delta(&mut self, d: &[u8], at: usize) -> Result<(), AssembleError> {
        let mut members = Members::open(d, at).ok_or(AssembleError::Unreadable)?;
        let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
        // Bounded by the event: every member consumes bytes of it.
        loop {
            let member = match members.next().ok_or(AssembleError::Unreadable)? {
                Step::End(_) => return Ok(()),
                Step::Member(member) => member,
            };
            let value = member.value;
            let end = json::skip(d, value, EVENT_DEPTH_MAX.saturating_sub(4))
                .ok_or(AssembleError::Unreadable)?;
            match json::key_name(d, &member, &mut buffer) {
                b"content" => {
                    if let Some((_, body)) = string_at(d, value) {
                        self.take_text(body.len())?;
                        self.content.get_or_insert_with(Vec::new).extend_from_slice(body);
                    }
                }
                b"refusal" => {
                    if let Some((_, body)) = string_at(d, value) {
                        self.take_text(body.len())?;
                        self.refusal.get_or_insert_with(Vec::new).extend_from_slice(body);
                    }
                }
                b"tool_calls" if d.get(value) == Some(&b'[') => self.tool_calls(d, value)?,
                b"function_call" if d.get(value) == Some(&b'{') => {
                    let call = self.function_call.get_or_insert_with(ToolCall::default);
                    let before = call.name.len().saturating_add(call.arguments.len());
                    function(d, value, call)?;
                    let after = call.name.len().saturating_add(call.arguments.len());
                    self.take_text(after.saturating_sub(before))?;
                }
                _ => {}
            }
            members.keep(end);
        }
    }

    fn tool_calls(&mut self, d: &[u8], at: usize) -> Result<(), AssembleError> {
        let mut elements = Elements::open(d, at).ok_or(AssembleError::Unreadable)?;
        // Bounded by the event: every element consumes bytes of it.
        loop {
            match elements.next().ok_or(AssembleError::Unreadable)? {
                Item::End(_) => return Ok(()),
                Item::At(element) => {
                    let end = json::skip(d, element, EVENT_DEPTH_MAX.saturating_sub(5))
                        .ok_or(AssembleError::Unreadable)?;
                    if d.get(element) == Some(&b'{') {
                        self.tool_call(d, element)?;
                    }
                    elements.advance(end);
                }
            }
        }
    }

    /// One piece of a tool call, written straight into the call with the same index: only a
    /// new call allocates (Codex gate pass 7). Every part the piece brings counts against
    /// [`TEXT_BYTES_MAX`], its id and type too (pass 4); the check comes once the piece is in,
    /// so a refused document went at most one event past the bound.
    fn tool_call(&mut self, d: &[u8], at: usize) -> Result<(), AssembleError> {
        let index = piece_index(d, at)?;
        let slot = match self.tool_calls.iter().position(|call| call.index == index) {
            Some(slot) => slot,
            None => {
                if self.tool_calls.len() >= TOOL_CALLS_MAX {
                    return Err(AssembleError::TooManyToolCalls);
                }
                self.tool_calls.push(ToolCall { index, ..ToolCall::default() });
                self.tool_calls.len().saturating_sub(1)
            }
        };
        let call = self.tool_calls.get_mut(slot).ok_or(AssembleError::Unreadable)?;
        let taken = append_piece(d, at, call)?;
        self.take_text(taken)
    }

    /// Counts `bytes` more text against [`TEXT_BYTES_MAX`].
    fn take_text(&mut self, bytes: usize) -> Result<(), AssembleError> {
        let total = self.text_bytes.saturating_add(bytes);
        if total > TEXT_BYTES_MAX {
            return Err(AssembleError::TooLarge);
        }
        self.text_bytes = total;
        Ok(())
    }

    /// The document: appended to `out`.
    pub fn finish(&self, out: &mut Vec<u8>) {
        let before = out.len();
        out.push(b'{');
        for (key, value) in
            [(&b"id"[..], &self.id), (b"created", &self.created), (b"model", &self.model)]
        {
            if !value.is_empty() {
                member(out, key, value);
                out.push(b',');
            }
        }
        out.extend_from_slice(b"\"object\":\"chat.completion\",\"choices\":[{\"index\":0,");
        out.extend_from_slice(b"\"message\":{\"role\":\"assistant\",\"content\":");
        match &self.content {
            Some(body) => quoted(out, body),
            None => out.extend_from_slice(b"null"),
        }
        if let Some(refusal) = &self.refusal {
            out.extend_from_slice(b",\"refusal\":");
            quoted(out, refusal);
        }
        if let Some(call) = &self.function_call {
            out.extend_from_slice(b",\"function_call\":{\"name\":");
            quoted(out, &call.name);
            out.extend_from_slice(b",\"arguments\":");
            quoted(out, &call.arguments);
            out.push(b'}');
        }
        if !self.tool_calls.is_empty() {
            out.extend_from_slice(b",\"tool_calls\":[");
            for (n, call) in self.tool_calls.iter().enumerate() {
                if n > 0 {
                    out.push(b',');
                }
                tool_call_json(out, call);
            }
            out.push(b']');
        }
        out.extend_from_slice(b"},\"finish_reason\":");
        if self.finish_reason.is_empty() {
            out.extend_from_slice(b"null");
        } else {
            out.extend_from_slice(&self.finish_reason);
        }
        out.extend_from_slice(b"}]");
        if !self.usage.is_empty() {
            out.push(b',');
            member(out, b"usage", &self.usage);
        }
        out.push(b'}');
        debug_assert!(out.len() > before);
    }
}

/// The `index` of a tool call piece (0 when absent), in a pass of its own: where the piece goes
/// is known before anything is written.
fn piece_index(d: &[u8], at: usize) -> Result<u64, AssembleError> {
    let mut members = Members::open(d, at).ok_or(AssembleError::Unreadable)?;
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    let mut index = 0;
    // Bounded by the event: every member consumes bytes of it.
    loop {
        let member = match members.next().ok_or(AssembleError::Unreadable)? {
            Step::End(_) => return Ok(index),
            Step::Member(member) => member,
        };
        let end = json::skip(d, member.value, EVENT_DEPTH_MAX.saturating_sub(6))
            .ok_or(AssembleError::Unreadable)?;
        if json::key_name(d, &member, &mut buffer) == b"index" {
            index = json::count(d, member.value).unwrap_or(0);
        }
        members.keep(end);
    }
}

/// Appends a piece's parts to `call`: the first id and type, every name and arguments text.
/// Returns the bytes the piece brought.
fn append_piece(d: &[u8], at: usize, call: &mut ToolCall) -> Result<usize, AssembleError> {
    let mut members = Members::open(d, at).ok_or(AssembleError::Unreadable)?;
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    let mut taken: usize = 0;
    // Bounded by the event: every member consumes bytes of it.
    loop {
        let member = match members.next().ok_or(AssembleError::Unreadable)? {
            Step::End(_) => return Ok(taken),
            Step::Member(member) => member,
        };
        let value = member.value;
        let end = json::skip(d, value, EVENT_DEPTH_MAX.saturating_sub(6))
            .ok_or(AssembleError::Unreadable)?;
        let token = string_at(d, value).map(|(token, _)| token);
        match (json::key_name(d, &member, &mut buffer), token) {
            (b"id", Some(token)) => {
                taken = taken.saturating_add(token.len());
                if call.id.is_empty() {
                    call.id.extend_from_slice(token);
                }
            }
            (b"type", Some(token)) => {
                taken = taken.saturating_add(token.len());
                if call.kind.is_empty() {
                    call.kind.extend_from_slice(token);
                }
            }
            (b"function", _) if d.get(value) == Some(&b'{') => {
                let before = call.name.len().saturating_add(call.arguments.len());
                function(d, value, call)?;
                let after = call.name.len().saturating_add(call.arguments.len());
                taken = taken.saturating_add(after.saturating_sub(before));
            }
            _ => {}
        }
        members.keep(end);
    }
}

/// The name and arguments of a tool call piece.
fn function(d: &[u8], at: usize, piece: &mut ToolCall) -> Result<(), AssembleError> {
    let mut members = Members::open(d, at).ok_or(AssembleError::Unreadable)?;
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    // Bounded by the event: every member consumes bytes of it.
    loop {
        let member = match members.next().ok_or(AssembleError::Unreadable)? {
            Step::End(_) => return Ok(()),
            Step::Member(member) => member,
        };
        let value = member.value;
        let end = json::skip(d, value, EVENT_DEPTH_MAX.saturating_sub(7))
            .ok_or(AssembleError::Unreadable)?;
        let body = string_at(d, value).map(|(_, body)| body).unwrap_or(&[]);
        match json::key_name(d, &member, &mut buffer) {
            b"name" => piece.name.extend_from_slice(body),
            b"arguments" => piece.arguments.extend_from_slice(body),
            _ => {}
        }
        members.keep(end);
    }
}

fn member(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    out.push(b'"');
    out.extend_from_slice(key);
    out.extend_from_slice(b"\":");
    out.extend_from_slice(value);
}

fn quoted(out: &mut Vec<u8>, body: &[u8]) {
    out.push(b'"');
    out.extend_from_slice(body);
    out.push(b'"');
}

fn tool_call_json(out: &mut Vec<u8>, call: &ToolCall) {
    out.push(b'{');
    if !call.id.is_empty() {
        member(out, b"id", &call.id);
        out.push(b',');
    }
    out.extend_from_slice(b"\"type\":");
    if call.kind.is_empty() {
        out.extend_from_slice(b"\"function\"");
    } else {
        out.extend_from_slice(&call.kind);
    }
    out.extend_from_slice(b",\"function\":{\"name\":");
    quoted(out, &call.name);
    out.extend_from_slice(b",\"arguments\":");
    quoted(out, &call.arguments);
    out.extend_from_slice(b"}}");
}
