//! The request rewrite as parse, edit, serialise, and the questions a provider-side parser would answer about
//! the result.

use sn46_wire::rewrite::{LimitKey, REASONING_KEYS};

use crate::tree::{self, Entry, Node};

pub const DEPTH_MAX: u32 = 64;
pub const BODY_BYTES_MAX: usize = 17 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Spec<'a> {
    pub upstream_model: &'a str,
    pub limit_key: LimitKey,
    pub remove: &'a [&'a str],
    pub max_tokens: u32,
    pub stream: bool,
    /// S2: when given, the only other top-level keys kept.
    pub allow: Option<&'a [&'a str]>,
    /// O13: the provider's largest body.
    pub body_bytes_max: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    TooLarge,
    Malformed,
    MissingModel,
    DuplicateKey,
    TooManyFields,
    NotOneChoice,
}

/// S7.
pub const TOP_FIELDS_MAX: usize = 256;
pub const FIELDS_MAX: usize = 100_000;

pub const FORCED: &[&str] = &["reasoning", "max_tokens", "max_completion_tokens", "stream", "stream_options"];
pub const GUARDED: &[&str] = &["messages", "n", "prompt_cache_key"];

/// The key as a parser that ignores case and separators could read it; `None` when it cannot look like an ASCII
/// key. Written with the standard library's case tables, independently of the fast code's four-entry table.
pub fn fold(key: &str) -> Option<String> {
    let mut out = String::new();
    for c in key.chars() {
        if c.is_ascii() {
            if c.is_ascii_alphanumeric() {
                out.push(c.to_ascii_lowercase());
            }
            continue;
        }
        // U+0130 lowercases to `i` plus a combining dot; its one-character (simple) lower case is `i`.
        if c == '\u{130}' {
            out.push('i');
            continue;
        }
        let single = |mapped: Vec<char>| (mapped.len() == 1 && mapped[0].is_ascii_alphabetic()).then(|| mapped[0]);
        let ascii = single(c.to_lowercase().collect()).or(single(c.to_uppercase().collect()))?;
        out.push(ascii.to_ascii_lowercase());
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    Keep,
    Model,
    Forced,
    Remove,
    Guarded,
    Lookalike,
    /// Left out by the allow list.
    NotAllowed,
}

/// What becomes of a top-level member with this (decoded) key.
pub fn fate(key: &str, remove: &[&str], allow: Option<&[&str]>) -> Fate {
    match rule(key, remove) {
        Fate::Keep if allow.is_some_and(|allow| !allow.contains(&key)) => Fate::NotAllowed,
        fate => fate,
    }
}

fn rule(key: &str, remove: &[&str]) -> Fate {
    if key == "model" {
        return Fate::Model;
    }
    if FORCED.contains(&key) {
        return Fate::Forced;
    }
    if GUARDED.contains(&key) {
        return Fate::Guarded;
    }
    if REASONING_KEYS.contains(&key) || remove.contains(&key) {
        return Fate::Remove;
    }
    // A reader that compares keys as C strings stops at a NUL; no client sends control characters in a key.
    if key.chars().any(|c| c.is_ascii_control()) {
        return Fate::Lookalike;
    }
    let known = ["model"].iter().chain(FORCED).chain(GUARDED).chain(REASONING_KEYS).chain(remove);
    match fold(key) {
        Some(folded) if known.clone().any(|k| fold(k).as_deref() == Some(&folded)) => Fate::Lookalike,
        _ => Fate::Keep,
    }
}

/// The members we write after the customer's.
pub fn tail(spec: Spec<'_>) -> Vec<Vec<u8>> {
    let mut members = vec![br#""reasoning":{"enabled":false}"#.to_vec()];
    if matches!(spec.limit_key, LimitKey::MaxTokens | LimitKey::Both) {
        members.push(format!(r#""max_tokens":{}"#, spec.max_tokens).into_bytes());
    }
    if matches!(spec.limit_key, LimitKey::MaxCompletionTokens | LimitKey::Both) {
        members.push(format!(r#""max_completion_tokens":{}"#, spec.max_tokens).into_bytes());
    }
    members.push(format!(r#""stream":{}"#, spec.stream).into_bytes());
    if spec.stream {
        members.push(br#""stream_options":{"include_usage":true}"#.to_vec());
    }
    members
}

/// The members of the rewritten body, each as its bytes (`"key":value`), in order.
pub fn rewritten_members(body: &[u8], spec: Spec<'_>) -> Result<Vec<Vec<u8>>, Refused> {
    if body.len() > BODY_BYTES_MAX.min(spec.body_bytes_max) {
        return Err(Refused::TooLarge);
    }
    let Some(Node::Obj(entries)) = tree::parse(body, DEPTH_MAX) else { return Err(Refused::Malformed) };
    let mut members = Vec::new();
    let mut model = false;
    let mut guarded = Vec::new();
    for entry in &entries {
        match fate(&entry.key, spec.remove, spec.allow) {
            Fate::Keep => members.push(body[entry.key_at..entry.value_end].to_vec()),
            Fate::Guarded => {
                if guarded.contains(&entry.key) {
                    return Err(Refused::DuplicateKey);
                }
                guarded.push(entry.key.clone());
                members.push(body[entry.key_at..entry.value_end].to_vec());
            }
            Fate::Model if !model => {
                model = true;
                members.push(format!(r#""model":"{}""#, spec.upstream_model).into_bytes());
            }
            Fate::Model | Fate::Forced | Fate::Remove | Fate::Lookalike | Fate::NotAllowed => {}
        }
    }
    if entries.len() > TOP_FIELDS_MAX || members_in(&Node::Obj(entries.clone())) > FIELDS_MAX {
        return Err(Refused::TooManyFields);
    }
    if !model {
        return Err(Refused::MissingModel);
    }
    let n = entries.iter().find(|e| e.key == "n").map(|e| &e.value);
    if !matches!(n, None | Some(Node::Null)) && n != Some(&Node::Num("1".into())) {
        return Err(Refused::NotOneChoice);
    }
    members.extend(tail(spec));
    // The rewritten body is held to the provider's limit too: `{`, the members, their commas, `}`.
    let written: usize = members.iter().map(Vec::len).sum::<usize>() + members.len() + 1;
    if written > spec.body_bytes_max {
        return Err(Refused::TooLarge);
    }
    Ok(members)
}

/// Object members at every depth.
fn members_in(node: &Node) -> usize {
    match node {
        Node::Obj(entries) => entries.len() + entries.iter().map(|e| members_in(&e.value)).sum::<usize>(),
        Node::Arr(items) => items.iter().map(members_in).sum(),
        _ => 0,
    }
}

/// Parse, edit, serialise.
pub fn rewrite(body: &[u8], spec: Spec<'_>) -> Result<Vec<u8>, Refused> {
    let members = rewritten_members(body, spec)?;
    Ok([b"{".to_vec(), members.join(&b","[..]), b"}".to_vec()].concat())
}

/// The top-level members of a body as their bytes, or `None` if it is not a strict JSON object.
pub fn members(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let Node::Obj(entries) = tree::parse(body, DEPTH_MAX)? else { return None };
    Some(entries.iter().map(|e| body[e.key_at..e.value_end].to_vec()).collect())
}

/// Checks everything the provider must read our way in a rewritten body, under first-wins and last-wins
/// duplicate handling and under case-insensitive key matching. Returns what is wrong.
pub fn security_flaw(rewritten: &[u8], spec: Spec<'_>) -> Option<String> {
    let Some(node) = tree::parse(rewritten, DEPTH_MAX) else { return Some("the result is not strict JSON".into()) };
    let Some(entries) = node.entries() else { return Some("the result is not an object".into()) };
    let limit = Node::Num(spec.max_tokens.to_string());
    let reasoning = tree::parse(br#"{"enabled":false}"#, 4)?;
    let usage_on = tree::parse(br#"{"include_usage":true}"#, 4)?;
    let wants_max_tokens = matches!(spec.limit_key, LimitKey::MaxTokens | LimitKey::Both);
    let wants_completion = matches!(spec.limit_key, LimitKey::MaxCompletionTokens | LimitKey::Both);
    let expected: [(&str, Option<Node>); 6] = [
        ("model", Some(Node::Str(spec.upstream_model.into()))),
        ("reasoning", Some(reasoning)),
        ("max_tokens", wants_max_tokens.then(|| limit.clone())),
        ("max_completion_tokens", wants_completion.then(|| limit.clone())),
        ("stream", Some(Node::Bool(spec.stream))),
        ("stream_options", spec.stream.then_some(usage_on)),
    ];
    for (key, want) in &expected {
        for (how, got) in [("first-wins", node.first(key)), ("last-wins", node.last(key))] {
            if got != want.as_ref() {
                return Some(format!("{key} under {how}: {got:?}, wanted {want:?}"));
            }
        }
        if node.count(key) > 1 {
            return Some(format!("{key} occurs {} times", node.count(key)));
        }
    }
    for entry in entries {
        let fate = fate(&entry.key, spec.remove, spec.allow);
        if matches!(fate, Fate::Remove | Fate::Lookalike | Fate::NotAllowed) {
            return Some(format!("{:?} survived as {fate:?}", entry.key));
        }
        if fate == Fate::Guarded && node.count(&entry.key) != 1 {
            return Some(format!("{:?} occurs twice", entry.key));
        }
    }
    None
}

/// The entries of a body, for assertions about what was left alone.
pub fn entries(body: &[u8]) -> Option<Vec<Entry>> {
    match tree::parse(body, DEPTH_MAX)? {
        Node::Obj(entries) => Some(entries),
        _ => None,
    }
}
