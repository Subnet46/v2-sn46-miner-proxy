//! v1 (`relaycore`, copied from sn46-relay 2f45fad) behind small helpers.

use std::sync::LazyLock;

use regex::bytes::Regex;
use relaycore::provider::{Decoder, Models, OpenAiJson, OpenAiSse, Provider};
use sn46_wire::classify::Signal;

/// v1's verdict on the data of one event.
pub fn classify(data: &[u8]) -> Signal {
    signal(relaycore::sse::classify(data))
}

pub fn signal(signal: relaycore::sse::Signal) -> Signal {
    match signal {
        relaycore::sse::Signal::Token => Signal::Token,
        relaycore::sse::Signal::TokenTerminal => Signal::TokenTerminal,
        relaycore::sse::Signal::Terminal => Signal::Terminal,
        relaycore::sse::Signal::Error => Signal::Error,
        relaycore::sse::Signal::Done => Signal::Done,
        relaycore::sse::Signal::Other => Signal::Other,
    }
}

/// v1's splitter and classifier over a whole stream fed in the given chunks.
pub fn signals<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> Vec<Signal> {
    let mut events = relaycore::sse::Events::default();
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend(events.feed(chunk).into_iter().map(signal));
    }
    out.extend(events.finish().map(signal));
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mask {
    None,
    /// `estimated_cost` removed.
    DeepInfra,
}

fn identity(line: Vec<u8>) -> Vec<u8> {
    line
}

fn mask(mask: Mask) -> fn(Vec<u8>) -> Vec<u8> {
    match mask {
        Mask::None => identity,
        Mask::DeepInfra => relaycore::provider::DeepInfra.mask(),
    }
}

/// What v1's cleaner (its OpenAI-compatible SSE decoder) hands the client for a stream fed in the given chunks.
/// The upstream model id plays no part in v1's response cleaning.
pub fn cleaned_stream<'a>(chunks: impl IntoIterator<Item = &'a [u8]>, how: Mask, public: &str) -> Vec<u8> {
    let mut decoder = OpenAiSse::new(mask(how), Models { public, upstream: "unused" });
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend(decoder.feed(chunk).out);
    }
    out.extend(decoder.finish().out);
    out
}

/// What v1's cleaner hands the client for a JSON body.
pub fn cleaned_json(body: &[u8], how: Mask, public: &str) -> Vec<u8> {
    let mut decoder = OpenAiJson::new(mask(how), Models { public, upstream: "unused" });
    let mut out = decoder.feed(body).out;
    out.extend(decoder.finish().out);
    out
}

/// v1's `MODEL_FIELD`: every place its cleaner rewrites.
static MODEL_FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(^|[^\\])"model"\s*:\s*"((?:[^"\\]|\\.)*)""#).unwrap());

/// How many spans v1's cleaner would rewrite in `text`, and whether each is written compactly (`"model":"`), in
/// which case v1's replacement changes only the value.
pub fn model_rewrites(text: &[u8]) -> (usize, bool) {
    let mut count = 0;
    let mut compact = true;
    for found in MODEL_FIELD.find_iter(text) {
        count += 1;
        let span = found.as_bytes();
        let at = span.iter().position(|&b| b == b'"').unwrap_or(0);
        compact &= span[at..].starts_with(b"\"model\":\"");
    }
    (count, compact)
}
