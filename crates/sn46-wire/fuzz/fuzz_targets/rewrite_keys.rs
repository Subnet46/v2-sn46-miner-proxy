//! A request body BUILT from the input: each top-level member takes a key from the keys the rewrite knows (or a
//! neutral one), disguised the ways a customer could try (case, escapes, separators, the non-ASCII letters that
//! fold to ASCII, control characters, padding), in any order and any number of times. Raw bytes rarely reach
//! these states; this target lives in them. The properties are those of the `rewrite` target: the same members
//! as parse-edit-serialise, and the forced values under first-wins and last-wins parsing with no look-alike left.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::request::{ChatView, OutputLimit, ServingMode};
use sn46_types::request::BODY_BYTES_MAX;
use sn46_wire::rewrite::{CHAT_FIELDS, LimitKey, Outgoing, ROUTING_KEYS, Rewrite, RewriteConfig, RewriteError};
use sn46_wire_reference::body::{self, Refused, Spec};

const UPSTREAM: &str = "deepseek:v4.1@flash-1017";
const KEYS: &[&str] = &[
    "model", "reasoning", "max_tokens", "max_completion_tokens", "stream", "stream_options", "messages", "n",
    "prompt_cache_key", "reasoning_effort", "thinking", "enable_thinking", "chat_template_kwargs", "include_reasoning",
    "extra_body", "provider", "user", "route", "zdr", "temperature", "seed", "tools", "metadata", "k", "s", "i",
];
const VALUES: &[&str] = &[
    "1", "true", "null", "\"x\"", "{\"enabled\":true}", "[]", "[{\"role\":\"user\",\"content\":\"hi\"}]", "1e999", "-0",
    "{\"model\":\"nested\",\"reasoning\":{\"enabled\":true},\"max_tokens\":9}", "\"deepseek-ai/DeepSeek-V4.1-Flash-1017\"", "64",
];

/// One character of a key, written one of several ways. `how` picks the way.
fn disguise(c: char, how: u8, out: &mut String) {
    match how % 16 {
        0..=6 => out.push(c),
        7 => out.extend(c.to_uppercase()),
        8 => out.push_str(&format!("\\u{:04x}", c as u32)),
        9 => out.push_str(&format!("\\u{:04X}", c.to_ascii_uppercase() as u32)),
        10 => {
            out.push(c);
            out.push(['_', '-', ' ', '.'][usize::from(how >> 4) % 4]);
        }
        11 => match c {
            's' => out.push('\u{17f}'),
            'k' => out.push('\u{212a}'),
            'i' => out.push(['\u{131}', '\u{130}'][usize::from(how >> 4) % 2]),
            _ => out.push(c),
        },
        12 => match c {
            's' => out.push_str("\\u017f"),
            'k' => out.push_str("\\u212A"),
            'i' => out.push_str("\\u0131"),
            _ => out.push(c),
        },
        13 => {
            out.push(c);
            out.push_str(["\\u0000", "\\t", "\\u007f", "\\\"", "\\\\", "\\/"][usize::from(how >> 4) % 6]);
        }
        14 => {
            out.push(c);
            out.push(['\u{e9}', '\u{200b}', '\u{43c}', 'x'][usize::from(how >> 4) % 4]);
        }
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let (control, mut rest) = data.split_at(4);
    let limit_key = [LimitKey::MaxTokens, LimitKey::MaxCompletionTokens, LimitKey::Both][usize::from(control[0] % 3)];
    let stream = control[1] & 1 == 1;
    let remove: &[&str] = if control[1] & 2 == 2 { ROUTING_KEYS } else { &["user", "x-route"] };
    let spaced = control[1] & 4 == 4;
    // S2: with the allow list, `metadata`, `k`, `s`, `i` and disguised `temperature`s are dropped too.
    let allow = (control[1] & 8 == 8).then_some(CHAT_FIELDS);
    let max_tokens = (u32::from(control[2]) << 8 | u32::from(control[3])) + 1;

    // Each member: a key index, a value index, then one disguise byte per character of the key.
    let mut text = String::from(if spaced { " {\n " } else { "{" });
    let mut first = true;
    while let [key, value, tail @ ..] = rest {
        let key = KEYS[usize::from(*key) % KEYS.len()];
        let (how, tail) = tail.split_at(key.len().min(tail.len()));
        rest = tail;
        if !first {
            text.push_str(if spaced { " ,\r\n\t" } else { "," });
        }
        first = false;
        text.push('"');
        for (at, c) in key.chars().enumerate() {
            disguise(c, how.get(at).copied().unwrap_or(0), &mut text);
        }
        text.push_str(if spaced { "\" : " } else { "\":" });
        text.push_str(VALUES[usize::from(*value) % VALUES.len()]);
    }
    text.push_str(if spaced { " } " } else { "}" });
    let bytes = text.as_bytes();

    let limit: OutputLimit = serde_json::from_str(&format!(r#"{{"tokens":{max_tokens},"defaulted":false}}"#)).unwrap();
    let rewrite = Rewrite::new(RewriteConfig { upstream_model: UPSTREAM, limit_key, remove, allow, body_bytes_max: BODY_BYTES_MAX }).unwrap();
    let outgoing = Outgoing { mode: ServingMode::ThinkingOff, limit, stream };
    let spec = Spec { upstream_model: UPSTREAM, limit_key, remove, max_tokens, stream, allow, body_bytes_max: BODY_BYTES_MAX };
    let mut out = Vec::new();
    let fast = rewrite.apply(bytes, outgoing, &mut out);
    let slow = body::rewritten_members(bytes, spec);
    match (&fast, &slow) {
        (Err(RewriteError::Malformed), Err(Refused::Malformed)) => panic!("the target built a body that is not JSON: {text}"),
        (Err(RewriteError::MissingModel), Err(Refused::MissingModel)) | (Err(RewriteError::DuplicateKey), Err(Refused::DuplicateKey)) => {
            assert!(out.is_empty());
            assert!(ChatView::parse(bytes).is_err(), "the router accepted a body the proxy refuses");
            return;
        }
        // The router refuses these at admission (S1, S7); the proxy is the second line.
        (Err(RewriteError::NotOneChoice), Err(Refused::NotOneChoice)) | (Err(RewriteError::TooManyFields), Err(Refused::TooManyFields)) => {
            assert!(out.is_empty());
            return;
        }
        (Ok(_), Ok(_)) => {}
        other => panic!("the splice and the reference disagree: {other:?}\n{text}"),
    }
    assert_eq!(body::members(&out).expect("the result is a strict JSON object"), slow.unwrap(), "{text}");
    if let Some(flaw) = body::security_flaw(&out, spec) {
        panic!("{flaw}\n{text}\n{}", String::from_utf8_lossy(&out));
    }
    let mut again = Vec::new();
    rewrite.apply(&out, outgoing, &mut again).expect("our own output is rewritable");
    assert_eq!(again, out, "a second rewrite changes nothing");
});
