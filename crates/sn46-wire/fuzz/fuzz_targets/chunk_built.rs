//! A chat chunk BUILT from the input: members drawn from the keys the classifier and the cleaner know, at every
//! level (chunk, choice, delta, usage, details), with every kind of value (right type, wrong type, null, empty),
//! any key any number of times, some written with escapes or in another case. Raw bytes rarely make a valid chunk
//! with `choices` twice or `cached_tokens` twice; this target makes little else. Properties:
//! 1. Those of the `classify` target (`mine::assert_classified`).
//! 2. The cleaner, with strip rules or the allowlist chosen by the input, forwards exactly the serde reference's
//!    edited tree, or drops the chunk for the reference's reason.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_wire::classify::Scope;
use sn46_wire::clean::{CleanConfig, Cleaner, Dropped, Emitted, OPENAI_FIELDS, StripRule};
use sn46_wire_reference::cleaned::{self, Outcome, Rules};
use sn46_wire_reference::{mine, tree};

const RULES: &[StripRule] = &[
    StripRule { scope: Scope::Top, key: "x" },
    StripRule { scope: Scope::Usage, key: "prompt_cache_hit_tokens" },
    StripRule { scope: Scope::Choice, key: "logprobs" },
    StripRule { scope: Scope::Delta, key: "reasoning" },
    StripRule { scope: Scope::Top, key: "usage" },
];

struct Source<'a>(&'a [u8]);

impl Source<'_> {
    fn next(&mut self) -> usize {
        let Some((&byte, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        usize::from(byte)
    }
    fn pick<'t>(&mut self, from: &[&'t str]) -> &'t str {
        from[self.next() % from.len()]
    }
    /// A key, sometimes with its first character escaped or in upper case.
    fn key(&mut self, name: &str, out: &mut String) {
        let how = self.next();
        let mut chars = name.chars();
        let first = chars.next().unwrap();
        out.push('"');
        match how % 16 {
            0 => out.push_str(&format!("\\u{:04x}", first as u32)),
            1 => out.extend(first.to_uppercase()),
            _ => out.push(first),
        }
        out.push_str(chars.as_str());
        out.push_str("\":");
    }
    /// An object with up to six members, each written by `member`.
    fn object(&mut self, out: &mut String, mut member: impl FnMut(&mut Self, &mut String)) {
        out.push('{');
        for index in 0..self.next() % 7 {
            if index > 0 {
                out.push(',');
            }
            member(self, out);
        }
        out.push('}');
    }
}

const COUNTS: &[&str] = &["0", "3", "5", "9", "null", "-1", "1.5", "1e2", "\"5\"", "18446744073709551616", "18446744073709551615", "[]"];
const TEXTS: &[&str] = &["null", "\"\"", "\"hi\"", "\"h\\u00e9 \\ud83d\\ude00\\n\"", "\"é\"", "5", "[\"hi\"]", "{}"];

fn details(source: &mut Source<'_>, out: &mut String) {
    match source.next() % 5 {
        0 => out.push_str("null"),
        1 => out.push('7'),
        _ => source.object(out, |source, out| {
            let name = source.pick(&["cached_tokens", "reasoning_tokens", "cache_write_tokens"]);
            source.key(name, out);
            out.push_str(source.pick(COUNTS));
        }),
    }
}

fn usage(source: &mut Source<'_>, out: &mut String) {
    match source.next() % 6 {
        0 => out.push_str("null"),
        1 => out.push_str(source.pick(&["0", "[]", "\"x\"", "false"])),
        _ => source.object(out, |source, out| {
            let name = source.pick(&[
                "prompt_tokens", "completion_tokens", "prompt_tokens", "completion_tokens", "total_tokens",
                "prompt_cache_hit_tokens", "prompt_tokens_details", "completion_tokens_details", "estimated_cost",
            ]);
            source.key(name, out);
            if name.ends_with("_details") { details(source, out) } else { out.push_str(source.pick(COUNTS)) }
        }),
    }
}

fn delta(source: &mut Source<'_>, out: &mut String) {
    match source.next() % 8 {
        0 => out.push_str("null"),
        1 => out.push_str(source.pick(&["[\"hi\"]", "\"hi\"", "7"])),
        _ => source.object(out, |source, out| {
            let name = source.pick(&["content", "reasoning_content", "reasoning", "tool_calls", "role", "reasoning_details"]);
            source.key(name, out);
            match name {
                "tool_calls" => out.push_str(source.pick(&["null", "[]", "[ ]", "[{\"index\":0}]", "[null]", "{}", "\"x\""])),
                "role" | "reasoning_details" => out.push_str(source.pick(&["\"assistant\"", "[{\"content\":\"x\"}]", "null"])),
                _ => out.push_str(source.pick(TEXTS)),
            }
        }),
    }
}

fn choices(source: &mut Source<'_>, out: &mut String) {
    match source.next() % 8 {
        0 => return out.push_str(source.pick(&["null", "{}", "\"x\"", "[null]", "[[{\"content\":\"hi\"},\"stop\"]]"])),
        _ => out.push('['),
    }
    for index in 0..source.next() % 3 {
        if index > 0 {
            out.push(',');
        }
        source.object(out, |source, out| {
            let name = source.pick(&["delta", "delta", "finish_reason", "message", "logprobs", "index"]);
            source.key(name, out);
            match name {
                "delta" | "message" => delta(source, out),
                "finish_reason" => out.push_str(source.pick(&["null", "\"stop\"", "\"\"", "1", "\"length\""])),
                _ => out.push_str(source.pick(&["null", "0", "{\"content\":[]}"])),
            }
        });
    }
    out.push(']');
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source(data);
    let control = source.next();
    let mut chunk = String::new();
    source.object(&mut chunk, |source, out| {
        let name = source.pick(&["choices", "choices", "usage", "usage", "error", "model", "id", "x", "system_fingerprint"]);
        source.key(name, out);
        match name {
            "choices" => choices(source, out),
            "usage" => usage(source, out),
            "error" => out.push_str(source.pick(&["null", "{\"message\":\"boom\"}", "false", "\"x\""])),
            _ => out.push_str(source.pick(&["\"deepseek-v4.1-flash-1017\"", "\"accounts\\/x\"", "null", "7", "{\"model\":\"nested\"}"])),
        }
    });
    let bytes = chunk.as_bytes();
    assert!(tree::parse(bytes, 64).is_some(), "the target built something that is not JSON: {chunk}");
    mine::assert_classified(bytes);

    let strip: &'static [StripRule] = &RULES[..(control % 8).min(RULES.len())];
    let keep_only = (control & 8 == 8).then_some(OPENAI_FIELDS);
    let cleaner = Cleaner::new(CleanConfig { public_model: mine::PUBLIC, strip, keep_only, keep_comments: false, force_shape: false }).unwrap();
    let rules = Rules { public_model: mine::PUBLIC, completion_id: None, strip, keep_only, force_shape: false };
    let mut out = Vec::new();
    let (_, emitted) = cleaner.document(bytes, &mut out);
    match cleaned::outcome(bytes, rules) {
        Outcome::Chunk(node) => {
            assert_eq!(emitted, Emitted::Forwarded, "{chunk}");
            assert_eq!(tree::parse(&out, 64), Some(node), "{chunk}\n{}", String::from_utf8_lossy(&out));
        }
        Outcome::Unreadable => assert_eq!((emitted, out.len()), (Emitted::Dropped(Dropped::Unreadable), 0), "{chunk}"),
        Outcome::ErrorWithheld => assert_eq!((emitted, out.len()), (Emitted::Dropped(Dropped::ErrorWithheld), 0), "{chunk}"),
        Outcome::Done => unreachable!("the target builds objects only"),
    }
});
