//! The response cleaner's and the pipeline's corner cases, one named test each. The table in
//! `campaigns/v2-prototype-20261126/corner-cases-wire.md` points here.

use sn46_hop::tap::Tap;
use sn46_types::upstream::{ModelCheck, UsageReport};
use sn46_wire::classify::{Scope, Signal, UsageError};
use sn46_wire::clean::{
    CleanConfig, CleanConfigError, Cleaner, Dropped, Emitted, OPENAI_FIELDS, StripRule,
};
use sn46_wire::sse::{EVENT_BYTES_MAX, SplitError};
use sn46_wire::stream::{ProxyStream, Totals};

const PUBLIC: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1017";
const UPSTREAM: &str = "deepseek-v4.1-flash-1017";

const VENDOR: &[StripRule] = &[
    StripRule { scope: Scope::Top, key: "system_fingerprint" },
    StripRule { scope: Scope::Top, key: "request_id" },
    StripRule { scope: Scope::Usage, key: "estimated_cost" },
    StripRule { scope: Scope::Usage, key: "prompt_cache_hit_tokens" },
    StripRule { scope: Scope::Usage, key: "buyer_cost_micro" },
    StripRule { scope: Scope::Choice, key: "logprobs" },
    StripRule { scope: Scope::Delta, key: "reasoning_details" },
];

fn proxy(strip: &'static [StripRule], keep_comments: bool) -> ProxyStream {
    let cleaner = Cleaner::new(CleanConfig {
        public_model: PUBLIC,
        strip,
        keep_only: None,
        keep_comments,
        force_shape: false,
    })
    .unwrap();
    ProxyStream::new(cleaner, UPSTREAM, EVENT_BYTES_MAX)
}

/// The whole stream through the pipeline, ended cleanly.
fn run(stream: &[u8], strip: &'static [StripRule], keep_comments: bool) -> (String, ProxyStream) {
    let mut proxy = proxy(strip, keep_comments);
    let mut out = Vec::new();
    proxy.feed(stream, &mut out).unwrap();
    proxy.finish(&mut out).unwrap();
    // Any chunking gives the same bytes and totals.
    for size in [1, 2, 3, 7, 64] {
        let mut chunked = self::proxy(strip, keep_comments);
        let mut again = Vec::new();
        for chunk in stream.chunks(size) {
            chunked.feed(chunk, &mut again).unwrap();
        }
        chunked.finish(&mut again).unwrap();
        assert_eq!(again, out, "chunks of {size}");
        assert_eq!(chunked.totals(), proxy.totals(), "chunks of {size}");
    }
    (String::from_utf8(out).unwrap(), proxy)
}

fn clean(stream: &str) -> String {
    run(stream.as_bytes(), VENDOR, false).0
}

fn event(json: &str) -> String {
    format!("data: {json}\n\n")
}

#[test]
fn every_top_level_model_becomes_the_public_id() {
    let out = clean(&event(r#"{"id":"a","model":"deepseek-v4.1-flash-1017","choices":[]}"#));
    assert_eq!(out, event(&format!(r#"{{"id":"a","model":"{PUBLIC}","choices":[]}}"#)));
    // Twice, spaced, with an escaped slash, with an escaped key: all of them, and only the value.
    let out = clean(&event(r#"{"model" : "accounts\/x","\u006dodel":"y","model":"z"}"#));
    assert_eq!(
        out,
        event(&format!(r#"{{"model" : "{PUBLIC}","\u006dodel":"{PUBLIC}","model":"{PUBLIC}"}}"#))
    );
}

#[test]
fn a_model_that_is_not_a_string_becomes_the_public_id_too() {
    for value in ["null", "7", r#"{"id":"upstream-secret"}"#, r#"["upstream-secret"]"#] {
        let out = clean(&event(&format!(r#"{{"model":{value},"choices":[]}}"#)));
        assert_eq!(out, event(&format!(r#"{{"model":"{PUBLIC}","choices":[]}}"#)), "{value}");
    }
}

#[test]
fn a_model_key_below_the_top_level_is_not_rewritten() {
    let json = r#"{"choices":[{"delta":{"content":"\"model\":\"in-text\" \"model\": \"x\"","model":"in-delta","tool_calls":[{"function":{"arguments":"{\"model\":\"in-args\"}"}}]},"model":"in-choice"}],"x":{"model":"nested"},"usage":{"model":"in-usage"}}"#;
    assert_eq!(clean(&event(json)), event(json));
}

#[test]
fn text_inside_strings_is_never_touched() {
    let text = r#"\"model\":\"m\",\"estimated_cost\":1,\"system_fingerprint\":\"f\" \\\"model\\\":\\\"m\\\" \u0022model\u0022:\u0022m\u0022"#;
    let json = format!(
        r#"{{"model":"up","choices":[{{"delta":{{"content":"{text}","reasoning_content":"{text}"}}}}]}}"#
    );
    let expected = json.replace(r#""model":"up""#, &format!(r#""model":"{PUBLIC}""#));
    assert_eq!(clean(&event(&json)), event(&expected));
}

#[test]
fn listed_vendor_fields_are_cut_where_they_are_listed() {
    let json = r#"{"system_fingerprint":"bc19","id":"x","model":"up","choices":[{"index":0,"delta":{"content":"hi","reasoning_details":[{"text":"t"}]},"logprobs":null,"finish_reason":null}],"usage":{"prompt_tokens":3,"estimated_cost":3.3e-6,"completion_tokens":2,"prompt_cache_hit_tokens":0,"buyer_cost_micro":2},"request_id":"r"}"#;
    let expected = format!(
        r#"{{"id":"x","model":"{PUBLIC}","choices":[{{"index":0,"delta":{{"content":"hi"}},"finish_reason":null}}],"usage":{{"prompt_tokens":3,"completion_tokens":2}}}}"#
    );
    assert_eq!(clean(&event(json)), event(&expected));
    // The same names in another object are not vendor fields there.
    let elsewhere = r#"{"logprobs":1,"choices":[{"system_fingerprint":2,"delta":{"estimated_cost":3,"logprobs":4}}],"usage":{"reasoning_details":5,"x":{"estimated_cost":6}}}"#;
    assert_eq!(clean(&event(elsewhere)), event(elsewhere));
}

#[test]
fn cutting_members_leaves_an_object_in_every_position() {
    let cut = |usage: &str| {
        let out = clean(&event(&format!(r#"{{"usage":{usage}}}"#)));
        out[r#"data: {"usage":"#.len()..out.len() - 3].to_owned()
    };
    assert_eq!(cut(r#"{"estimated_cost":1,"a":2}"#), r#"{"a":2}"#);
    assert_eq!(cut(r#"{"a":2,"estimated_cost":1}"#), r#"{"a":2}"#);
    assert_eq!(cut(r#"{"a":2,"estimated_cost":1,"b":3}"#), r#"{"a":2,"b":3}"#);
    assert_eq!(cut(r#"{"estimated_cost":1}"#), "{}");
    assert_eq!(
        cut(r#"{"estimated_cost":1,"buyer_cost_micro":2,"prompt_cache_hit_tokens":3}"#),
        "{}"
    );
    assert_eq!(cut(r#"{"estimated_cost":1,"a":2,"buyer_cost_micro":2}"#), r#"{"a":2}"#);
    assert_eq!(cut(r#"{"estimated_cost":1,"estimated_cost":2,"a":3}"#), r#"{"a":3}"#);
    // Spacing as v1's regexes leave it.
    assert_eq!(cut(r#"{"estimated_cost": 1.5e-4, "a":1}"#), r#"{ "a":1}"#);
    assert_eq!(cut(r#"{"a":1 , "estimated_cost" : 2 }"#), r#"{"a":1  }"#);
    // Whatever the value is, the member goes (v1 only cut numbers).
    assert_eq!(
        cut(r#"{"a":1,"estimated_cost":null,"buyer_cost_micro":{"x":[1,"}"]}}"#),
        r#"{"a":1}"#
    );
    // An escaped key is the same key.
    assert_eq!(cut(r#"{"a":1,"estimated\u005fcost":2}"#), r#"{"a":1}"#);
}

#[test]
fn an_allowlist_cuts_whatever_is_not_named() {
    let config = CleanConfig {
        public_model: PUBLIC,
        strip: &[],
        keep_only: Some(OPENAI_FIELDS),
        keep_comments: false,
        force_shape: false,
    };
    let mut proxy = ProxyStream::new(Cleaner::new(config).unwrap(), UPSTREAM, EVENT_BYTES_MAX);
    // Surplus, as recorded, plus a field nobody has seen yet at every level.
    let stream = event(
        r#"{"id":"ee88","object":"chat.completion.chunk","created":1,"model":"deepseek-v4.1-flash-1017","system_fingerprint":"bc19","new_vendor_field":{"seller":"x"},"choices":[{"index":0,"delta":{"content":null,"reasoning_content":"We","reasoning":"We","reasoning_details":[{"text":"We"}],"seller_note":1},"logprobs":null,"finish_reason":null,"seller":2}],"usage":{"prompt_tokens":32,"completion_tokens":12,"total_tokens":44,"prompt_tokens_details":{"cached_tokens":0},"prompt_cache_hit_tokens":0,"buyer_cost_micro":2}}"#,
    );
    let mut out = Vec::new();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    let expected = event(&format!(
        r#"{{"id":"ee88","object":"chat.completion.chunk","created":1,"model":"{PUBLIC}","choices":[{{"index":0,"delta":{{"content":null,"reasoning_content":"We"}},"finish_reason":null}}],"usage":{{"prompt_tokens":32,"completion_tokens":12,"total_tokens":44,"prompt_tokens_details":{{"cached_tokens":0}}}}}}"#
    ));
    assert_eq!(String::from_utf8(out).unwrap(), expected);
    // What was cut was read first: the token and the usage count.
    assert_eq!((proxy.totals().tokens, proxy.totals().reasoning_chars), (1, 2));
    assert!(matches!(proxy.totals().usage, Some(Ok(_))));
    // A strip rule still cuts a field the allowlist names.
    const NO_ID: &[StripRule] = &[StripRule { scope: Scope::Top, key: "id" }];
    let config = CleanConfig {
        public_model: PUBLIC,
        strip: NO_ID,
        keep_only: Some(OPENAI_FIELDS),
        keep_comments: false,
        force_shape: false,
    };
    let mut out = Vec::new();
    ProxyStream::new(Cleaner::new(config).unwrap(), UPSTREAM, EVENT_BYTES_MAX)
        .feed(b"data: {\"id\":1,\"x\":2,\"object\":\"o\"}\n\n", &mut out)
        .unwrap();
    assert_eq!(out, b"data: {\"object\":\"o\"}\n\n");
}

#[test]
fn a_stripped_member_is_still_read_before_it_is_cut() {
    // The vendor spelling of cached tokens is cut from what the customer sees and still counted.
    let json = r#"{"choices":[],"usage":{"prompt_tokens":2790,"completion_tokens":5,"prompt_cache_hit_tokens":2560}}"#;
    let (out, proxy) = run(event(json).as_bytes(), VENDOR, false);
    assert_eq!(
        out,
        event(r#"{"choices":[],"usage":{"prompt_tokens":2790,"completion_tokens":5}}"#)
    );
    assert_eq!(proxy.totals().usage.unwrap().unwrap().cached(), 2560);
    // Stripping a whole member that carries the signal does not hide the signal from us.
    const ALL: &[StripRule] = &[
        StripRule { scope: Scope::Top, key: "usage" },
        StripRule { scope: Scope::Top, key: "choices" },
        StripRule { scope: Scope::Top, key: "model" },
    ];
    let json = r#"{"model":"deepseek-v4.1-flash-1017","choices":[{"delta":{"content":"hi"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#;
    let (out, proxy) = run(event(json).as_bytes(), ALL, false);
    assert_eq!(out, event("{}"));
    let totals = proxy.totals();
    assert_eq!((totals.tokens, totals.terminal, totals.model), (1, true, ModelCheck::Expected));
    assert!(matches!(totals.usage, Some(Ok(_))));
}

#[test]
fn the_completion_id_is_ours_once_one_is_set() {
    let cleaner = Cleaner::new(CleanConfig {
        public_model: PUBLIC,
        strip: &[],
        keep_only: None,
        keep_comments: false,
        force_shape: false,
    })
    .unwrap();
    let mut proxy = ProxyStream::new(cleaner, UPSTREAM, EVENT_BYTES_MAX);
    let stream =
        event(r#"{"id":"ee885a84-0b61-4421","choices":[{"delta":{"id":"inner"}}],"id":7}"#);
    let mut out = Vec::new();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    assert_eq!(out, stream.as_bytes(), "until an id is set the provider's passes");
    proxy.cleaner_mut().set_completion_id("chatcmpl-0123456789abcdef").unwrap();
    out.clear();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    let expected = event(
        r#"{"id":"chatcmpl-0123456789abcdef","choices":[{"delta":{"id":"inner"}}],"id":"chatcmpl-0123456789abcdef"}"#,
    );
    assert_eq!(String::from_utf8(out).unwrap(), expected);
    for bad in ["", "a\"b", "a\\b", "a\nb"] {
        assert_eq!(proxy.cleaner_mut().set_completion_id(bad), Err(CleanConfigError::UnsafeId));
    }
}

#[test]
fn a_reset_stream_forgets_the_last_answers_completion_id() {
    let mut proxy = proxy(&[], false);
    proxy.cleaner_mut().set_completion_id("chatcmpl-first-answer").unwrap();
    let stream = event(r#"{"id":"provider-id","choices":[]}"#);
    let mut out = Vec::new();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    assert!(String::from_utf8_lossy(&out).contains("chatcmpl-first-answer"));
    proxy.reset();
    out.clear();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    assert_eq!(out, stream.as_bytes(), "the next answer never carries the last one's id");
}

#[test]
fn data_that_cannot_be_read_is_not_forwarded() {
    let good =
        event(r#"{"model":"deepseek-v4.1-flash-1017","choices":[{"delta":{"content":"hi"}}]}"#);
    let stream = format!(
        "{good}data: {{\"model\":\"upstream-secret\",\"choices\":[\n\ndata: not json\n\ndata: {{\"a\":1}} {{\"model\":\"upstream-secret\"}}\n\ndata: [\"upstream-secret\"]\n\ndata: \"upstream-secret\"\n\ndata:\n\n{good}"
    );
    let (out, proxy) = run(stream.as_bytes(), VENDOR, false);
    assert_eq!(out, good.replace(UPSTREAM, PUBLIC).repeat(2));
    assert!(!out.contains("secret"));
    assert_eq!(proxy.dropped(Dropped::Unreadable), 6);
    assert_eq!(
        (proxy.totals().events, proxy.totals().unreadable, proxy.totals().tokens),
        (8, 6, 2)
    );
}

#[test]
fn a_provider_error_event_is_withheld_and_counted() {
    let stream = format!(
        "{}{}",
        event(r#"{"choices":[{"delta":{"content":"hi"}}]}"#),
        event(
            r#"{"error":{"message":"deepinfra: model deepseek-v4.1-flash-1017 overloaded, mail support@provider.example"}}"#
        )
    );
    let (out, proxy) = run(stream.as_bytes(), VENDOR, false);
    assert_eq!(out, event(r#"{"choices":[{"delta":{"content":"hi"}}]}"#));
    assert_eq!(proxy.dropped(Dropped::ErrorWithheld), 1);
    let totals = proxy.totals();
    assert_eq!((totals.errors, totals.tokens), (1, 1));
    assert!(!totals.complete());
}

#[test]
fn done_passes_in_every_spelling() {
    assert_eq!(clean("data: [DONE]\n\n"), "data: [DONE]\n\n");
    assert_eq!(clean("data:[DONE]\n\n"), "data:[DONE]\n\n");
    assert_eq!(clean("data:  [DONE] \r\n\r\n"), "data:  [DONE] \r\n\r\n");
    assert_eq!(
        clean("data: [DONE]"),
        "data: [DONE]\n\n",
        "a tail without its blank line is completed"
    );
    let (_, proxy) = run(b"data:[DONE]\n\n", VENDOR, false);
    assert!(proxy.totals().done && proxy.totals().complete());
}

#[test]
fn one_data_line_keeps_its_framing_bytes() {
    let json = r#"{"model":"up","choices":[]}"#;
    let cleaned = format!(r#"{{"model":"{PUBLIC}","choices":[]}}"#);
    for (before, after) in
        [("data: ", "\n\n"), ("data:", "\r\n\r\n"), ("data:  \t", " \r\n\n"), ("data: ", "\n\r\n")]
    {
        let out = clean(&format!("{before}{json}{after}data: [DONE]\n\n"));
        assert_eq!(out, format!("{before}{cleaned}{after}data: [DONE]\n\n"));
    }
}

#[test]
fn a_bare_cr_never_reaches_the_customer() {
    // A reader that ends lines at LF only would read `data: {..}\r\rdata: [DONE]\r\r` as one line.
    let json = r#"{"model":"up","choices":[]}"#;
    let cleaned = event(&format!(r#"{{"model":"{PUBLIC}","choices":[]}}"#));
    for stream in [
        format!("data: {json}\r\rdata: [DONE]\r\r"),
        format!("data: {json}\r\r\ndata: [DONE]\n\r"),
        format!(": comment\r\rdata: {json}\r\n\rdata: [DONE]\r\n\r"),
    ] {
        let out = run(stream.as_bytes(), VENDOR, true).0;
        assert_eq!(out, format!("{cleaned}data: [DONE]\n\n"), "{stream:?}");
    }
    // A comment block ended by bare CRs is dropped even when comments are kept.
    assert_eq!(run(b": a\r\r: b\n\n", VENDOR, true).0, ": b\n\n");
}

#[test]
fn several_data_lines_are_written_anew_as_data_lines() {
    let stream = "data: {\"model\":\"up\",\ndata:\"choices\":\ndata: []}\n\n";
    let out = clean(stream);
    assert_eq!(out, format!("data: {{\"model\":\"{PUBLIC}\",\ndata: \"choices\":\ndata: []}}\n\n"));
    // Read back, it is the same JSON.
    let (again, proxy) = run(out.as_bytes(), VENDOR, false);
    assert_eq!(again, out);
    assert_eq!(proxy.totals().unreadable, 0);
}

#[test]
fn other_lines_beside_the_data_are_dropped() {
    let json = r#"{"model":"up","choices":[]}"#;
    let cleaned = event(&format!(r#"{{"model":"{PUBLIC}","choices":[]}}"#));
    for stream in [
        format!(": x-provider-ttft=9\ndata: {json}\n\n"),
        format!("event: message\nid: 7\nretry: 5\ndata: {json}\n\n"),
        format!("data: {json}\n: trailing comment\n\n"),
        format!("data: {json}\r\nfoo\r\n\r\n"),
    ] {
        assert_eq!(run(stream.as_bytes(), VENDOR, true).0, cleaned, "{stream:?}");
    }
}

#[test]
fn comment_blocks_are_kept_or_dropped_by_configuration() {
    let stream = ":x-ci-model-ttft-ms=923\n\n: keep-alive\r\n\r\n\ndata: [DONE]\n\n";
    assert_eq!(run(stream.as_bytes(), VENDOR, true).0, stream);
    let (out, proxy) = run(stream.as_bytes(), VENDOR, false);
    assert_eq!(out, "data: [DONE]\n\n");
    assert_eq!(proxy.dropped(Dropped::NoData), 3);
    assert_eq!(proxy.totals().events, 1, "blocks without data are not events");
}

#[test]
fn a_comment_with_an_unclosed_model_value_does_not_touch_the_next_event() {
    // Found by the fuzzer as a difference from v1 (fuzz/artifacts/clean/crash-9703f67b2b1ea6d3...):
    // v1's regex runs on from the unclosed quote into the next event and fuses the two.
    let comment = ":x-ci-mod\",\"created\":1795178800,\"model\":\"deeel-ttft-ms=923\n\n";
    let json =
        r#"{"id":"a","model":"deepseek-v4.1-flash-1017","choices":[{"delta":{"content":"hi"}}]}"#;
    let cleaned = event(&json.replace(UPSTREAM, PUBLIC));
    let (out, proxy) = run(format!("{comment}{}", event(json)).as_bytes(), &[], true);
    assert_eq!(out, format!("{comment}{cleaned}"));
    assert_eq!(proxy.totals().tokens, 1);
    assert_eq!(run(format!("{comment}{}", event(json)).as_bytes(), &[], false).0, cleaned);
}

#[test]
fn blocks_without_data_that_are_not_plain_comments_are_never_forwarded() {
    // Found by the fuzzer: a mid-stream byte-order mark before `data:` is a field name to us; kept
    // as received it could be the first bytes of our output, where the next reader drops the mark
    // and reads a data line we never cleaned.
    let stream = "data: not json\n\n\u{feff}data: {\"model\":\"upstream-secret\"}\n\n";
    let (out, proxy) = run(stream.as_bytes(), VENDOR, true);
    assert_eq!(out, "");
    assert_eq!((proxy.dropped(Dropped::Unreadable), proxy.dropped(Dropped::NoData)), (1, 1));
    // The fuzzer's input itself (fuzz/artifacts/clean/crash-770e50c34468413b...): cleaning our
    // own output a second time gave different bytes, because the output began with the mark.
    let artifact = b"data\r jda|a: {\"model\xde\xdf\xc5\xdb\"up\"}\r\r\xef\xbb\xbfa: x\0y\r\r";
    let (out, _) = run(artifact, &[], true);
    assert_eq!(out, "");
    // `id:` and `retry:` alone steer a browser's reconnection; unknown fields mean nothing.
    assert_eq!(run(b"id: 5\n\nretry: 0\n\nevent: x\n\nfoo: bar\n\n", VENDOR, true).0, "");
    // A comment with a character some readers break lines at (U+2028, U+0085, FF) could carry
    // a `data:` line past us.
    for breaker in ["\u{2028}", "\u{2029}", "\u{85}", "\u{0c}", "\u{0b}", "\u{1c}", "\0", "\u{e9}"]
    {
        let stream = format!(": x{breaker}data: {{\"model\":\"upstream-secret\"}}\n\n");
        assert_eq!(run(stream.as_bytes(), VENDOR, true).0, "", "{breaker:?}");
    }
    assert_eq!(run(b": plain\ttab\n\n", VENDOR, true).0, ": plain\ttab\n\n");
}

#[test]
fn a_tail_without_its_blank_line_is_completed_or_dropped() {
    let good = r#"{"model":"up","choices":[{"delta":{"content":"hi"}}]}"#;
    let cleaned =
        event(&format!(r#"{{"model":"{PUBLIC}","choices":[{{"delta":{{"content":"hi"}}}}]}}"#));
    assert_eq!(clean(&format!("data: {good}")), cleaned, "whole JSON, no line end");
    assert_eq!(clean(&format!("data: {good}\n")), cleaned, "whole JSON, no blank line");
    assert_eq!(clean(&format!("data: {good}\r")), format!("{}\r\n\n", cleaned.trim_end()));
    // Half an event is not sent on.
    let (out, proxy) = run(format!("data: {}", &good[..30]).as_bytes(), VENDOR, false);
    assert_eq!(out, "");
    assert_eq!((proxy.totals().unreadable, proxy.totals().tokens), (1, 0));
}

#[test]
fn a_broken_stream_sends_no_half_event() {
    let mut proxy = proxy(VENDOR, false);
    let mut out = Vec::new();
    proxy
        .feed(
            b"data: [DONE]\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"complete json\"}}]}",
            &mut out,
        )
        .unwrap();
    proxy.discard();
    proxy.finish(&mut out).unwrap();
    assert_eq!(out, b"data: [DONE]\n\n");
    assert_eq!(proxy.totals().tokens, 0, "what was never whole is never counted");
}

#[test]
fn an_oversized_event_fails_the_stream_and_nothing_of_it_is_sent() {
    let cleaner = Cleaner::new(CleanConfig {
        public_model: PUBLIC,
        strip: &[],
        keep_only: None,
        keep_comments: false,
        force_shape: false,
    })
    .unwrap();
    let mut proxy = ProxyStream::new(cleaner, UPSTREAM, 64);
    let mut out = Vec::new();
    proxy.feed(b"data: [DONE]\n\n", &mut out).unwrap();
    let big = format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
        "x".repeat(100)
    );
    assert_eq!(proxy.feed(big.as_bytes(), &mut out), Err(SplitError::EventTooLarge));
    assert_eq!(proxy.finish(&mut out), Err(SplitError::EventTooLarge));
    assert_eq!(out, b"data: [DONE]\n\n");
    proxy.reset();
    proxy.feed(b"data: [DONE]\n\n", &mut out).unwrap();
    assert_eq!(*proxy.totals(), Totals { events: 1, done: true, ..Totals::default() });
}

#[test]
fn the_last_usage_object_of_a_stream_wins() {
    let usage = |prompt: u32| {
        event(&format!(
            r#"{{"choices":[],"usage":{{"prompt_tokens":{prompt},"completion_tokens":1}}}}"#
        ))
    };
    let stream = format!(
        "{}{}{}{}",
        usage(7),
        usage(8),
        event(r#"{"choices":[],"usage":null}"#),
        event("{}")
    );
    let (_, proxy) = run(stream.as_bytes(), &[], false);
    assert_eq!(
        proxy.totals().usage.unwrap().unwrap().prompt(),
        8,
        "a later null does not erase it"
    );
    // A later broken usage object does: the last word is the provider's bill.
    let stream = format!(
        "{}{}",
        usage(7),
        event(r#"{"choices":[],"usage":{"prompt_tokens":-1,"completion_tokens":1}}"#)
    );
    let (_, proxy) = run(stream.as_bytes(), &[], false);
    assert_eq!(proxy.totals().usage, Some(Err(UsageError::NotACount)));
    let report = proxy.totals().report();
    assert_eq!(report.usage, UsageReport::Flawed(UsageError::NotACount));
    // Usage in an event that cannot be read is not usage.
    let stream = format!(
        "{}data: {{\"usage\":{{\"prompt_tokens\":99,\"completion_tokens\":1}}}} x\n\n",
        usage(7)
    );
    let (_, proxy) = run(stream.as_bytes(), &[], false);
    assert_eq!(proxy.totals().usage.unwrap().unwrap().prompt(), 7);
}

#[test]
fn the_first_model_id_decides_whether_the_provider_served_what_was_asked() {
    let named = |id: &str| event(&format!(r#"{{"model":"{id}","choices":[]}}"#));
    let seen = |stream: String| run(stream.as_bytes(), &[], false).1.totals().model;
    assert_eq!(seen(format!("{}{}", named(UPSTREAM), named("other"))), ModelCheck::Expected);
    assert_eq!(seen(format!("{}{}", named("other"), named(UPSTREAM))), ModelCheck::Other);
    assert_eq!(seen(event(r#"{"choices":[]}"#)), ModelCheck::Unnamed);
    assert_eq!(
        seen(format!("{}{}", event(r#"{"model":null}"#), named(UPSTREAM))),
        ModelCheck::Expected
    );
    assert_eq!(seen(named("deepseek-v4.1-flash-1017 ")), ModelCheck::Other);
    assert_eq!(
        seen(named(r"deepseek-v4\u002e1-flash-1017")),
        ModelCheck::Expected,
        "escapes decode"
    );
    let report = run(named("other").as_bytes(), &[], false).1.totals().report();
    assert_eq!(report.model, ModelCheck::Other);
    assert_eq!(report.raw_model.map(|m| m.as_str().to_owned()).as_deref(), Some("other"));
    let odd = run(named("a b\\\"c").as_bytes(), &[], false).1.totals().report();
    assert_eq!(odd.raw_model.unwrap().as_str(), "a_b__c", "made safe to log, escapes kept raw");
}

#[test]
fn the_report_says_complete_only_for_a_normal_end() {
    let token = event(r#"{"choices":[{"delta":{"content":"hi"}}]}"#);
    let stop = event(r#"{"choices":[{"delta":{},"finish_reason":"stop"}]}"#);
    let complete = |stream: String| run(stream.as_bytes(), &[], false).1.totals().report().complete;
    assert!(!complete(token.clone()), "cut after a token");
    assert!(complete(format!("{token}{stop}")));
    assert!(complete(format!("{token}data: [DONE]\n\n")));
    assert!(!complete(format!("{token}{stop}{}", event(r#"{"error":{"message":"late"}}"#))));
    let (_, proxy) = run(format!("data: [DONE]\n\n{token}").as_bytes(), &[], false);
    assert!(proxy.totals().after_done, "a provider that talks past its own end marker is noted");
}

#[test]
fn usage_on_every_chunk_does_not_complete_a_cut_stream() {
    // Some providers report running usage with every chunk. v1 calls each such chunk terminal;
    // a stream cut after the first token would then count as complete.
    let chunk = event(
        r#"{"choices":[{"delta":{"content":"hi"},"finish_reason":null}],"usage":{"prompt_tokens":5,"completion_tokens":1}}"#,
    );
    let (_, proxy) = run(chunk.repeat(3).as_bytes(), &[], false);
    let totals = proxy.totals();
    assert!(totals.terminal, "v1's signal: token and terminal at once");
    assert!(
        !totals.finished && !totals.complete(),
        "no finish reason, no end marker: not complete"
    );
    assert_eq!(totals.usage.unwrap().unwrap().prompt(), 5, "the last running count is kept");
    let finish = event(
        r#"{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":3}}"#,
    );
    let (_, proxy) = run(format!("{chunk}{finish}").as_bytes(), &[], false);
    assert!(proxy.totals().finished && proxy.totals().complete());
}

#[test]
fn the_router_tap_reads_what_the_proxy_wrote() {
    let upstream = format!(
        "{}{}{}data: [DONE]\n\n",
        event(
            r#"{"model":"deepseek-v4.1-flash-1017","system_fingerprint":"f","choices":[{"delta":{"content":"h\u00e9llo","reasoning":"abc"}}]}"#
        ),
        event(r#"{"error":null,"choices":[{"delta":{},"finish_reason":"stop"}]}"#),
        event(
            r#"{"choices":[],"usage":{"prompt_tokens":38,"completion_tokens":19,"completion_tokens_details":{"reasoning_tokens":16},"prompt_cache_hit_tokens":12}}"#
        ),
    );
    let (cleaned, proxy) = run(upstream.as_bytes(), VENDOR, false);
    let mut tap = Tap::new(PUBLIC, EVENT_BYTES_MAX);
    let mut signals = Vec::new();
    for chunk in cleaned.as_bytes().chunks(5) {
        tap.feed(chunk, |verdict| signals.push(verdict.signal)).unwrap();
    }
    tap.finish(|verdict| signals.push(verdict.signal)).unwrap();
    assert_eq!(signals, [Signal::Token, Signal::Terminal, Signal::Terminal, Signal::Done]);
    let (ours, theirs) = (tap.totals(), proxy.totals());
    assert_eq!(ours.model, ModelCheck::Expected, "the customer sees the public id");
    assert_eq!((ours.visible_chars, ours.reasoning_chars), (5, 3));
    assert_eq!(
        (ours.tokens, ours.done, ours.terminal),
        (theirs.tokens, theirs.done, theirs.terminal)
    );
    // The vendor's cached spelling was cut on the way: only the proxy saw it.
    assert_eq!(theirs.usage.unwrap().unwrap().cached(), 12);
    assert_eq!(ours.usage.unwrap().unwrap().cached(), 0);
    tap.reset();
    assert_eq!(*tap.totals(), Totals::default());
}

#[test]
fn a_whole_json_body_is_cleaned_the_same_way() {
    let cleaner = Cleaner::new(CleanConfig {
        public_model: PUBLIC,
        strip: VENDOR,
        keep_only: None,
        keep_comments: false,
        force_shape: false,
    })
    .unwrap();
    let body = "{\n  \"model\": \"up\",\n  \"system_fingerprint\": \"f\",\n  \"choices\": [{\"message\": {\"content\": \"hi\", \"reasoning_details\": []}, \"logprobs\": null}],\n  \"usage\": {\"prompt_tokens\": 1, \"completion_tokens\": 1, \"estimated_cost\": 1e-9}\n}\n";
    let mut out = Vec::new();
    let (verdict, emitted) = cleaner.document(body.as_bytes(), &mut out);
    assert_eq!(emitted, Emitted::Forwarded);
    assert_eq!(verdict.signal, Signal::Terminal);
    let expected = format!(
        "{{\n  \"model\": \"{PUBLIC}\",\n  \"choices\": [{{\"message\": {{\"content\": \"hi\"}}}}],\n  \"usage\": {{\"prompt_tokens\": 1, \"completion_tokens\": 1}}\n}}\n"
    );
    assert_eq!(String::from_utf8(out).unwrap(), expected);
    let mut out = b"kept".to_vec();
    assert_eq!(
        cleaner.document(b"<html>502</html>", &mut out).1,
        Emitted::Dropped(Dropped::Unreadable)
    );
    assert_eq!(out, b"kept", "nothing is appended for a body that cannot be cleaned");
}

#[test]
fn a_cleaner_cannot_be_built_from_unsafe_settings() {
    let build = |public_model, strip| {
        Cleaner::new(CleanConfig {
            public_model,
            strip,
            keep_only: None,
            keep_comments: false,
            force_shape: false,
        })
        .map(|_| ())
    };
    for id in ["", "a\"b", "a\\b", "a\nb", "\u{e9}"] {
        assert_eq!(build(id, &[]), Err(CleanConfigError::UnsafeId), "{id:?}");
    }
    const EMPTY: &[StripRule] = &[StripRule { scope: Scope::Top, key: "" }];
    assert_eq!(build(PUBLIC, EMPTY), Err(CleanConfigError::BadRule));
    const MANY: &[StripRule] = &[StripRule { scope: Scope::Top, key: "k" }; 33];
    assert_eq!(build(PUBLIC, MANY), Err(CleanConfigError::BadRule));
    assert_eq!(build(PUBLIC, &MANY[..32]), Ok(()));
}

fn shaped(keep_only: Option<&'static [StripRule]>) -> Cleaner {
    Cleaner::new(CleanConfig {
        public_model: PUBLIC,
        strip: &[],
        keep_only,
        keep_comments: false,
        force_shape: true,
    })
    .unwrap()
}

fn clean_data(cleaner: &mut Cleaner, data: &str) -> String {
    let stream = format!("data: {data}\n\n");
    let mut splitter = sn46_wire::sse::Splitter::new(sn46_wire::sse::EVENT_BYTES_MAX);
    let mut out = Vec::new();
    splitter
        .feed(stream.as_bytes(), |event| {
            cleaner.event(&event, &mut out);
        })
        .unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn a_forced_shape_writes_our_object_and_finish_reasons() {
    let mut cleaner = shaped(None);
    let out = clean_data(
        &mut cleaner,
        r#"{"object":"vendor.chunk","choices":[{"delta":{},"finish_reason":"eos"},{"delta":{},"finish_reason":"l\u0065ngth"},{"delta":{},"finish_reason":null}]}"#,
    );
    assert_eq!(
        out,
        "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"},{\"delta\":{},\"finish_reason\":\"l\\u0065ngth\"},{\"delta\":{},\"finish_reason\":null}]}\n\n",
        "an escaped allowed reason is allowed; an unknown one is stop; null stays"
    );
    let mut document = Vec::new();
    cleaner.document(
        br#"{"object":"x","choices":[{"message":{"content":"hi"},"finish_reason":"end_turn"}]}"#,
        &mut document,
    );
    assert_eq!(
        String::from_utf8(document).unwrap(),
        r#"{"object":"chat.completion","choices":[{"message":{"content":"hi"},"finish_reason":"stop"}]}"#
    );
}

#[test]
fn a_forced_shape_cuts_lookalikes_of_the_keys_we_write() {
    // W2: without an allow list, a parser that ignores case would read these as ours.
    let mut cleaner = shaped(None);
    let out = clean_data(
        &mut cleaner,
        r#"{"Model":"leak","MODEL":"leak","i_d":"x","Error":{"m":1},"OBJECT":"x","model":"m","usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
    );
    assert_eq!(
        out,
        format!(
            "data: {{\"model\":\"{PUBLIC}\",\"usage\":{{\"prompt_tokens\":1,\"completion_tokens\":1}}}}\n\n"
        )
    );
}

#[test]
fn the_allow_list_reaches_into_usage_details_and_tool_calls() {
    let mut cleaner = shaped(Some(sn46_wire::clean::OPENAI_FIELDS));
    let out = clean_data(
        &mut cleaner,
        r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"f","arguments":"{}"},"x_vendor":"leak"}]}}],"usage":{"prompt_tokens":3,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":1,"x_vendor":"leak"}}}"#,
    );
    assert!(!out.contains("leak"), "{out}");
    assert!(out.contains(r#""function":{"name":"f","arguments":"{}"}"#), "{out}");
    assert!(out.contains(r#""cached_tokens":1"#), "{out}");
}

fn tokens_stream(tokens: usize, finish_at: Option<usize>) -> String {
    let mut stream = String::new();
    for i in 0..tokens {
        let finish = if Some(i + 1) == finish_at { r#""stop""# } else { "null" };
        stream.push_str(&format!(
            "data: {{\"model\":\"{UPSTREAM}\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i}\"}},\"finish_reason\":{finish}}}]}}\n\n"
        ));
    }
    stream.push_str(&format!("data: {{\"model\":\"{UPSTREAM}\",\"choices\":[],\"usage\":{{\"prompt_tokens\":5,\"completion_tokens\":{tokens}}}}}\n\n"));
    stream.push_str("data: [DONE]\n\n");
    stream
}

fn cut(stream: &str, limit: u32, id: bool) -> (String, ProxyStream) {
    let mut proxy = proxy(&[], false);
    if id {
        proxy.cleaner_mut().set_completion_id("chatcmpl-ours").unwrap();
    }
    proxy.cut_at(limit);
    let mut out = Vec::new();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    proxy.finish(&mut out).unwrap();
    (String::from_utf8(out).unwrap(), proxy)
}

#[test]
fn a_floor_above_the_limit_is_cut_at_the_limit() {
    // Surplus gives 16 tokens for a limit of 3: the customer gets 3 and our own `length`.
    let (out, proxy) = cut(&tokens_stream(16, Some(16)), 3, true);
    assert!(out.contains(r#""content":"t2""#) && !out.contains(r#""content":"t3""#), "{out}");
    let closing = format!(
        "data: {{\"id\":\"chatcmpl-ours\",\"object\":\"chat.completion.chunk\",\"model\":\"{PUBLIC}\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"length\"}}]}}\n\n"
    );
    assert_eq!(out.matches(&closing).count(), 1, "{out}");
    assert!(
        !out.contains(r#""finish_reason":"stop""#),
        "the provider's own finish is past the cut"
    );
    assert!(out.contains(r#""completion_tokens":16"#), "usage still passes");
    assert!(out.ends_with("data: [DONE]\n\n"));
    assert_eq!(proxy.token_events(), 3);
    assert_eq!(proxy.dropped(Dropped::PastLimit), 13);
    let totals = proxy.totals();
    assert_eq!(
        totals.visible_chars,
        10 * 2 + 6 * 3,
        "the tap reads what the provider made: {totals:?}"
    );
}

#[test]
fn an_answer_that_ends_within_the_limit_is_not_cut() {
    let (out, proxy) = cut(&tokens_stream(2, Some(2)), 3, false);
    assert!(!out.contains(r#""finish_reason":"length""#), "{out}");
    assert!(out.contains(r#""finish_reason":"stop""#));
    assert_eq!((proxy.token_events(), proxy.dropped(Dropped::PastLimit)), (2, 0));
    // Without a cut nothing changes.
    let (whole, plain) = run(tokens_stream(16, Some(16)).as_bytes(), &[], false);
    assert_eq!(plain.token_events(), 16);
    assert!(!whole.contains(r#""finish_reason":"length""#));
}

#[test]
fn a_multi_line_usage_event_past_the_cut_is_written_line_by_line() {
    // Codex gate pass 8: the joined data keeps its newlines; every line needs its `data:`.
    let mut stream = String::new();
    for i in 0..5 {
        stream.push_str(&format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i}\"}}}}]}}\n\n"
        ));
    }
    stream.push_str("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"late\"},\"finish_reason\":\"stop\"}],\n");
    stream.push_str("data: \"usage\":{\"prompt_tokens\":5,\"completion_tokens\":6}}\n\n");
    let (out, _) = cut(&stream, 3, false);
    for line in out.lines().filter(|line| !line.is_empty()) {
        assert!(line.starts_with("data: "), "a line without its field: {line:?}\n{out}");
    }
    let (blocks, failed) = {
        let mut splitter = sn46_wire::sse::Splitter::new(EVENT_BYTES_MAX);
        let mut datas = Vec::new();
        let result = splitter.feed(out.as_bytes(), |event| {
            datas.push(event.data.map(<[u8]>::to_vec));
        });
        (datas, result.is_err())
    };
    assert!(!failed);
    let usage = blocks.iter().flatten().find(|d| String::from_utf8_lossy(d).contains("usage"));
    let usage: serde_json::Value = serde_json::from_slice(usage.expect("the usage event")).unwrap();
    assert_eq!(usage["choices"], serde_json::json!([]));
    assert_eq!(usage["usage"]["completion_tokens"], 6);
}

#[test]
fn a_usage_event_past_the_cut_keeps_an_empty_choices_array() {
    // Codex gate pass 6: an OpenAI usage chunk carries `"choices":[]`, not no choices.
    let mut stream = String::new();
    for i in 0..5 {
        stream.push_str(&format!(
            "data: {{\"created\":1700000000,\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i}\"}}}}]}}\n\n"
        ));
    }
    stream.push_str("data: {\"created\":1700000000,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"last\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":6}}\n\n");
    let (out, _) = cut(&stream, 3, false);
    let usage_line = out.lines().find(|line| line.contains("completion_tokens")).unwrap();
    assert!(usage_line.contains(r#""choices":[]"#), "{usage_line}");
    assert!(!usage_line.contains("last"), "{usage_line}");
    let data = usage_line.trim_start_matches("data: ");
    serde_json::from_str::<serde_json::Value>(data).expect("strict JSON");
}

#[test]
fn our_length_chunk_carries_the_upstream_created() {
    // Codex gate pass 6: `created` is a required chunk field; ours takes the provider's.
    let stream: String = (0..5)
        .map(|i| format!("data: {{\"created\":1700000123,\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i}\"}}}}]}}\n\n"))
        .collect();
    let (out, _) = cut(&stream, 2, true);
    let closing = out.lines().find(|line| line.contains(r#""finish_reason":"length""#)).unwrap();
    assert!(closing.contains(r#""created":1700000123"#), "{closing}");
    serde_json::from_str::<serde_json::Value>(closing.trim_start_matches("data: ")).expect("JSON");
}

#[test]
fn usage_in_an_event_past_the_cut_still_reaches_the_customer() {
    // Codex gate pass 1: the provider's last event carries tokens, its finish and its usage
    // together; the tokens and finish are past the cut, the usage is not withheld.
    let mut stream = String::new();
    for i in 0..15 {
        stream.push_str(&format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i}\"}}}}]}}\n\n"
        ));
    }
    stream.push_str("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"last\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":16}}\n\n");
    let (out, proxy) = cut(&stream, 3, false);
    assert!(out.contains(r#""completion_tokens":16"#), "{out}");
    assert!(!out.contains("last") && !out.contains(r#""finish_reason":"stop""#), "{out}");
    assert_eq!(proxy.token_events(), 3);
}

#[test]
fn only_retained_answer_text_counts_toward_the_cut() {
    // Codex gate pass 3: reasoning the allow list strips is no answer, so it cannot use up the
    // customer's limit.
    let mut proxy = ProxyStream::new(
        Cleaner::new(CleanConfig {
            public_model: PUBLIC,
            strip: &[],
            keep_only: Some(sn46_wire::clean::THINKING_OFF_FIELDS),
            keep_comments: false,
            force_shape: true,
        })
        .unwrap(),
        UPSTREAM,
        EVENT_BYTES_MAX,
    );
    proxy.cut_at(1);
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"hmm\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Answer\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" more\"}}]}\n\n",
    );
    let mut out = Vec::new();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains(r#""content":"Answer""#), "{out}");
    assert!(!out.contains(" more") && !out.contains("hmm"), "{out}");
    assert!(out.contains(r#""finish_reason":"length""#), "{out}");
    assert_eq!(proxy.token_events(), 1);
    assert_eq!(proxy.totals().reasoning_chars, 3, "the tap still reads the provider's own bytes");
}

#[test]
fn refusal_text_counts_toward_the_cut_and_stops_after_it() {
    // Codex gate pass 4: a refusal is answer text the customer reads.
    let mut proxy = proxy(&[], false);
    proxy.cut_at(1);
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"I can\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"not.\"}}]}\n\n",
    );
    let mut out = Vec::new();
    proxy.feed(stream.as_bytes(), &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("I can") && out.contains(r#""finish_reason":"length""#), "{out}");
    assert!(!out.contains("not."), "{out}");
    assert_eq!((proxy.token_events(), proxy.dropped(Dropped::PastLimit)), (1, 1));
}

#[test]
fn a_cleaner_never_prints_customer_text() {
    // AGENTS.md: customer text never in Debug. The scratch buffer keeps the last event written
    // anew (two data lines); its Debug must not show it.
    let mut proxy = proxy(&[], false);
    let mut out = Vec::new();
    proxy
        .feed(b"data: {\"choices\":[{\"delta\":\ndata: {\"content\":\"secret\"}}]}\n\n", &mut out)
        .unwrap();
    assert!(String::from_utf8_lossy(&out).contains("secret"), "the event went through");
    let shown = format!("{proxy:?}");
    assert!(!shown.contains("secret") && !shown.contains("115, 101, 99"), "{shown}");
}

#[test]
fn an_escaped_error_finish_reason_is_read_as_error() {
    let (_, stream) = run(
        concat!(r#"data: {"choices":[{"delta":{"content":"x"},"finish_reason":"error"}]}"#, "\n\n")
            .as_bytes(),
        &[],
        false,
    );
    assert_eq!(stream.cleaner().last_finish().as_deref(), Some("error"));
}

#[test]
fn an_unreadable_event_does_not_change_the_remembered_finish_reason() {
    let input = concat!(
        r#"data: {"choices":[{"delta":{},"finish_reason":"error"}]}"#,
        "\n\n",
        r#"data: {"choices":[{"finish_reason":"stop","delta":7}]}"#,
        "\n\n"
    );
    let (_, stream) = run(input.as_bytes(), &[], false);
    assert_eq!(stream.cleaner().last_finish().as_deref(), Some("error"));
}
