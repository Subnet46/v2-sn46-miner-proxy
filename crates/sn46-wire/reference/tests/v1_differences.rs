//! Every place where sn46-wire deliberately differs from v1 (`relaycore`), pinned with both behaviours side by
//! side. `corner-cases-wire.md` lists them with the reason; a test here failing means one side changed.

use relaycore::clean::Cleaner as V1Cleaner;
use relaycore::provider::Models;
use sn46_wire::classify::{Signal, UsageError, UsageSeen, classify};
use sn46_wire_reference::v1::Mask;
use sn46_wire_reference::{mine, v1};

const UP: &str = "deepseek-v4.1-flash-1017";

fn ours(stream: &[u8]) -> Vec<Signal> {
    let (blocks, failed) = mine::blocks([stream], 1 << 20);
    assert!(!failed);
    blocks.iter().filter_map(|b| b.data.as_deref()).map(|d| classify(d).signal).collect()
}

fn ours_cleaned(stream: &str, keep_comments: bool) -> String {
    String::from_utf8(mine::cleaned([stream.as_bytes()], &[], keep_comments, UP).0).unwrap()
}

fn v1_cleaned(stream: &str) -> String {
    String::from_utf8(v1::cleaned_stream([stream.as_bytes()], Mask::None, mine::PUBLIC)).unwrap()
}

/// v1's usage meter over one line (its regex cleaner, which the v1 decoders report usage from).
/// v1 (2f45fad) reads prompt and completion only; it never reads cached tokens.
fn v1_usage(line: &str) -> Option<(u64, u64)> {
    let mut cleaner = V1Cleaner::new(|l| l, Models { public: mine::PUBLIC, upstream: UP });
    cleaner.push(format!("{line}\n").as_bytes());
    cleaner.usage().map(|u| (u.prompt, u.completion))
}

fn our_usage(data: &str) -> UsageSeen {
    classify(data.as_bytes()).usage
}

const TOKEN: &str = r#"{"choices":[{"delta":{"content":"hi"}}]}"#;

#[test]
fn splitter_a_bare_cr_ends_a_line() {
    // The event-stream format ends lines at CR, LF or CRLF. v1 knows LF and CRLF only: a provider (or anything in
    // between) using bare CR gets its whole stream read as one line.
    let stream = format!("data: {TOKEN}\r\rdata: [DONE]\r\r");
    assert_eq!(v1::signals([stream.as_bytes()]), [Signal::Other]);
    assert_eq!(ours(stream.as_bytes()), [Signal::Token, Signal::Done]);
    // The dangerous direction: v1 sees one harmless JSON line where a standard client sees two events.
    let hidden = "data: {\"a\":1,\r\r\"b\":2}\n\n";
    assert_eq!(v1::signals([hidden.as_bytes()]), [Signal::Other]);
    assert_eq!(mine::blocks([hidden.as_bytes()], 1 << 20).0.len(), 2);
}

#[test]
fn splitter_a_leading_byte_order_mark_is_dropped() {
    let stream = format!("\u{feff}data: {TOKEN}\n\ndata: [DONE]\n\n");
    assert_eq!(v1::signals([stream.as_bytes()]), [Signal::Done], "v1 loses the first event");
    assert_eq!(ours(stream.as_bytes()), [Signal::Token, Signal::Done]);
}

#[test]
fn cleaner_a_tail_without_its_blank_line_is_completed_not_passed_on_open() {
    let stream = "data: [DONE]";
    assert_eq!(v1::signals([stream.as_bytes()]), [Signal::Done]);
    assert_eq!(ours(stream.as_bytes()), [Signal::Done], "same reading");
    assert_eq!(v1_cleaned(stream), "data: [DONE]", "v1 forwards an event no standard client will dispatch");
    assert_eq!(ours_cleaned(stream, true), "data: [DONE]\n\n");
}

#[test]
fn classifier_an_array_is_not_a_chunk_a_choice_or_a_delta() {
    // serde's derive reads a struct from an array by position, so v1 finds a token in each of these.
    for data in [r#"[[[{"content":"hi"},null]],null,null]"#, r#"{"choices":[[{"content":"hi"},null]]}"#, r#"{"choices":[{"delta":["hi"]}]}"#] {
        assert_eq!(v1::classify(data.as_bytes()), Signal::Token, "{data}");
        let verdict = classify(data.as_bytes());
        assert_eq!((verdict.signal, verdict.unreadable), (Signal::Other, true), "{data}");
    }
    let terminal = r#"{"choices":[[null,"stop"]]}"#;
    assert_eq!(v1::classify(terminal.as_bytes()), Signal::Terminal);
    assert_eq!(classify(terminal.as_bytes()).signal, Signal::Other);
}

#[test]
fn classifier_invalid_utf8_in_a_skipped_string_is_unreadable() {
    let data = b"{\"id\":\"\xff\xfe\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}";
    assert_eq!(v1::classify(data), Signal::Token, "serde does not look inside strings it skips");
    assert!(classify(data).unreadable);
}

#[test]
fn classifier_a_lone_surrogate_in_a_skipped_string_is_unreadable() {
    let data = r#"{"id":"\ud800","choices":[{"delta":{"content":"hi"}}]}"#;
    assert_eq!(v1::classify(data.as_bytes()), Signal::Token);
    assert!(classify(data.as_bytes()).unreadable);
    // In a field v1 does read, it refuses too.
    let data = r#"{"choices":[{"delta":{"content":"\ud800"}}]}"#;
    assert_eq!(v1::classify(data.as_bytes()), Signal::Other);
    assert!(classify(data.as_bytes()).unreadable);
}

#[test]
fn classifier_nesting_beyond_the_limit_is_unreadable() {
    let data = format!(r#"{{"x":{}{},"choices":[{{"delta":{{"content":"hi"}}}}]}}"#, "[".repeat(5_000), "]".repeat(5_000));
    assert_eq!(v1::classify(data.as_bytes()), Signal::Token, "serde skips a value without a depth limit");
    assert!(classify(data.as_bytes()).unreadable);
}

#[test]
fn usage_a_usage_object_nested_elsewhere_is_not_the_usage() {
    let line = r#"data: {"choices":[],"vendor":{"usage":{"prompt_tokens":999,"completion_tokens":999}}}"#;
    assert_eq!(v1_usage(line), Some((999, 999)), "v1's regex meter reads the text, wherever it is");
    assert_eq!(our_usage(&line[6..]), UsageSeen::Absent);
}

#[test]
fn usage_counts_that_are_not_integers_are_errors_not_prefixes() {
    let line = |prompt: &str| format!(r#"data: {{"choices":[],"usage":{{"prompt_tokens":{prompt},"completion_tokens":2}}}}"#);
    assert_eq!(v1_usage(&line("1.5")), Some((1, 2)), "v1 reads the digits before the point");
    assert_eq!(v1_usage(&line("7e3")), Some((7, 2)), "and before the exponent");
    assert_eq!(v1_usage(&line("-1")), None, "and silently reads nothing for a negative count");
    assert_eq!(v1_usage(&line("18446744073709551616")), None);
    for bad in ["1.5", "7e3", "-1", "18446744073709551616"] {
        assert_eq!(our_usage(&line(bad)[6..]), UsageSeen::Object(Err(UsageError::NotACount)), "{bad}");
    }
}

#[test]
fn usage_impossible_and_ambiguous_counts_are_errors() {
    let above = r#"data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":11}}}"#;
    assert_eq!(v1_usage(above), Some((10, 2)), "v1 ignores cached tokens, impossible or not");
    assert!(matches!(our_usage(&above[6..]), UsageSeen::Object(Err(UsageError::Impossible(_)))));
    let twice = r#"data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens":99}}"#;
    assert_eq!(v1_usage(twice), Some((10, 2)), "v1 takes the first; a last-wins reader bills 99");
    assert_eq!(our_usage(&twice[6..]), UsageSeen::Object(Err(UsageError::Duplicate)));
    let differ = r#"data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_cache_hit_tokens":8,"prompt_tokens_details":{"cached_tokens":0}}}"#;
    assert_eq!(v1_usage(differ), Some((10, 2)), "v1 ignores both cached spellings");
    assert_eq!(our_usage(&differ[6..]), UsageSeen::Object(Err(UsageError::CachedDisagree { standard: 0, vendor: 8 })));
}

#[test]
fn cleaner_a_model_key_with_an_escape_is_still_the_model() {
    // A leak in v1: the provider's own model id reaches the customer.
    let stream = format!("data: {{\"\\u006dodel\":\"{UP}\",\"choices\":[]}}\n\n");
    assert_eq!(v1_cleaned(&stream), stream);
    assert_eq!(ours_cleaned(&stream, true), stream.replace(UP, mine::PUBLIC));
}

#[test]
fn cleaner_a_model_that_is_not_a_string_is_replaced_too() {
    let stream = format!("data: {{\"model\":{{\"id\":\"{UP}\"}},\"choices\":[]}}\n\n");
    assert_eq!(v1_cleaned(&stream), stream);
    assert_eq!(ours_cleaned(&stream, true), format!("data: {{\"model\":\"{}\",\"choices\":[]}}\n\n", mine::PUBLIC));
}

#[test]
fn cleaner_a_model_key_below_the_top_level_is_left_alone() {
    let stream = "data: {\"choices\":[{\"delta\":{\"model\":\"x\",\"tool_calls\":[{\"function\":{\"model\":\"y\"}}]}}]}\n\n";
    assert_eq!(v1_cleaned(stream).matches(mine::PUBLIC).count(), 2, "v1 rewrites the field at any depth");
    assert_eq!(ours_cleaned(stream, true), stream);
}

#[test]
fn cleaner_only_the_model_value_changes_not_the_spacing_around_it() {
    let stream = "data: {\"model\" :\t\"x\",\"choices\":[]}\n\n";
    assert_eq!(v1_cleaned(stream), format!("data: {{\"model\":\"{}\",\"choices\":[]}}\n\n", mine::PUBLIC));
    assert_eq!(ours_cleaned(stream, true), format!("data: {{\"model\" :\t\"{}\",\"choices\":[]}}\n\n", mine::PUBLIC));
}

#[test]
fn cleaner_comments_are_not_json() {
    let stream = ": \"model\":\"x\"\n\n";
    assert_eq!(v1_cleaned(stream), format!(": \"model\":\"{}\"\n\n", mine::PUBLIC), "v1 rewrites inside a comment");
    assert_eq!(ours_cleaned(stream, true), stream);
    assert_eq!(ours_cleaned(stream, false), "");
}

#[test]
fn cleaner_what_cannot_be_read_is_not_forwarded() {
    let stream = "data: {\"vendor_secret\":1,\"choices\":[\n\ndata: [\"x\"]\n\ndata: plain text\n\n";
    assert_eq!(v1_cleaned(stream), stream);
    assert_eq!(ours_cleaned(stream, true), "");
}

#[test]
fn cleaner_a_provider_error_event_is_withheld() {
    let stream = "data: {\"error\":{\"message\":\"deepinfra: internal error\"}}\n\n";
    assert_eq!(v1_cleaned(stream), stream, "v1's plain cleaner forwards the provider's text");
    assert_eq!(v1::signals([stream.as_bytes()]), ours(stream.as_bytes()));
    assert_eq!(ours_cleaned(stream, true), "");
}

#[test]
fn cleaner_lines_beside_the_data_are_dropped_and_several_data_lines_rewritten() {
    let stream = "id: 9\n: note\ndata: {\"choices\":\ndata: []}\n\nretry: 0\n\n";
    assert_eq!(v1_cleaned(stream), stream);
    assert_eq!(ours_cleaned(stream, true), "data: {\"choices\":\ndata: []}\n\n");
}

#[test]
fn cleaner_a_vendor_field_is_cut_whatever_its_value_and_only_where_listed() {
    let cut = |stream: &str| String::from_utf8(mine::cleaned([stream.as_bytes()], mine::COST, true, UP).0).unwrap();
    let old = |stream: &str| String::from_utf8(v1::cleaned_stream([stream.as_bytes()], Mask::DeepInfra, mine::PUBLIC)).unwrap();
    let null = "data: {\"usage\":{\"a\":1,\"estimated_cost\":null}}\n\n";
    assert_eq!(old(null), null, "v1 cuts numbers only");
    assert_eq!(cut(null), "data: {\"usage\":{\"a\":1}}\n\n");
    let elsewhere = "data: {\"x\":{\"a\":1,\"estimated_cost\":2}}\n\n";
    assert_eq!(old(elsewhere), "data: {\"x\":{\"a\":1}}\n\n", "v1 cuts the name wherever it appears");
    assert_eq!(cut(elsewhere), elsewhere);
}

#[test]
fn request_v1_rewrites_the_first_textual_model_wherever_it_is() {
    // v1's request rewrite is a regex over the body: it replaces the first `"model":"<id>"` it finds, even one
    // nested in a message, and never sees a key written with an escape. Both leave the top-level model as the
    // customer wrote it. The v2 splice (tests/rewrite.rs, fuzz target `rewrite`) reads the top-level object.
    let pattern = regex::bytes::Regex::new(r#""model"\s*:\s*"(public-id)""#).unwrap();
    let nested = br#"{"messages":[{"role":"user","model":"public-id"}],"model":"public-id"}"#;
    let out = relaycore::clean::rewrite_request(nested, &pattern, "upstream-id");
    assert_eq!(out, br#"{"messages":[{"role":"user","model":"upstream-id"}],"model":"public-id"}"#);
    let escaped = br#"{"\u006dodel":"public-id","messages":[]}"#;
    assert_eq!(relaycore::clean::rewrite_request(escaped, &pattern, "upstream-id"), escaped);
}

#[test]
fn cleaner_v1_can_swallow_an_event_boundary() {
    // Found by the fuzzer. v1's model regex lets a value run over line ends: a `"model":"` that is not closed on
    // its own line (in a comment, or in broken data) matches up to the next quote, which is in the next event.
    // The customer gets the two fused into one comment and never sees the event.
    let stream = ": x-note \"model\":\"unterminated\n\ndata: {\"id\":\"a\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n";
    let fused = v1_cleaned(stream);
    assert_eq!(fused, format!(": x-note \"model\":\"{}\"id\":\"a\",\"choices\":[{{\"delta\":{{\"content\":\"hi\"}}}}]}}\n\n", mine::PUBLIC));
    assert_eq!(v1::signals([fused.as_bytes()]), [], "what v1 hands the customer holds no event at all");
    assert_eq!(v1::signals([stream.as_bytes()]), [Signal::Token], "though v1 itself counted a token");
    assert_eq!(ours_cleaned(stream, true), stream);
    assert_eq!(ours_cleaned(stream, false), &stream[stream.find("data:").unwrap()..]);
}
