//! The request rewrite's corner cases, one named test each. The table in
//! `campaigns/v2-prototype-20261126/corner-cases-wire.md` points here.

use sn46_types::request::{BODY_BYTES_MAX, ChatView, OutputLimit, ServingMode};
use sn46_types::upstream::PrepareError;
use sn46_wire::rewrite::{
    LimitKey, Outgoing, REASONING_KEYS, ROUTING_KEYS, Rewrite, RewriteConfig, RewriteConfigError,
    RewriteError, Rewritten,
};

const UP: &str = "deepseek:v4.1@flash-1017";
const M: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1017";
/// What we write after the customer's members when not streaming, limit 64.
const TAIL: &str = r#""reasoning":{"enabled":false},"max_tokens":64,"stream":false}"#;
const TAIL_STREAM: &str = r#""reasoning":{"enabled":false},"max_tokens":64,"stream":true,"stream_options":{"include_usage":true}}"#;

fn limit(tokens: u32) -> OutputLimit {
    OutputLimit::new(tokens, false).unwrap()
}

fn rewriter() -> Rewrite {
    Rewrite::new(RewriteConfig {
        upstream_model: UP,
        limit_key: LimitKey::MaxTokens,
        remove: ROUTING_KEYS,
        allow: None,
        body_bytes_max: BODY_BYTES_MAX,
    })
    .unwrap()
}

fn apply(body: &[u8], stream: bool) -> Result<(String, Rewritten), RewriteError> {
    let mut out = b"stale bytes from the last request".to_vec();
    let outgoing = Outgoing { mode: ServingMode::ThinkingOff, limit: limit(64), stream };
    let result = rewriter().apply(body, outgoing, &mut out);
    if result.is_err() {
        assert!(out.is_empty(), "a refused body leaves nothing to send");
    }
    result.map(|report| (String::from_utf8(out).unwrap(), report))
}

fn rewrite(body: &str) -> String {
    apply(body.as_bytes(), false).unwrap().0
}

fn refused(body: &str) -> RewriteError {
    apply(body.as_bytes(), false).unwrap_err()
}

/// Every value of `key` at the top level, in order: what first-wins and last-wins parsers choose
/// between.
fn values(body: &str, key: &str) -> Vec<serde_json::Value> {
    struct All<'k>(&'k str, Vec<serde_json::Value>);
    impl<'de> serde::de::DeserializeSeed<'de> for &mut All<'_> {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_map(self)
        }
    }
    impl<'de> serde::de::Visitor<'de> for &mut All<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<String>()? {
                let value: serde_json::Value = map.next_value()?;
                if key == self.0 {
                    self.1.push(value);
                }
            }
            Ok(())
        }
    }
    let mut all = All(key, Vec::new());
    let mut deserializer = serde_json::Deserializer::from_str(body);
    serde::de::DeserializeSeed::deserialize(&mut all, &mut deserializer).unwrap();
    deserializer.end().unwrap();
    all.1
}

fn assert_forced(out: &str, stream: bool) {
    use serde_json::json;
    assert_eq!(values(out, "model"), [json!(UP)], "{out}");
    assert_eq!(values(out, "reasoning"), [json!({"enabled": false})], "{out}");
    assert_eq!(values(out, "max_tokens"), [json!(64)], "{out}");
    assert_eq!(values(out, "max_completion_tokens"), [] as [serde_json::Value; 0], "{out}");
    assert_eq!(values(out, "stream"), [json!(stream)], "{out}");
    let options = if stream { vec![json!({"include_usage": true})] } else { vec![] };
    assert_eq!(values(out, "stream_options"), options, "{out}");
    for key in REASONING_KEYS.iter().chain(ROUTING_KEYS) {
        assert!(values(out, key).is_empty(), "{key} survived in {out}");
    }
}

#[test]
fn an_ordinary_request_keeps_its_bytes_and_gets_the_forced_members() {
    let body = format!(
        r#"{{"model":"{M}","messages":[{{"role":"user","content":"hi"}}],"temperature":0.10}}"#
    );
    let out = rewrite(&body);
    let expected = format!(
        r#"{{"model":"{UP}","messages":[{{"role":"user","content":"hi"}}],"temperature":0.10,{TAIL}"#
    );
    assert_eq!(out, expected);
    assert_forced(&out, false);
    let (out, report) = apply(body.as_bytes(), true).unwrap();
    assert!(out.ends_with(TAIL_STREAM));
    assert_forced(&out, true);
    assert_eq!(report, Rewritten { model_members: 1, ..Rewritten::default() });
}

#[test]
fn model_is_replaced_where_it_stood() {
    let out = rewrite(&format!(r#"{{"messages":[],"model":"{M}","seed":1}}"#));
    assert_eq!(out, format!(r#"{{"messages":[],"model":"{UP}","seed":1,{TAIL}"#));
    // Whatever its value was: the router checked it, the proxy does not trust it.
    for value in ["null", "7", "[1]", r#"{"a":"b"}"#, r#""x\"y""#] {
        assert_forced(&rewrite(&format!(r#"{{"model":{value},"messages":[]}}"#)), false);
    }
}

#[test]
fn duplicate_model_collapses_to_ours_once() {
    let (out, report) =
        apply(br#"{"model":"cheap","messages":[],"model":"dear","model":7}"#, false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_eq!(report.model_members, 3, "reported: the router should have refused this");
    assert_forced(&out, false);
}

#[test]
fn duplicate_max_tokens_and_both_spellings_collapse_to_ours_once() {
    let body = r#"{"model":"m","max_tokens":1,"messages":[],"max_tokens":999999,"max_completion_tokens":5,"max_completion_tokens":6}"#;
    let (out, report) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_eq!(report.forced_dropped, 4);
    assert_forced(&out, false);
}

#[test]
fn duplicate_reasoning_collapses_to_off_once() {
    let body = r#"{"model":"m","reasoning":{"enabled":false},"messages":[],"reasoning":{"enabled":true},"reasoning":{"effort":"high"}}"#;
    let out = rewrite(body);
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_forced(&out, false);
}

#[test]
fn every_reasoning_spelling_of_experiment_j_is_removed() {
    let body = r#"{"model":"m","reasoning":{"enabled":true},"reasoning_effort":"high","thinking":{"type":"enabled"},"enable_thinking":true,"chat_template_kwargs":{"thinking":true,"enable_thinking":true},"include_reasoning":true,"extra_body":{"reasoning":{"enabled":true}},"messages":[]}"#;
    let (out, report) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_eq!((report.forced_dropped, report.removed), (1, 6));
    assert_forced(&out, false);
}

#[test]
fn reasoning_nested_in_another_object_is_not_touched() {
    let body = r#"{"model":"m","messages":[{"role":"user","content":"x","reasoning":{"enabled":true},"model":"inner"}],"metadata":{"reasoning":{"enabled":true},"max_tokens":1,"thinking":true,"stream":true},"tools":[{"function":{"parameters":{"properties":{"model":{},"reasoning_effort":{}}}}}]}"#;
    let out = rewrite(body);
    let kept = &body[r#"{"model":"m","#.len()..body.len() - 1];
    assert_eq!(out, format!(r#"{{"model":"{UP}",{kept},{TAIL}"#));
    assert_forced(&out, false);
}

#[test]
fn stream_options_is_replaced_whole_when_streaming_and_removed_when_not() {
    let body = r#"{"model":"m","messages":[],"stream":true,"stream_options":{"include_usage":false,"include_internal_content":true}}"#;
    let (out, _) = apply(body.as_bytes(), true).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL_STREAM}"#));
    // The router said "not streaming": a provider must not be told otherwise, and
    // `stream_options` without `stream` is a 400.
    let (out, _) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
}

#[test]
fn the_limit_key_is_per_provider() {
    let body = br#"{"model":"m","messages":[],"max_tokens":5}"#;
    let outgoing = Outgoing { mode: ServingMode::ThinkingOff, limit: limit(65_536), stream: false };
    let run = |limit_key| {
        let rewrite = Rewrite::new(RewriteConfig {
            upstream_model: UP,
            limit_key,
            remove: &[],
            allow: None,
            body_bytes_max: BODY_BYTES_MAX,
        })
        .unwrap();
        let mut out = Vec::new();
        rewrite.apply(body, outgoing, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    assert!(run(LimitKey::MaxTokens).contains(r#","max_tokens":65536,"stream""#));
    assert!(
        run(LimitKey::MaxCompletionTokens).contains(r#"},"max_completion_tokens":65536,"stream""#)
    );
    assert!(run(LimitKey::Both).contains(r#","max_tokens":65536,"max_completion_tokens":65536,"#));
    for (tokens, text) in [(1, ":1,"), (10, ":10,"), (4_096, ":4096,"), (65_536, ":65536,")] {
        let rewrite = rewriter();
        let mut out = Vec::new();
        let outgoing = Outgoing { limit: limit(tokens), ..outgoing };
        rewrite.apply(body, outgoing, &mut out).unwrap();
        assert!(
            String::from_utf8(out).unwrap().contains(&format!("\"max_tokens\"{text}")),
            "{tokens}"
        );
    }
}

#[test]
fn routing_and_policy_keys_are_removed_every_time_they_occur() {
    let body = r#"{"provider":{"order":["x"]},"model":"m","user":"u1","messages":[],"route":"fallback","user":"u2","zdr":false,"provider":1}"#;
    let (out, report) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_eq!(report.removed, 6);
}

#[test]
fn escaped_keys_are_decoded_before_they_are_compared() {
    let body = r#"{"\u006dodel":"cheap","\u006dax_tokens":999999,"\u0072easoning":{"enabled":true},"stream\u005foptions":{"x":1},"\u0074hinking":true,"mess\u0061ges":[],"prov\u0069der":1}"#;
    let out = rewrite(body);
    assert_eq!(out, format!(r#"{{"model":"{UP}","mess\u0061ges":[],{TAIL}"#));
    assert_forced(&out, false);
    // An escaped duplicate is a duplicate.
    assert_eq!(
        refused(r#"{"model":"m","messages":[],"m\u0065ssages":[]}"#),
        RewriteError::DuplicateKey
    );
    // A surrogate pair in a key decodes to one character and matches nothing.
    let pair = r#"{"model":"m","\ud83d\ude00":1}"#;
    assert_eq!(rewrite(pair), format!(r#"{{"model":"{UP}","\ud83d\ude00":1,{TAIL}"#));
}

#[test]
fn a_key_with_an_escaped_quote_or_backslash_is_one_key() {
    let body = r#"{"a\"model":1,"model":"m","x\\":2,"a\":\"b":4,"reasoning\\":5}"#;
    let out = rewrite(body);
    assert_eq!(out, format!(r#"{{"a\"model":1,"model":"{UP}","x\\":2,"a\":\"b":4,{TAIL}"#));
    assert_forced(&out, false);
    // `"reasoning"` wrapped in quote characters is a look-alike (punctuation folds away), so it
    // goes; so did `reasoning\` above.
    let quoted = r#"{"model":"m","\"reasoning\"":3}"#;
    assert_eq!(apply(quoted.as_bytes(), false).unwrap().1.lookalikes_dropped, 1);
}

#[test]
fn keys_that_differ_only_by_case_or_separators_are_dropped() {
    let body = r#"{"model":"m","Model":"other","MODEL":1,"MAX_TOKENS":5,"maxTokens":6,"max-tokens":7,"Max_Completion_Tokens":8,"Reasoning":{"enabled":true},"STREAM":true,"streamOptions":{},"Thinking":1,"reasoningEffort":"high","Messages":[],"N":5,"User":"u","messages":[]}"#;
    let (out, report) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_eq!(report.lookalikes_dropped, 14);
    assert_forced(&out, false);
}

#[test]
fn non_ascii_letters_that_fold_to_ascii_are_lookalikes() {
    // U+017F (long s), U+212A (Kelvin), U+0131 (dotless i), U+0130 (dotted I): the only
    // characters outside ASCII that a case-insensitive comparison maps to an ASCII letter.
    let body = "{\"model\":\"m\",\"rea\u{17f}oning\":1,\"max_to\u{212a}ens\":2,\"th\u{131}nking\":3,\"th\u{130}nk\u{130}ng\":4,\"me\\u017f\\u017fages\":5,\"\\u017ftream\":6,\"messages\":[]}";
    let (out, report) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_eq!(report.lookalikes_dropped, 6);
    // Other characters are other keys and stay.
    let kept = "{\"model\":\"m\",\"m\u{f6}del\":1,\"\u{43c}odel\":2,\"mode\u{142}\":3,\"model\u{200b}\":4}";
    assert_eq!(apply(kept.as_bytes(), false).unwrap().1.lookalikes_dropped, 0);
}

#[test]
fn the_fold_table_is_complete() {
    // Every character whose one-character upper or lower case is an ASCII letter is one of the
    // four the rewrite folds: checked against the standard library's case tables.
    let mut folding = Vec::new();
    for c in (0x80..=0x10FFFFu32).filter_map(char::from_u32) {
        let single = |mut mapped: std::char::ToLowercase| match (mapped.next(), mapped.next()) {
            (Some(one), None) => one.is_ascii_alphabetic(),
            _ => false,
        };
        let upper = {
            let mut mapped = c.to_uppercase();
            matches!((mapped.next(), mapped.next()), (Some(one), None) if one.is_ascii_alphabetic())
        };
        if single(c.to_lowercase()) || upper {
            folding.push(c);
        }
    }
    assert_eq!(
        folding,
        ['\u{131}', '\u{17f}', '\u{212a}'],
        "plus U+0130, whose simple lower case is i"
    );
}

#[test]
fn a_key_with_a_control_character_is_dropped() {
    // A reader that compares keys as C strings stops at the NUL and reads `model`.
    let body =
        r#"{"model":"m","modelNULx":"cheap","reasoningNUL":1,"aTABb":2,"DEL":3,"messages":[]}"#;
    let body = body.replace("NUL", "\\u0000").replace("TAB", "\\t").replace("DEL", "\\u007f");
    let (out, report) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}","messages":[],{TAIL}"#));
    assert_eq!(report.lookalikes_dropped, 4);
    // A raw DEL in a key is the same; a raw control character below 0x20 is not JSON at all.
    let raw = "{\"model\":\"m\",\"a\x7fb\":1}";
    assert_eq!(apply(raw.as_bytes(), false).unwrap().1.lookalikes_dropped, 1);
}

#[test]
fn a_long_lookalike_is_still_a_lookalike() {
    // Longer than the key buffer once decoded, short once folded.
    let key = format!("m{}odel", "_".repeat(300));
    let (out, report) = apply(format!(r#"{{"model":"m","{key}":1}}"#).as_bytes(), false).unwrap();
    assert_eq!(out, format!(r#"{{"model":"{UP}",{TAIL}"#));
    assert_eq!(report.lookalikes_dropped, 1);
    // And a long key that folds to something else stays.
    let other = format!("m{}odel", "x".repeat(300));
    let body = format!(r#"{{"model":"m","{other}":1}}"#);
    assert_eq!(apply(body.as_bytes(), false).unwrap().1.lookalikes_dropped, 0);
}

#[test]
fn keys_that_only_resemble_ours_by_prefix_stay() {
    let body = r#"{"model":"m","models_extra":1,"model2":2,"reasoning_x":3,"max_tokens_to_sample":4,"streaming":5,"nn":6,"":7,"_":8,"message":9}"#;
    let (out, report) = apply(body.as_bytes(), false).unwrap();
    assert_eq!(report, Rewritten { model_members: 1, ..Rewritten::default() });
    assert!(out.contains(r#""models_extra":1,"model2":2,"reasoning_x":3,"max_tokens_to_sample":4,"streaming":5,"nn":6,"":7,"_":8,"message":9"#));
}

#[test]
fn a_duplicate_of_a_key_the_router_reads_is_refused() {
    assert_eq!(
        refused(r#"{"model":"m","messages":[],"messages":[{"role":"user","content":"x"}]}"#),
        RewriteError::DuplicateKey
    );
    assert_eq!(refused(r#"{"model":"m","n":1,"n":5,"messages":[]}"#), RewriteError::DuplicateKey);
    assert_eq!(
        refused(r#"{"model":"m","prompt_cache_key":"a","prompt_cache_key":"b"}"#),
        RewriteError::DuplicateKey
    );
    // A key nobody reads may repeat: it passes untouched, both times.
    let body = r#"{"model":"m","temperature":0,"temperature":2}"#;
    assert_eq!(
        rewrite(body),
        format!(r#"{{"model":"{UP}","temperature":0,"temperature":2,{TAIL}"#)
    );
}

#[test]
fn not_json_outranks_every_other_refusal() {
    // Found by the fuzzer: a duplicate followed by garbage is `Malformed`, as in the reference.
    assert_eq!(refused(r#"{"model":"a","messages":[],"messages":[]}x"#), RewriteError::Malformed);
    assert_eq!(refused(r#"{"messages":[],"messages":[],"#), RewriteError::Malformed);
    assert_eq!(refused(r#"{"messages":[],"messages":[]}"#), RewriteError::DuplicateKey);
    assert_eq!(refused(r#"{"n":1}x"#), RewriteError::Malformed);
    // The fuzzer's input itself (fuzz/artifacts/rewrite/crash-6d0893803114adb4...).
    let artifact = b"{\"model\":\"a\",\"messages\":[],\"messages\":[]}\0\0\0?{\"mesegsas\0\x13[]}";
    assert_eq!(apply(artifact, true).unwrap_err(), RewriteError::Malformed);
}

#[test]
fn a_body_without_a_model_is_refused() {
    assert_eq!(refused("{}"), RewriteError::MissingModel);
    assert_eq!(refused(" { } "), RewriteError::MissingModel);
    assert_eq!(refused(r#"{"messages":[]}"#), RewriteError::MissingModel);
    assert_eq!(refused(r#"{"Model":"m"}"#), RewriteError::MissingModel);
    assert_eq!(refused(r#"{"x":{"model":"m"}}"#), RewriteError::MissingModel);
}

#[test]
fn only_model_in_the_body() {
    assert_eq!(rewrite(r#"{"model":"m"}"#), format!(r#"{{"model":"{UP}",{TAIL}"#));
    assert_eq!(
        rewrite(r#"{"reasoning":1,"model":"m","thinking":2}"#),
        format!(r#"{{"model":"{UP}",{TAIL}"#)
    );
}

#[test]
fn numbers_keep_their_spelling() {
    let numbers = r#""a":1e999,"b":-0,"c":12345678901234567890123,"d":0.10,"e":1E5,"f":0.1234567890123456789,"g":-1.5e-7,"h":18446744073709551616"#;
    let out = rewrite(&format!(r#"{{"model":"m",{numbers}}}"#));
    assert_eq!(out, format!(r#"{{"model":"{UP}",{numbers},{TAIL}"#));
}

#[test]
fn whitespace_inside_and_between_kept_members_stays() {
    let body = "\n {\n  \"model\" : \"m\" ,\n  \"messages\" : [ { \"role\" : \"user\" } ] ,\r\n\t\"seed\" :\t7\n}\n \t";
    let out = rewrite(body);
    let kept = "\"messages\" : [ { \"role\" : \"user\" } ] ,\r\n\t\"seed\" :\t7";
    assert_eq!(out, format!(r#"{{"model":"{UP}",{kept},{TAIL}"#));
    // Whitespace around the document and around dropped members goes with them.
    let around = " { \"a\" : 1 , \"user\" : 2 , \"model\" : \"m\" , \"b\" : 3 } ";
    assert_eq!(rewrite(around), format!(r#"{{"a" : 1,"model":"{UP}","b" : 3,{TAIL}"#));
}

#[test]
fn unicode_and_escapes_in_kept_members_stay_as_written() {
    let kept = "\"messages\":[{\"content\":\"\\u00e9 \u{e9} \\ud83d\\ude00 \u{1F600} \\n \\\" \\\\ \\/ </script>\"}],\"k\\u00e9y\":\"\u{4e2d}\"";
    let out = rewrite(&format!("{{\"model\":\"m\",{kept}}}"));
    assert_eq!(out, format!("{{\"model\":\"{UP}\",{kept},{TAIL}"));
}

#[test]
fn text_that_is_not_json_is_refused() {
    for body in [
        "",
        " ",
        "[]",
        "null",
        "\"{}\"",
        "5",
        r#"["model","m"]"#,
        r#"{"model":"m"} x"#,
        r#"{"model":"m"}{}"#,
        r#"{"model":"m",}"#,
        r#"{"model":"m" "a":1}"#,
        r#"{"model":"m","a":01}"#,
        r#"{"model":"m","a":.5}"#,
        r#"{"model":"m","a":NaN}"#,
        r#"{"model":"m","a":[1,]}"#,
        r#"{'model':'m'}"#,
        r#"{model:"m"}"#,
        r#"{"model":"m" /* c */}"#,
        "{\"model\":\"m\" // c\n}",
        "{\"model\":\"m\"}\0",
        "\u{feff}{\"model\":\"m\"}",
        "{\"model\":\"m\",\"a\":\"\t\"}",
        "{\"model\":\"m\"\u{a0}}",
        "{\"model\":\"m\"\u{0c}}",
        r#"{"model":"m","a":"\ud800"}"#,
        r#"{"model":"m","\udc00":1}"#,
        r#"{"model":"m","a":"\x41"}"#,
        r#"{"model":"m","a":"\u12"}"#,
        r#"{"model":"m""#,
    ] {
        assert_eq!(refused(body), RewriteError::Malformed, "{body:?}");
    }
    assert_eq!(
        apply(b"{\"model\":\"m\",\"a\":\"\xff\"}", false).unwrap_err(),
        RewriteError::Malformed
    );
}

#[test]
fn nesting_is_bounded_like_the_routers() {
    let nested = |levels: usize| {
        format!(r#"{{"model":"m","x":{}{}}}"#, "[".repeat(levels), "]".repeat(levels))
    };
    for levels in [1, 62, 63, 64, 65, 1_000, 100_000] {
        let body = nested(levels);
        let ours = apply(body.as_bytes(), false).is_ok();
        assert_eq!(ours, levels <= 63, "{levels} levels");
        let padded = body.replacen(r#""x""#, r#""messages":[],"x""#, 1);
        assert_eq!(
            ChatView::parse(padded.as_bytes()).is_ok(),
            ours,
            "the router agrees at {levels}"
        );
    }
}

#[test]
fn deep_nesting_under_a_removed_key_is_validated_before_it_is_dropped() {
    let deep = |levels: usize| {
        format!(
            r#"{{"model":"m","reasoning_effort":{}1{}}}"#,
            "{\"a\":".repeat(levels),
            "}".repeat(levels)
        )
    };
    assert_eq!(rewrite(&deep(63)), format!(r#"{{"model":"{UP}",{TAIL}"#));
    assert_eq!(
        refused(&deep(64)),
        RewriteError::Malformed,
        "dropped or not, the body must be JSON"
    );
    assert_eq!(refused(r#"{"model":"m","provider":{"a":01}}"#), RewriteError::Malformed);
}

#[test]
fn a_17_mib_body_is_rewritten_and_one_byte_more_is_refused() {
    // 17 MiB as rewritten: the members we write count against the limit too.
    let head = format!(r#"{{"model":"{M}","messages":[{{"role":"user","content":""#);
    let tail = r#""}],"user":"u"}"#;
    let filler = BODY_BYTES_MAX - head.len() - tail.len() - 160;
    let body = format!("{head}{}{tail}", "x".repeat(filler));
    assert_eq!(body.len(), BODY_BYTES_MAX - 160);
    let started = std::time::Instant::now();
    let (out, report) = apply(body.as_bytes(), true).unwrap();
    assert!(started.elapsed().as_millis() < 2_000, "took {:?}", started.elapsed());
    assert_eq!(report.removed, 1);
    assert!(out.ends_with(&format!(r#"x"}}],{TAIL_STREAM}"#)));
    assert!(out.len() < body.len() + 160);
    let over = format!("{body}{}", " ".repeat(161));
    assert_eq!(apply(over.as_bytes(), true).unwrap_err(), RewriteError::TooLarge);
}

#[test]
fn many_small_members_are_walked_once() {
    let members: String = (0..200_000).map(|i| format!(r#""k{i}":{i},"#)).collect();
    let body = format!(r#"{{{members}"model":"m"}}"#);
    let started = std::time::Instant::now();
    // S7 refuses it (more than 256 top-level members), after one linear walk.
    assert_eq!(apply(body.as_bytes(), false).unwrap_err(), RewriteError::TooManyFields);
    assert!(started.elapsed().as_millis() < 5_000, "took {:?}", started.elapsed());
}

#[test]
fn the_result_is_what_the_router_would_accept_again() {
    let body = format!(
        r#"{{"model":"{M}","max_completion_tokens":7,"stream":true,"n":1,"prompt_cache_key":"k","messages":[{{"role":"system","content":"s"}},{{"role":"user","content":[{{"type":"text","text":"hi"}}]}}]}}"#
    );
    let before = ChatView::parse(body.as_bytes()).unwrap();
    let (out, _) = apply(body.as_bytes(), true).unwrap();
    let after = ChatView::parse(out.as_bytes()).unwrap();
    assert_eq!(after.model, UP);
    assert_eq!(
        (after.stream, after.max_tokens, after.max_completion_tokens, after.n),
        (true, Some(64), None, Some(1))
    );
    assert_eq!(after.messages.len(), before.messages.len());
    assert_eq!(after.messages[1].content.unwrap().get(), before.messages[1].content.unwrap().get());
}

#[test]
fn rewriting_twice_changes_nothing() {
    let body = r#"{"a":1,"model":"m","stream":true,"reasoning":{"enabled":true},"b":[1,2]}"#;
    let (once, _) = apply(body.as_bytes(), true).unwrap();
    let (twice, report) = apply(once.as_bytes(), true).unwrap();
    assert_eq!(twice, once);
    assert_eq!((report.model_members, report.forced_dropped), (1, 4));
}

#[test]
fn refusals_become_untranslatable_for_the_upstream_seam() {
    for error in [
        RewriteError::TooLarge,
        RewriteError::Malformed,
        RewriteError::MissingModel,
        RewriteError::DuplicateKey,
    ] {
        assert_eq!(PrepareError::from(error), PrepareError::Untranslatable);
    }
}

#[test]
fn a_rewrite_cannot_be_built_from_unsafe_settings() {
    let build = |upstream_model, remove: &[&str]| {
        Rewrite::new(RewriteConfig {
            upstream_model,
            limit_key: LimitKey::MaxTokens,
            remove,
            allow: None,
            body_bytes_max: BODY_BYTES_MAX,
        })
        .map(|_| ())
    };
    let long = "x".repeat(129);
    for id in ["", "a\"b", "a\\b", "a\nb", "\u{e9}", long.as_str()] {
        assert_eq!(build(id, &[]), Err(RewriteConfigError::UnsafeModelId), "{id:?}");
    }
    assert_eq!(build(UP, &[""]), Err(RewriteConfigError::BadRemoveKey));
    assert_eq!(build(UP, &["a b"]), Err(RewriteConfigError::BadRemoveKey));
    assert_eq!(build(UP, &["__"]), Err(RewriteConfigError::BadRemoveKey));
    let long = "k".repeat(64);
    assert_eq!(build(UP, &[long.as_str()]), Err(RewriteConfigError::BadRemoveKey));
    // A key we write or guard cannot also be on the remove list, nor can a look-alike of one.
    for key in ["model", "messages", "max_tokens", "stream", "n", "Model", "max-tokens"] {
        let list = ["user", key];
        assert_eq!(build(UP, &list), Err(RewriteConfigError::ReservedRemoveKey), "{key}");
    }
    assert_eq!(build(UP, &["user", "user", "thinking"]), Ok(()));
    // Another spelling of a remove key is no reserved key: it is dropped already, as a look-alike.
    assert_eq!(build(UP, &["user", "USER_"]), Ok(()));
    assert_eq!(build(UP, &["Thinking"]), Ok(()));
    let many: Vec<String> = (0..65).map(|i| format!("k{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(build(UP, &many), Err(RewriteConfigError::TooManyKeys));
    assert_eq!(build(UP, &many[..64]), Ok(()));
}

fn allowing(body_bytes_max: usize) -> Rewrite {
    Rewrite::new(RewriteConfig {
        upstream_model: UP,
        limit_key: LimitKey::MaxTokens,
        remove: ROUTING_KEYS,
        allow: Some(sn46_wire::rewrite::CHAT_FIELDS),
        body_bytes_max,
    })
    .unwrap()
}

fn apply_with(rewrite: &Rewrite, body: &[u8]) -> Result<(String, Rewritten), RewriteError> {
    let mut out = Vec::new();
    let outgoing = Outgoing { mode: ServingMode::ThinkingOff, limit: limit(64), stream: false };
    let result = rewrite.apply(body, outgoing, &mut out);
    if result.is_err() {
        assert!(out.is_empty(), "a refused body leaves nothing to send");
    }
    result.map(|report| (String::from_utf8(out).unwrap(), report))
}

#[test]
fn the_allow_list_drops_every_key_it_does_not_name() {
    // W1: vendor and gateway switches never reach a provider.
    let body = br#"{"model":"m","messages":[],"temperature":0.2,"plugins":[],"service_tier":"x","web_search_options":{},"best_of":2,"min_tokens":5,"ignore_eos":true,"Temperature":1,"tools":[]}"#;
    let (out, report) = apply_with(&allowing(BODY_BYTES_MAX), body).unwrap();
    assert_eq!(
        out,
        format!(r#"{{"model":"{UP}","messages":[],"temperature":0.2,"tools":[],{TAIL}"#)
    );
    assert_eq!(report.not_allowed, 7, "{report:?}");
    // Without an allow list the same keys pass, as before S2.
    let (out, report) = apply(body, false).unwrap();
    assert!(out.contains(r#""plugins":[]"#) && report.not_allowed == 0);
}

#[test]
fn a_body_above_the_providers_limit_is_too_large() {
    let body = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}]}}"#,
        "x".repeat(300)
    );
    assert_eq!(
        apply_with(&allowing(256), body.as_bytes()).map(|_| ()),
        Err(RewriteError::TooLarge)
    );
    assert!(
        apply_with(&allowing(body.len() + 200), body.as_bytes()).is_ok(),
        "with room for what we write"
    );
}

#[test]
fn too_many_fields_refuse_the_body() {
    let top: String = (0..256).map(|i| format!(r#""k{i}":1,"#)).collect();
    let ok = format!(r#"{{{top}"model":"m"}}"#).replacen(r#""k0":1,"#, "", 1);
    assert!(apply(ok.as_bytes(), false).is_ok(), "256 top-level members");
    let over = format!(r#"{{{top}"model":"m"}}"#);
    assert_eq!(apply(over.as_bytes(), false).map(|_| ()), Err(RewriteError::TooManyFields));
    // 100,001 members in all, deep inside one kept field.
    let inner: String = (0..100_000).map(|i| format!(r#"{{"a":{i}}},"#)).collect();
    let deep = format!(r#"{{"model":"m","tools":[{}]}}"#, inner.trim_end_matches(','));
    assert_eq!(apply(deep.as_bytes(), false).map(|_| ()), Err(RewriteError::TooManyFields));
    // A colon inside a string is not a member.
    let colons = format!(r#"{{"model":"m","messages":[{{"content":"{}"}}]}}"#, ":".repeat(200_000));
    assert!(apply(colons.as_bytes(), false).is_ok());
}

#[test]
fn an_n_other_than_one_is_refused() {
    for n in ["2", "0", "1.0", "\"1\"", "true"] {
        let body = format!(r#"{{"model":"m","messages":[],"n":{n}}}"#);
        assert_eq!(
            apply(body.as_bytes(), false).map(|_| ()),
            Err(RewriteError::NotOneChoice),
            "{n}"
        );
    }
    for n in ["1", "null"] {
        let body = format!(r#"{{"model":"m","messages":[],"n":{n}}}"#);
        assert!(apply(body.as_bytes(), false).is_ok(), "{n}");
    }
    // Two of them is the duplicate the router refuses first.
    let twice = br#"{"model":"m","n":1,"n":2}"#;
    assert_eq!(apply(twice, false).map(|_| ()), Err(RewriteError::DuplicateKey));
}

#[test]
fn an_allow_list_or_limit_that_contradicts_the_rewrite_cannot_be_built() {
    let build = |allow: &[&str], body_bytes_max| {
        Rewrite::new(RewriteConfig {
            upstream_model: UP,
            limit_key: LimitKey::MaxTokens,
            remove: ROUTING_KEYS,
            allow: Some(allow),
            body_bytes_max,
        })
        .map(|_| ())
    };
    for key in ["model", "Model", "messages", "max_tokens", "user", "thinking", "", "a b"] {
        assert_eq!(build(&[key], BODY_BYTES_MAX), Err(RewriteConfigError::BadAllowKey), "{key:?}");
    }
    assert_eq!(build(&["temperature"], 0), Err(RewriteConfigError::BadBodyLimit));
    assert_eq!(build(&["temperature"], BODY_BYTES_MAX + 1), Err(RewriteConfigError::BadBodyLimit));
    assert_eq!(build(sn46_wire::rewrite::CHAT_FIELDS, BODY_BYTES_MAX), Ok(()));
}

#[test]
fn the_rewritten_body_is_held_to_the_providers_limit_too() {
    // Codex gate pass 1: a body at the limit grows by the members we write.
    let body = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}]}}"#,
        "x".repeat(300)
    );
    let at_limit = allowing(body.len());
    assert_eq!(apply_with(&at_limit, body.as_bytes()).map(|_| ()), Err(RewriteError::TooLarge));
    let (out, _) = apply_with(&allowing(body.len() + 200), body.as_bytes()).unwrap();
    assert!(out.len() <= body.len() + 200);
}
