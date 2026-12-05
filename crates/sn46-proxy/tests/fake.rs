//! The fake provider (dev only): what the proxy's tests and the load runs rely on it to send.
#![cfg(feature = "dev")]

mod common;

#[test]
fn a_thinking_model_streams_reasoning_first_and_counts_it_in_the_output() {
    let fake = common::fake(&[("SN46_FAKE_TOKENS", "3"), ("SN46_FAKE_REASONING", "2")]);
    let body = r#"{"model":"kimi-k3.1-pro","max_tokens":16,"messages":[]}"#;
    let answer = common::http(fake.port, "POST", "/v1/chat/completions", body);
    let reasoning = answer.find(r#""reasoning_content":"r1 ""#).unwrap();
    let content = answer.find(r#""content":"t2 ""#).unwrap();
    assert!(reasoning < content, "reasoning comes first: {answer}");
    assert!(answer.contains(r#""model":"kimi-k3.1-pro""#), "the asked model: {answer}");
    assert!(answer.contains(r#""completion_tokens":5"#), "{answer}");
    assert!(answer.contains(r#""completion_tokens_details":{"reasoning_tokens":2}"#), "{answer}");
    assert_eq!(common::requests(&fake), 1);
}

#[test]
fn a_thinking_off_model_has_no_reasoning_and_a_missing_one_is_not_found() {
    let fake = common::fake(&[("SN46_FAKE_TOKENS", "3"), ("SN46_FAKE_MISSING", "qwen3.8-27b")]);
    let body = r#"{"model":"deepseek-v4.1-flash-1017","max_tokens":16,"messages":[]}"#;
    let answer = common::http(fake.port, "POST", "/v1/chat/completions", body);
    assert!(!answer.contains("reasoning"), "{answer}");
    assert!(answer.contains(r#""completion_tokens":3"#), "{answer}");
    let qwen = r#"{"model":"qwen3.8-27b","messages":[]}"#;
    let missing = common::http(fake.port, "POST", "/v1/chat/completions", qwen);
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
}
