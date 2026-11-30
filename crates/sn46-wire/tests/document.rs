//! The document assembled from a cleaned stream (C9).

use sn46_wire::classify::{Signal, UsageSeen, classify};
use sn46_wire::document::{AssembleError, Assembler};

fn assemble(stream: &str) -> Result<serde_json::Value, AssembleError> {
    let mut assembler = Assembler::new();
    assembler.stream(stream.as_bytes())?;
    let mut out = Vec::new();
    assembler.finish(&mut out);
    let verdict = classify(&out);
    assert!(!verdict.unreadable, "{}", String::from_utf8_lossy(&out));
    Ok(serde_json::from_slice(&out).expect("strict JSON"))
}

#[test]
fn content_is_joined_and_the_first_id_and_model_kept() {
    let stream = concat!(
        "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":7,\"model\":\"pub\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n",
        "data: {\"id\":\"c1\",\"model\":\"pub\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        "data: {\"id\":\"c1\",\"model\":\"pub\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo \\u00e9\\n\\\"q\\\"\"}}]}\n\n",
        "data: {\"id\":\"c1\",\"model\":\"pub\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"id\":\"c1\",\"model\":\"pub\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":3}}\n\n",
        "data: [DONE]\n\n",
    );
    let doc = assemble(stream).unwrap();
    assert_eq!(doc["id"], "c1");
    assert_eq!(doc["object"], "chat.completion");
    assert_eq!(doc["created"], 7);
    assert_eq!(doc["model"], "pub");
    assert_eq!(doc["choices"][0]["message"]["role"], "assistant");
    assert_eq!(doc["choices"][0]["message"]["content"], "Hello \u{e9}\n\"q\"");
    assert_eq!(doc["choices"][0]["finish_reason"], "stop");
    assert_eq!(doc["usage"]["completion_tokens"], 3);
}

#[test]
fn the_classifier_reads_the_document_as_a_finished_answer_with_usage() {
    let stream = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":\"length\"}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\n";
    let mut assembler = Assembler::new();
    assembler.stream(stream.as_bytes()).unwrap();
    let mut out = Vec::new();
    assembler.finish(&mut out);
    let verdict = classify(&out);
    assert_eq!(verdict.signal, Signal::Terminal);
    assert!(verdict.finished);
    assert!(matches!(verdict.usage, UsageSeen::Object(Ok(_))));
}

#[test]
fn tool_calls_are_merged_by_index() {
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_a\",\"type\":\"function\",\"function\":{\"name\":\"get\",\"arguments\":\"\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"a\\\":\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_b\",\"function\":{\"name\":\"put\",\"arguments\":\"{}\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"1}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
    );
    let doc = assemble(stream).unwrap();
    let calls = &doc["choices"][0]["message"]["tool_calls"];
    assert_eq!(calls[0]["id"], "call_a");
    assert_eq!(calls[0]["function"]["name"], "get");
    assert_eq!(calls[0]["function"]["arguments"], "{\"a\":1}");
    assert_eq!(calls[1]["id"], "call_b");
    assert_eq!(calls[1]["type"], "function", "a missing type is a function");
    assert_eq!(doc["choices"][0]["message"]["content"], serde_json::Value::Null);
    assert_eq!(doc["choices"][0]["finish_reason"], "tool_calls");
}

#[test]
fn a_second_choice_or_an_unreadable_event_refuses_the_document() {
    let second = "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"x\"}}]}\n\n";
    assert_eq!(assemble(second).unwrap_err(), AssembleError::SecondChoice);
    assert_eq!(assemble("data: [1,2]\n\n").unwrap_err(), AssembleError::Unreadable);
    let many: String = (0..129)
        .map(|i| {
            format!(
                "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":{i}}}]}}}}]}}\n\n"
            )
        })
        .collect();
    assert_eq!(assemble(&many).unwrap_err(), AssembleError::TooManyToolCalls);
}

#[test]
fn an_empty_answer_is_a_document_with_null_content() {
    let doc = assemble("data: [DONE]\n\n").unwrap();
    assert_eq!(doc["choices"][0]["message"]["content"], serde_json::Value::Null);
    assert_eq!(doc["choices"][0]["finish_reason"], serde_json::Value::Null);
    assert!(doc.get("usage").is_none());
}

#[test]
fn a_refusal_is_assembled_like_content() {
    // Codex gate pass 1: a streaming customer reads the refusal, so must a non-streaming one.
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"I can\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"not.\"},\"finish_reason\":\"stop\"}]}\n\n",
    );
    let doc = assemble(stream).unwrap();
    assert_eq!(doc["choices"][0]["message"]["refusal"], "I cannot.");
    assert_eq!(doc["choices"][0]["message"]["content"], serde_json::Value::Null);
}

#[test]
fn the_assembled_text_is_bounded() {
    // Codex gate pass 1: a provider that ignores the output limit must not grow the document
    // without end.
    let piece = "x".repeat(64 * 1024);
    let event = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{piece}\"}}}}]}}\n\n"
    );
    let within = event.repeat(sn46_wire::document::TEXT_BYTES_MAX / piece.len());
    assert!(assemble(&within).is_ok());
    let over = format!("{within}{event}");
    assert_eq!(assemble(&over).unwrap_err(), AssembleError::TooLarge);
    let arguments = format!(
        "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"arguments\":\"{piece}\"}}}}]}}}}]}}\n\n"
    );
    let many = arguments.repeat(sn46_wire::document::TEXT_BYTES_MAX / piece.len() + 1);
    assert_eq!(assemble(&many).unwrap_err(), AssembleError::TooLarge, "tool calls count too");
}

#[test]
fn the_assembler_never_prints_customer_text() {
    // Codex gate pass 3, AGENTS.md: customer text never appears in Debug.
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"secret answer\",\"refusal\":\"secret refusal\",\"tool_calls\":[{\"index\":0,\"id\":\"call_x\",\"function\":{\"name\":\"secret_fn\",\"arguments\":\"secret args\"}}]}}]}\n\n",
    );
    let mut assembler = Assembler::new();
    assembler.stream(stream.as_bytes()).unwrap();
    let shown = format!("{assembler:?}");
    assert!(!shown.contains("secret"), "{shown}");
    assert!(!shown.contains("115, 101, 99"), "not even as bytes: {shown}");
    assert!(shown.contains("13"), "lengths are shown: {shown}");
}

#[test]
fn tool_call_ids_and_types_count_against_the_text_bound() {
    // Codex gate pass 4: 128 calls with a large id each must not pass the bound.
    let id = "i".repeat(128 * 1024);
    let events: String = (0..sn46_wire::document::TOOL_CALLS_MAX)
        .map(|n| format!("data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":{n},\"id\":\"{id}\",\"type\":\"function\"}}]}}}}]}}\n\n"))
        .collect();
    assert_eq!(assemble(&events).unwrap_err(), AssembleError::TooLarge);
}

#[test]
fn a_legacy_function_call_is_assembled() {
    // Codex gate pass 7: `function_call` pieces join like a tool call's.
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"function_call\":{\"name\":\"get\",\"arguments\":\"{\\\"a\\\":\"}}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"function_call\":{\"arguments\":\"1}\"}},\"finish_reason\":\"function_call\"}]}\n\n",
    );
    let doc = assemble(stream).unwrap();
    let call = &doc["choices"][0]["message"]["function_call"];
    assert_eq!(call["name"], "get");
    assert_eq!(call["arguments"], "{\"a\":1}");
    assert_eq!(doc["choices"][0]["finish_reason"], "function_call");
}
