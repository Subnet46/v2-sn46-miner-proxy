//! The table against the provider check it was filled from, and against the rules for an entry.

use sn46_providers::{CAPACITY_CEILING, Entry, Listing, WHITELISTED, entry, listing};
use sn46_types::ids::Provider;
use sn46_wire::clean::{CleanConfig, Cleaner};
use sn46_wire::rewrite::{Rewrite, RewriteConfig};

/// The provider check of 30 Nov (`campaigns/providers-20261130/provider-check/results.jsonl`,
/// no secrets in it), copied here so the test reads the same bytes in every checkout.
const RECORD: &str = include_str!("provider-check-20261130.jsonl");

fn record(name: &str) -> serde_json::Value {
    RECORD
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|r| r["provider"] == name)
        .unwrap_or_else(|| panic!("{name} is not in the provider check record"))
}

fn whitelisted() -> Vec<Entry> {
    Provider::ALL.into_iter().filter_map(entry).collect()
}

#[test]
fn exactly_the_release_one_providers_are_whitelisted() {
    let listed: Vec<Provider> = whitelisted().iter().map(|e| e.provider).collect();
    assert_eq!(listed, WHITELISTED);
    assert_eq!(listing(Provider::Gm), Listing::NotWhitelisted, "gm waits (ADR 0022)");
    assert_eq!(listing(Provider::CheaperInference), Listing::NotWhitelisted);
    for provider in Provider::ALL {
        if let Some(entry) = entry(provider) {
            assert_eq!(entry.provider, provider, "an entry names its own provider");
        }
    }
}

#[test]
fn every_whitelisted_entry_agrees_with_its_provider_check() {
    for entry in whitelisted() {
        let r = record(entry.provider.as_str());
        assert_eq!(r["ok"], true, "{:?} passed the check", entry.provider);
        let base = r["base_url"].as_str().unwrap().trim_end_matches('/');
        assert_eq!(entry.url, format!("{base}/chat/completions"), "{:?}", entry.provider);
        assert_eq!(
            entry.upstream_model, r["model"],
            "{:?}: the id the check asked for",
            entry.provider
        );
        assert_eq!(entry.returned_model, r["model_returned"], "{:?}", entry.provider);
        assert_eq!(entry.returned_model, r["model_returned_stream"], "{:?}", entry.provider);
        assert_eq!(r["auth"], "bearer");
        assert_eq!(r["thinking_off_form"], serde_json::json!({"reasoning": {"enabled": false}}));
        let checks = &r["checks"];
        let accepted_mib = checks["body_size"]["accepted_mib"].as_f64().unwrap();
        let accepted = (accepted_mib * 1024.0 * 1024.0) as u32;
        assert_eq!(
            entry.body_bytes_max, accepted,
            "{:?}: the largest body it took",
            entry.provider
        );
        let floor = checks["output_limit"]["tokens_for_limit_1"].as_u64().unwrap();
        assert_eq!(u64::from(entry.output_floor), floor, "{:?}", entry.provider);
        let overlap = checks["overlap"]["verified_overlap"].as_u64().unwrap();
        assert_eq!(u64::from(entry.capacity_start), overlap, "{:?}", entry.provider);
    }
}

#[test]
fn every_entry_holds_the_rules_and_builds_a_rewrite_and_a_cleaner() {
    for entry in whitelisted() {
        entry.debug_check();
        assert!(entry.url.starts_with("https://"), "{:?}", entry.provider);
        assert!(!entry.keep_only.is_empty(), "S3 allow list for {:?}", entry.provider);
        assert!(entry.capacity_max <= CAPACITY_CEILING);
        Rewrite::new(RewriteConfig {
            upstream_model: entry.upstream_model,
            limit_key: entry.limit_key,
            remove: entry.remove,
            allow: Some(entry.request_allow),
            body_bytes_max: entry.body_bytes_max as usize,
        })
        .unwrap_or_else(|e| panic!("{:?}: {e}", entry.provider));
        Cleaner::new(CleanConfig {
            public_model: "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            strip: &[],
            keep_only: Some(entry.keep_only),
            keep_comments: false,
            force_shape: true,
        })
        .unwrap_or_else(|e| panic!("{:?}: {e}", entry.provider));
    }
}

#[test]
fn no_entry_names_a_host_outside_https() {
    for entry in whitelisted() {
        let host = entry.url.trim_start_matches("https://").split('/').next().unwrap();
        assert!(!host.is_empty() && !host.contains(':') && !host.contains('@'), "{host}");
    }
}

#[test]
fn no_entry_lets_reasoning_text_reach_a_customer() {
    // Codex gate pass 2, ADR 0005: with thinking off, `reasoning_content` and `reasoning` are
    // dropped even when a provider sends them.
    let event = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\",\"reasoning_content\":\"Let me think\",\"reasoning\":\"Let me think\"}}]}\n\n";
    for entry in whitelisted() {
        let mut cleaner = Cleaner::new(CleanConfig {
            public_model: "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            strip: &[],
            keep_only: Some(entry.keep_only),
            keep_comments: false,
            force_shape: true,
        })
        .unwrap();
        let mut splitter = sn46_wire::sse::Splitter::new(sn46_wire::sse::EVENT_BYTES_MAX);
        let mut out = Vec::new();
        splitter
            .feed(event.as_bytes(), |e| {
                cleaner.event(&e, &mut out);
            })
            .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(r#""content":"ok""#), "{:?}: {out}", entry.provider);
        assert!(!out.contains("Let me think"), "{:?} forwards reasoning: {out}", entry.provider);
    }
}

#[test]
fn the_thinking_off_list_is_the_openai_list_less_reasoning() {
    use sn46_wire::clean::{OPENAI_FIELDS, StripRule, THINKING_OFF_FIELDS};
    let less: Vec<StripRule> =
        OPENAI_FIELDS.iter().copied().filter(|rule| rule.key != "reasoning_content").collect();
    assert_eq!(THINKING_OFF_FIELDS, less.as_slice());
    assert!(THINKING_OFF_FIELDS.iter().all(|rule| rule.key != "reasoning"));
}

#[test]
fn a_legacy_function_call_answer_reaches_the_customer() {
    // Codex gate pass 7: requests forward `functions` and `function_call`, so the answer's
    // `function_call` must pass every provider's response list.
    let event = "data: {\"choices\":[{\"index\":0,\"delta\":{\"function_call\":{\"name\":\"get\",\"arguments\":\"{}\"}},\"finish_reason\":\"function_call\"}]}\n\n";
    for entry in whitelisted() {
        let mut cleaner = Cleaner::new(CleanConfig {
            public_model: "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            strip: &[],
            keep_only: Some(entry.keep_only),
            keep_comments: false,
            force_shape: true,
        })
        .unwrap();
        let mut splitter = sn46_wire::sse::Splitter::new(sn46_wire::sse::EVENT_BYTES_MAX);
        let mut out = Vec::new();
        splitter
            .feed(event.as_bytes(), |e| {
                cleaner.event(&e, &mut out);
            })
            .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains(r#""function_call":{"name":"get","arguments":"{}"}"#),
            "{:?}: {out}",
            entry.provider
        );
    }
}
