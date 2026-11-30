//! The recorded provider streams, cut at every byte offset and in every chunk size from 1 to 64: the fast code
//! against v1 (`relaycore`) and against the slow references.

use sn46_wire::classify::{Signal, UsageSeen, classify};
use sn46_types::upstream::ModelCheck;
use sn46_wire_reference::v1::Mask;
use sn46_wire_reference::{chunk, mine, split, v1};

const PROVIDERS: [&str; 5] = ["openai", "deepinfra", "runware", "cheaperinference", "surplus"];

fn fixture(provider: &str, file: &str) -> Vec<u8> {
    let path = format!("{}/../tests/fixtures/{provider}/{file}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn crlf(stream: &[u8]) -> Vec<u8> {
    String::from_utf8(stream.to_vec()).unwrap().replace('\n', "\r\n").into_bytes()
}

fn bare_cr(stream: &[u8]) -> Vec<u8> {
    stream.iter().map(|&b| if b == b'\n' { b'\r' } else { b }).collect()
}

fn upstream_model(provider: &str) -> &'static str {
    match provider {
        "openai" | "deepinfra" => "deepseek-ai/DeepSeek-V4.1-Flash-1017",
        "runware" => "deepseek:v4.1@flash-1017",
        _ => "deepseek-v4.1-flash-1017",
    }
}

#[test]
fn splitter_gives_the_same_blocks_for_every_chunking_of_every_fixture() {
    let mut chunkings = 0;
    for provider in PROVIDERS {
        let lf = fixture(provider, "stream.sse");
        for stream in [lf.clone(), crlf(&lf), bare_cr(&lf), [&b"\xEF\xBB\xBF"[..], &lf].concat(), lf[..lf.len() - 2].to_vec()] {
            let (expected, failed) = split::split(&stream, 1 << 20);
            assert!(!failed);
            assert!(expected.len() >= 5, "{provider}: {} blocks", expected.len());
            for chunks in mine::chunkings(&stream) {
                let (blocks, failed) = mine::blocks(chunks.iter().copied(), 1 << 20);
                assert!(!failed);
                assert_eq!(blocks, expected, "{provider}");
                chunkings += 1;
            }
        }
    }
    println!("{chunkings} chunkings");
}

#[test]
fn signals_equal_v1_for_every_chunking_of_every_fixture() {
    for provider in PROVIDERS {
        let lf = fixture(provider, "stream.sse");
        for stream in [lf.clone(), crlf(&lf), lf[..lf.len() - 1].to_vec(), lf[..lf.len() - 2].to_vec()] {
            let expected = v1::signals([&stream[..]]);
            assert!(expected.contains(&Signal::Done) && expected.iter().any(|s| matches!(s, Signal::Token | Signal::TokenTerminal)));
            for chunks in mine::chunkings(&stream) {
                assert_eq!(v1::signals(chunks.iter().copied()), expected, "v1 itself is chunk-invariant");
                let (blocks, _) = mine::blocks(chunks.iter().copied(), 1 << 20);
                let signals: Vec<Signal> = blocks.iter().filter_map(|b| b.data.as_deref()).map(|d| classify(d).signal).collect();
                assert_eq!(signals, expected, "{provider}");
            }
        }
    }
}

#[test]
fn every_fixture_event_reads_the_same_as_the_slow_reference_and_v1() {
    for provider in PROVIDERS {
        let (blocks, _) = split::split(&fixture(provider, "stream.sse"), 1 << 20);
        for data in blocks.iter().filter_map(|b| b.data.as_deref()) {
            let fast = classify(data);
            let slow = chunk::read(data);
            assert_eq!(fast.signal, v1::classify(data));
            assert_eq!(fast.signal, slow.signal);
            assert!(!fast.unreadable && !slow.unreadable);
            assert_eq!(fast.usage, slow.usage);
            assert_eq!(fast.model.map(|m| String::from_utf8(m.as_written().to_vec()).unwrap()), slow.model);
            assert_eq!((fast.visible_chars, fast.reasoning_chars, fast.tool_calls_bytes), (slow.visible_chars, slow.reasoning_chars, slow.tool_calls_bytes));
        }
    }
}

#[test]
fn cleaner_output_is_byte_identical_to_v1_for_every_chunking_of_every_fixture() {
    let mut chunkings = 0;
    for provider in PROVIDERS {
        let lf = fixture(provider, "stream.sse");
        for stream in [lf.clone(), crlf(&lf)] {
            for (mask, strip) in [(Mask::None, &[][..]), (Mask::DeepInfra, mine::COST)] {
                let expected = v1::cleaned_stream([&stream[..]], mask, mine::PUBLIC);
                assert!(!expected.is_empty());
                if strip.is_empty() && upstream_model(provider) == mine::PUBLIC {
                    assert_eq!(expected, stream, "nothing to clean");
                }
                for chunks in mine::chunkings(&stream) {
                    let (out, totals) = mine::cleaned(chunks.iter().copied(), strip, true, upstream_model(provider));
                    assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(&expected), "{provider} {mask:?}");
                    assert_eq!(totals.model, ModelCheck::Expected, "{provider}");
                    assert!(totals.done && totals.terminal && totals.errors == 0 && totals.unreadable == 0);
                    assert!(matches!(totals.usage, Some(Ok(_))), "{provider}: {:?}", totals.usage);
                    chunkings += 1;
                }
            }
        }
    }
    println!("{chunkings} chunkings");
}

#[test]
fn usage_of_every_fixture() {
    let read = |provider: &str| {
        let stream = fixture(provider, "stream.sse");
        let (_, totals) = mine::cleaned([&stream[..]], &[], true, upstream_model(provider));
        let tokens = totals.usage.unwrap().unwrap();
        (tokens.prompt(), tokens.cached(), tokens.completion(), tokens.reasoning())
    };
    assert_eq!(read("openai"), (10, 0, 8, 0));
    assert_eq!(read("deepinfra"), (10, 0, 8, 0));
    assert_eq!(read("runware"), (36, 0, 40, 40));
    assert_eq!(read("cheaperinference"), (32, 0, 14, 12));
    assert_eq!(read("surplus"), (32, 0, 12, 10));
}

#[test]
fn json_bodies_are_cleaned_like_v1_and_error_bodies_are_withheld() {
    use sn46_wire::clean::{CleanConfig, Cleaner, Dropped, Emitted};
    for provider in PROVIDERS {
        for (mask, strip) in [(Mask::None, &[][..]), (Mask::DeepInfra, mine::COST)] {
            let cleaner = Cleaner::new(CleanConfig { public_model: mine::PUBLIC, strip, keep_only: None, keep_comments: true, force_shape: false }).unwrap();
            let body = fixture(provider, "json.json");
            let mut out = Vec::new();
            let (verdict, emitted) = cleaner.document(&body, &mut out);
            assert_eq!(emitted, Emitted::Forwarded);
            assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(&v1::cleaned_json(&body, mask, mine::PUBLIC)), "{provider}");
            assert_eq!(verdict.signal, Signal::Terminal, "{provider}: a finish reason and usage, no delta");
            assert!(matches!(verdict.usage, UsageSeen::Object(Ok(_))));
            assert!(verdict.model.unwrap().is(upstream_model(provider)));
            let error = fixture(provider, "error.json");
            let mut out = Vec::new();
            let (verdict, emitted) = cleaner.document(&error, &mut out);
            assert_eq!((verdict.signal, emitted), (Signal::Error, Emitted::Dropped(Dropped::ErrorWithheld)));
            assert!(out.is_empty());
        }
    }
}
