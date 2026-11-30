//! Micro-benchmark of sn46-wire in the manner of experiment M (`proto/crates/simdbench`): 200-event streams
//! replayed from each recorded fixture, one event per read; fastest of 7 samples of about 40 ms on one thread;
//! allocations counted by a counting global allocator. v1's code runs beside it for the ratio on this machine.
//!
//!     cargo run --release --bin bench            (from crates/sn46-wire/reference; `taskset -c N` to pin)

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use relaycore::provider::{Decoder, Models, OpenAiSse};
use sn46_types::request::{OutputLimit, ServingMode};
use sn46_wire::classify::Scope;
use sn46_wire::clean::{CleanConfig, Cleaner, StripRule};
use sn46_wire::rewrite::{LimitKey, Outgoing, ROUTING_KEYS, Rewrite, RewriteConfig};
use sn46_wire::sse::{EVENT_BYTES_MAX, Splitter};
use sn46_hop::tap::Tap;
use sn46_wire::stream::ProxyStream;

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Fastest nanoseconds per call and allocations per call.
fn bench<R>(mut f: impl FnMut() -> R) -> (f64, f64) {
    let sample_ns = 40e6;
    let mut iters = 1u64;
    loop {
        let t = Instant::now();
        for _ in 0..iters {
            black_box(f());
        }
        let elapsed = t.elapsed().as_nanos() as f64;
        if elapsed > sample_ns / 8.0 || iters > 1 << 30 {
            iters = ((iters as f64) * sample_ns / elapsed.max(1.0)).ceil().max(1.0) as u64;
            break;
        }
        iters *= 2;
    }
    let mut best = f64::MAX;
    let before = ALLOCS.load(Relaxed);
    for _ in 0..7 {
        let t = Instant::now();
        for _ in 0..iters {
            black_box(f());
        }
        best = best.min(t.elapsed().as_nanos() as f64 / iters as f64);
    }
    let allocs = (ALLOCS.load(Relaxed) - before) as f64 / (7 * iters) as f64;
    (best, allocs)
}

fn ns(value: f64) -> String {
    if value >= 1e6 {
        format!("{:.2} ms", value / 1e6)
    } else if value >= 1e4 {
        format!("{:.1} us", value / 1e3)
    } else if value >= 1e3 {
        format!("{:.2} us", value / 1e3)
    } else {
        format!("{value:.0} ns")
    }
}

/// A stream of `n` events in the shape of a fixture: its opening event, its token events in rotation, then its
/// closing events (finish, usage, `[DONE]`). One chunk per event.
fn replay(name: &str, n: usize) -> Vec<Vec<u8>> {
    let path = format!("{}/../tests/fixtures/{name}/stream.sse", env!("CARGO_MANIFEST_DIR"));
    let stream = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    let events: Vec<&str> = stream.split_inclusive("\n\n").collect();
    let is_tail = |e: &&str| e.contains("[DONE]") || e.contains("\"usage\":{") || e.contains("\"finish_reason\":\"");
    let first_tail = events.iter().position(|e| is_tail(e)).unwrap_or(events.len());
    let (head, tail) = events.split_at(first_tail);
    let tokens: Vec<&str> = head.iter().skip(1).copied().filter(|e| e.starts_with("data:")).collect();
    let mut chunks = vec![head[0].as_bytes().to_vec()];
    let mut turn = 0;
    while chunks.len() + tail.len() < n {
        chunks.push(tokens[turn * 7 % tokens.len()].as_bytes().to_vec());
        turn += 1;
    }
    chunks.extend(tail.iter().map(|e| e.as_bytes().to_vec()));
    chunks
}

const VENDOR: &[StripRule] = &[
    StripRule { scope: Scope::Top, key: "system_fingerprint" },
    StripRule { scope: Scope::Usage, key: "estimated_cost" },
    StripRule { scope: Scope::Usage, key: "prompt_cache_hit_tokens" },
    StripRule { scope: Scope::Usage, key: "buyer_cost_micro" },
    StripRule { scope: Scope::Choice, key: "logprobs" },
    StripRule { scope: Scope::Delta, key: "reasoning_details" },
];
const PUBLIC: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1017";

fn streams() {
    println!("| fixture (bytes/event) | v1 Events (split + classify) | v1 decoder (+ regex cleaner) | Splitter | Tap (split, classify, usage, totals) | ProxyStream (+ clean) | ProxyStream, 6 strip rules |");
    println!("|---|---|---|---|---|---|---|");
    for name in ["openai", "deepinfra", "runware", "cheaperinference", "surplus"] {
        let chunks = replay(name, 200);
        let events = chunks.len() as f64;
        let bytes: usize = chunks.iter().map(Vec::len).sum();
        let cell = |(time, allocs): (f64, f64)| format!("{}, {:.1}", ns(time / events), allocs / events);

        let v1_events = bench(|| {
            let mut events = relaycore::sse::Events::default();
            let mut count = 0;
            for chunk in &chunks {
                count += events.feed(chunk).len();
            }
            count
        });
        let v1_decoder = bench(|| {
            let mut decoder = OpenAiSse::new(|l| l, Models { public: PUBLIC, upstream: "unused" });
            let mut count = 0;
            for chunk in &chunks {
                count += decoder.feed(chunk).out.len();
            }
            count
        });
        let mut splitter = Splitter::new(EVENT_BYTES_MAX);
        let split = bench(|| {
            splitter.reset();
            let mut count = 0;
            for chunk in &chunks {
                splitter.feed(chunk, |event| count += event.raw.len()).unwrap();
            }
            count
        });
        let mut tap = Tap::new("deepseek-v4.1-flash-1017", EVENT_BYTES_MAX);
        let tapped = bench(|| {
            tap.reset();
            for chunk in &chunks {
                tap.feed(chunk, |verdict| {
                    black_box(verdict.signal);
                })
                .unwrap();
            }
            tap.totals().tokens
        });
        let mut out = Vec::with_capacity(4096);
        let mut pipeline = |strip: &'static [StripRule]| {
            let cleaner = Cleaner::new(CleanConfig { public_model: PUBLIC, strip, keep_only: None, keep_comments: true, force_shape: false }).unwrap();
            let mut proxy = ProxyStream::new(cleaner, "deepseek-v4.1-flash-1017", EVENT_BYTES_MAX);
            bench(|| {
                proxy.reset();
                let mut count = 0;
                for chunk in &chunks {
                    out.clear();
                    proxy.feed(chunk, &mut out).unwrap();
                    count += out.len();
                }
                count
            })
        };
        let (plain, stripped) = (pipeline(&[]), pipeline(VENDOR));
        println!(
            "| {name} ({}) | {} | {} | {} | {} | {} | {} |",
            bytes / chunks.len(),
            cell(v1_events),
            cell(v1_decoder),
            cell(split),
            cell(tapped),
            cell(plain),
            cell(stripped)
        );
    }
    println!("\nCell: time per event, allocations per event.");
}

/// A prose chat request of about `target` bytes, keys in the order the OpenAI SDKs send them.
fn body(target: usize) -> Vec<u8> {
    const WORDS: &[&str] = &["the", "router", "forwards", "a", "request", "to", "provider", "and", "relays", "every", "token", "back", "while", "it", "meters", "usage"];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64 ^ target as u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    let mut out = String::from(r#"{"messages":[{"role":"system","content":"be brief"}"#);
    while out.len() + 150 < target {
        let mut text = String::new();
        let want = (200 + next() % 1800).min(target.saturating_sub(out.len() + 150));
        while text.len() < want {
            text.push_str(WORDS[next() % WORDS.len()]);
            text.push(' ');
        }
        out.push_str(&format!(r#",{{"role":"user","content":"{text}"}}"#));
    }
    out.push_str(&format!(r#"],"model":"{PUBLIC}","stream":true,"max_tokens":1024,"temperature":0.7,"stream_options":{{"include_usage":true}}}}"#));
    out.into_bytes()
}

fn rewrites() {
    println!("\n| prose body | serde_json::Value round trip (v1 proxy) | Rewrite::apply |");
    println!("|---|---|---|");
    let rewrite = Rewrite::new(RewriteConfig { upstream_model: "deepseek:v4.1@flash-1017", limit_key: LimitKey::MaxTokens, remove: ROUTING_KEYS, allow: None, body_bytes_max: sn46_types::request::BODY_BYTES_MAX }).unwrap();
    let limit: OutputLimit = serde_json::from_str(r#"{"tokens":1024,"defaulted":false}"#).unwrap();
    let outgoing = Outgoing { mode: ServingMode::ThinkingOff, limit, stream: true };
    for target in [227, 13_000, 200_000, 2_000_000] {
        let body = body(target);
        let mut out = Vec::with_capacity(body.len() + 256);
        let value = bench(|| {
            let mut json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let object = json.as_object_mut().unwrap();
            object.insert("model".into(), "deepseek:v4.1@flash-1017".into());
            object.insert("stream_options".into(), serde_json::json!({"include_usage": true}));
            serde_json::to_vec(&json).unwrap().len()
        });
        let splice = bench(|| {
            rewrite.apply(&body, outgoing, &mut out).unwrap();
            out.len()
        });
        let cell = |(time, allocs): (f64, f64)| format!("{} ({:.0})", ns(time), allocs);
        println!("| {} B | {} | {} |", body.len(), cell(value), cell(splice));
    }
    println!("\nCell: time per body (allocations per body).");

    // The worst bodies a customer can send at the size limit: the walk is linear in all of them.
    println!("\n| hostile body at the 17 MiB limit | Rewrite::apply | ChatView::parse (router) |");
    println!("|---|---|---|");
    let limit = sn46_types::request::BODY_BYTES_MAX;
    let fill = |unit: &str, tail: &str| {
        let mut text = String::from(r#"{"model":"m","messages":[],"#);
        while text.len() + unit.len() + tail.len() < limit {
            text.push_str(unit);
        }
        text.push_str(tail);
        text.into_bytes()
    };
    let cases = [
        ("2.8 million members `\"a\":1`", fill(r#""a":1,"#, r#""z":0}"#)),
        ("1.4 million look-alike members `\"Model\":1`", fill(r#""Model":1,"#, r#""z":0}"#)),
        ("1.2 million escaped keys `\"\\u006dodel\":1`", fill(r#""\u006dodel":1,"#, r#""z":0}"#)),
        ("one 17 MiB string of escapes", format!(r#"{{"model":"m","messages":[],"x":"{}"}}"#, r#"\n"#.repeat((limit - 64) / 2)).into_bytes()),
        ("values nested 63 deep, end to end", fill(&format!(r#""x":{}{},"#, "[".repeat(63), "]".repeat(63)), r#""z":0}"#)),
    ];
    for (name, body) in &cases {
        let mut out = Vec::with_capacity(body.len() + 256);
        let started = Instant::now();
        let result = rewrite.apply(body, outgoing, &mut out);
        let ours = started.elapsed().as_nanos() as f64;
        let started = Instant::now();
        let view = sn46_types::request::ChatView::parse(body).is_ok();
        let router = started.elapsed().as_nanos() as f64;
        println!("| {name} | {} ({}) | {} ({}) |", ns(ours), if result.is_ok() { "rewritten" } else { "refused" }, ns(router), if view { "accepted" } else { "refused" });
    }
}

fn main() {
    streams();
    rewrites();
}
