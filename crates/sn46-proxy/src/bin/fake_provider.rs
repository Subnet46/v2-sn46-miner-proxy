//! `sn46-fake-provider` (dev only): an OpenAI-shaped chat completions server for tests and load
//! runs. Plain HTTP (h1 and h2c) on `SN46_FAKE_LISTEN` (default `127.0.0.1:18080`). Every answer
//! names the model it was asked for and streams `tokens` chunks then a usage chunk and `[DONE]`; a
//! thinking model (ADR 0028: one the fake's table row serves with thinking on) first streams
//! `reasoning` chunks of `reasoning_content`, counted inside `completion_tokens` and reported as
//! `completion_tokens_details.reasoning_tokens`. `GET /requests` says how many chat requests came.
//! Settings come from the environment:
//!
//! | variable | default | meaning |
//! |---|---|---|
//! | `SN46_FAKE_TTFT_MS` | 50 | wait before the first token |
//! | `SN46_FAKE_TOKEN_MS` | 10 | wait between chunks |
//! | `SN46_FAKE_TOKENS_PER_EVENT` | 1 | tokens packed into one chunk, as some providers send them |
//! | `SN46_FAKE_TOKENS` | 16 | answer tokens; reasoning and answer never above `max_tokens` |
//! | `SN46_FAKE_REASONING` | 4 | reasoning tokens before the answer of a thinking model |
//! | `SN46_FAKE_BODY_MAX` | 4718592 | larger bodies get 413 |
//! | `SN46_FAKE_BUSY_PERCENT` | 0 | share answered 429 with `Retry-After: 1` |
//! | `SN46_FAKE_FAIL_PERCENT` | 0 | share answered 500 |
//! | `SN46_FAKE_CUT_PERCENT` | 0 | share whose stream stops halfway, without finish or usage |
//! | `SN46_FAKE_KEY` | any | when set, any other bearer key gets 401 |
//! | `SN46_FAKE_MODEL` | the asked one | the model id it answers with |
//! | `SN46_FAKE_MISSING` | none | model ids (comma-separated) answered 404 |
//! | `SN46_FAKE_FINISH` | `length` | last `finish_reason`; `error` for C8, `none` for null |
//! | `SN46_FAKE_HEADERS_MS` | 0 | wait before the response headers |
//! | `SN46_FAKE_USAGE_MS` | 0 | wait between the last token and the usage chunk |
//!
//! Prompt tokens are the body's bytes divided by four.

// A dev tool for tests and load runs, never in an image: plain arithmetic on its own settings.
#![allow(clippy::arithmetic_side_effects, clippy::integer_division)]

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sn46_proxy::channel::channel;
use sn46_proxy::{Body, full};

#[derive(Debug, Clone)]
struct Settings {
    ttft_ms: u64,
    token_ms: u64,
    tokens: u32,
    reasoning: u32,
    body_max: usize,
    busy_percent: u64,
    fail_percent: u64,
    cut_percent: u64,
    key: Option<String>,
    model: Option<String>,
    missing: Vec<String>,
    finish: String,
    headers_ms: u64,
    usage_ms: u64,
    per_event: u64,
}

fn var<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

impl Settings {
    fn from_env() -> Self {
        Self {
            ttft_ms: var("SN46_FAKE_TTFT_MS", 50),
            token_ms: var("SN46_FAKE_TOKEN_MS", 10),
            tokens: var("SN46_FAKE_TOKENS", 16),
            reasoning: var("SN46_FAKE_REASONING", 4),
            body_max: var("SN46_FAKE_BODY_MAX", 4_718_592),
            busy_percent: var("SN46_FAKE_BUSY_PERCENT", 0),
            fail_percent: var("SN46_FAKE_FAIL_PERCENT", 0),
            cut_percent: var("SN46_FAKE_CUT_PERCENT", 0),
            key: std::env::var("SN46_FAKE_KEY").ok(),
            model: std::env::var("SN46_FAKE_MODEL").ok(),
            missing: std::env::var("SN46_FAKE_MISSING")
                .map(|list| list.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            finish: std::env::var("SN46_FAKE_FINISH").unwrap_or_else(|_| "length".to_owned()),
            headers_ms: var("SN46_FAKE_HEADERS_MS", 0),
            usage_ms: var("SN46_FAKE_USAGE_MS", 0),
            per_event: var("SN46_FAKE_TOKENS_PER_EVENT", 1).max(1),
        }
    }
}

/// Chat requests answered so far, whatever the answer: `GET /requests`.
static REQUESTS: AtomicU64 = AtomicU64::new(0);

/// A shared xorshift: test traffic only.
static RANDOM: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

fn roll() -> u64 {
    let mut x = RANDOM.load(Ordering::Relaxed);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    RANDOM.store(x, Ordering::Relaxed);
    x % 100
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let settings = Arc::new(Settings::from_env());
    let listen: std::net::SocketAddr = var("SN46_FAKE_LISTEN", ([127, 0, 0, 1], 18_080).into());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    writeln!(std::io::stdout(), "sn46-fake-provider listening on {}", listener.local_addr()?)?;
    loop {
        let (tcp, _) = listener.accept().await?;
        tcp.set_nodelay(true)?;
        let settings = settings.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                let settings = settings.clone();
                async move { Ok::<_, std::convert::Infallible>(answer(&settings, request).await) }
            });
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            let _ = builder.serve_connection(TokioIo::new(tcp), service).await;
        });
    }
}

fn plain(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut response = Response::new(full(body));
    *response.status_mut() = status;
    response
}

async fn answer(settings: &Settings, request: Request<Incoming>) -> Response<Body> {
    if request.method() == hyper::Method::GET && request.uri().path() == "/requests" {
        return Response::new(full(REQUESTS.load(Ordering::Relaxed).to_string()));
    }
    if request.method() == hyper::Method::POST {
        REQUESTS.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(key) = &settings.key {
        let presented = request.headers().get("authorization").and_then(|v| v.to_str().ok());
        if presented != Some(&format!("Bearer {key}")) {
            return plain(StatusCode::UNAUTHORIZED, r#"{"error":{"message":"invalid api key"}}"#);
        }
    }
    let Ok(collected) = http_body_util::Limited::new(request.into_body(), 64 << 20).collect().await
    else {
        return plain(StatusCode::PAYLOAD_TOO_LARGE, r#"{"error":{"message":"too large"}}"#);
    };
    let body = collected.to_bytes();
    if body.len() > settings.body_max {
        return plain(StatusCode::PAYLOAD_TOO_LARGE, r#"{"error":{"message":"body too large"}}"#);
    }
    let roll = roll();
    if roll < settings.busy_percent {
        let mut response = plain(StatusCode::TOO_MANY_REQUESTS, r#"{"error":{"message":"busy"}}"#);
        response.headers_mut().insert("retry-after", hyper::header::HeaderValue::from_static("1"));
        return response;
    }
    if roll < settings.busy_percent.saturating_add(settings.fail_percent) {
        return plain(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":{"message":"failed"}}"#);
    }
    let asked: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let model = asked.get("model").and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
    if settings.missing.contains(&model) {
        return plain(StatusCode::NOT_FOUND, r#"{"error":{"message":"model not found"}}"#);
    }
    let limit = asked.get("max_tokens").and_then(serde_json::Value::as_u64).unwrap_or(u64::MAX);
    let reasoning = if thinks(&model) { u64::from(settings.reasoning).min(limit) } else { 0 };
    let tokens = u64::from(settings.tokens).min(limit - reasoning).max(u64::from(reasoning == 0));
    let cut = roll >= 100u64.saturating_sub(settings.cut_percent);
    let prompt = u64::try_from(body.len() / 4).unwrap_or(u64::MAX).max(1);
    tokio::time::sleep(Duration::from_millis(settings.headers_ms)).await;
    let model = settings.model.clone().unwrap_or(model);
    stream(settings.clone(), Answer { model, reasoning, tokens, prompt }, cut)
}

/// Whether the fake's table row for the asked model id serves it with thinking on.
fn thinks(asked: &str) -> bool {
    let Some(entry) = sn46_providers::entry(sn46_types::ids::Provider::Fake) else { return false };
    entry.models.iter().any(|row| {
        row.upstream_model == asked
            && row.model.mode() == sn46_types::request::ServingMode::ThinkingOn
    })
}

/// What one answer holds.
struct Answer {
    model: String,
    reasoning: u64,
    tokens: u64,
    prompt: u64,
}

fn stream(settings: Settings, answer: Answer, cut: bool) -> Response<Body> {
    let (tx, body) = channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(settings.ttft_ms)).await;
        let Answer { model, reasoning, tokens, prompt } = answer;
        let all = reasoning + tokens;
        let sent = if cut { all / 2 } else { all };
        let mut i = 0;
        while i < sent {
            // Up to `per_event` tokens of one kind in a chunk: reasoning, then the answer.
            let kind_end = if i < reasoning { reasoning.min(sent) } else { sent };
            let end = (i + settings.per_event).min(kind_end);
            let last = !cut && end == all;
            let finish = if last && settings.finish != "none" {
                format!("\"{}\"", settings.finish)
            } else {
                "null".to_owned()
            };
            let (field, letter) =
                if i < reasoning { ("reasoning_content", 'r') } else { ("content", 't') };
            let text: String = (i..end).map(|j| format!("{letter}{j} ")).collect();
            let delta = format!("{{\"{field}\":\"{text}\"}}");
            i = end;
            let chunk = format!(
                "data: {{\"id\":\"fake\",\"object\":\"chat.completion.chunk\",\
                 \"model\":\"{model}\",\"choices\":[{{\"index\":0,\"delta\":{delta},\
                 \"finish_reason\":{finish}}}]}}\n\n"
            );
            if tx.send(Bytes::from(chunk)).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(settings.token_ms)).await;
        }
        if cut {
            return;
        }
        tokio::time::sleep(Duration::from_millis(settings.usage_ms)).await;
        let total = prompt + all;
        let details = if reasoning > 0 {
            format!(",\"completion_tokens_details\":{{\"reasoning_tokens\":{reasoning}}}")
        } else {
            String::new()
        };
        let usage = format!(
            "data: {{\"id\":\"fake\",\"object\":\"chat.completion.chunk\",\"model\":\"{model}\",\
             \"choices\":[],\"usage\":{{\"prompt_tokens\":{prompt},\
             \"completion_tokens\":{all},\"total_tokens\":{total}{details}}}}}\n\ndata: [DONE]\n\n"
        );
        let _ = tx.send(Bytes::from(usage)).await;
    });
    let mut response = Response::new(body.boxed());
    response
        .headers_mut()
        .insert("content-type", hyper::header::HeaderValue::from_static("text/event-stream"));
    response
}
