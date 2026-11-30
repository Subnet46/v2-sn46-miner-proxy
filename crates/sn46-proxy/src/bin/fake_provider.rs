//! `sn46-fake-provider` (dev only): an OpenAI-shaped chat completions server for tests and load
//! runs. Plain HTTP (h1 and h2c) on `SN46_FAKE_LISTEN` (default `127.0.0.1:18080`). Every answer
//! streams `tokens` chunks then a usage chunk and `[DONE]`; settings come from the environment:
//!
//! | variable | default | meaning |
//! |---|---|---|
//! | `SN46_FAKE_TTFT_MS` | 50 | wait before the first token |
//! | `SN46_FAKE_TOKEN_MS` | 10 | wait between tokens |
//! | `SN46_FAKE_TOKENS` | 16 | tokens per answer, never above the request's `max_tokens` |
//! | `SN46_FAKE_BODY_MAX` | 4718592 | larger bodies get 413 |
//! | `SN46_FAKE_BUSY_PERCENT` | 0 | share answered 429 with `Retry-After: 1` |
//! | `SN46_FAKE_FAIL_PERCENT` | 0 | share answered 500 |
//! | `SN46_FAKE_CUT_PERCENT` | 0 | share whose stream stops halfway, without finish or usage |
//! | `SN46_FAKE_KEY` | any | when set, any other bearer key gets 401 |
//! | `SN46_FAKE_MODEL` | `deepseek-v4.1-flash-1017` | the model id it answers with |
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
    body_max: usize,
    busy_percent: u64,
    fail_percent: u64,
    cut_percent: u64,
    key: Option<String>,
    model: String,
    finish: String,
    headers_ms: u64,
    usage_ms: u64,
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
            body_max: var("SN46_FAKE_BODY_MAX", 4_718_592),
            busy_percent: var("SN46_FAKE_BUSY_PERCENT", 0),
            fail_percent: var("SN46_FAKE_FAIL_PERCENT", 0),
            cut_percent: var("SN46_FAKE_CUT_PERCENT", 0),
            key: std::env::var("SN46_FAKE_KEY").ok(),
            model: std::env::var("SN46_FAKE_MODEL")
                .unwrap_or_else(|_| "deepseek-v4.1-flash-1017".to_owned()),
            finish: std::env::var("SN46_FAKE_FINISH").unwrap_or_else(|_| "length".to_owned()),
            headers_ms: var("SN46_FAKE_HEADERS_MS", 0),
            usage_ms: var("SN46_FAKE_USAGE_MS", 0),
        }
    }
}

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
    let limit = asked.get("max_tokens").and_then(serde_json::Value::as_u64).unwrap_or(u64::MAX);
    let tokens = u64::from(settings.tokens).min(limit).max(1);
    let cut = roll >= 100u64.saturating_sub(settings.cut_percent);
    let prompt = u64::try_from(body.len() / 4).unwrap_or(u64::MAX).max(1);
    tokio::time::sleep(Duration::from_millis(settings.headers_ms)).await;
    stream(settings.clone(), tokens, prompt, cut)
}

fn stream(settings: Settings, tokens: u64, prompt: u64, cut: bool) -> Response<Body> {
    let (tx, body) = channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(settings.ttft_ms)).await;
        let sent = if cut { tokens / 2 } else { tokens };
        for i in 0..sent {
            let last = !cut && i + 1 == tokens;
            let finish = if last && settings.finish != "none" {
                format!("\"{}\"", settings.finish)
            } else {
                "null".to_owned()
            };
            let head = format!(
                "data: {{\"id\":\"fake\",\"object\":\"chat.completion.chunk\",\"model\":\"{}\",",
                settings.model
            );
            let choice = format!(
                "\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"t{i} \"}},\
                 \"finish_reason\":{finish}}}]}}\n\n"
            );
            let chunk = head + &choice;
            if tx.send(Bytes::from(chunk)).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(settings.token_ms)).await;
        }
        if cut {
            return;
        }
        tokio::time::sleep(Duration::from_millis(settings.usage_ms)).await;
        let total = prompt + tokens;
        let usage = format!(
            "data: {{\"id\":\"fake\",\"object\":\"chat.completion.chunk\",\"model\":\"{}\",\
             \"choices\":[],\"usage\":{{\"prompt_tokens\":{prompt},\
             \"completion_tokens\":{tokens},\"total_tokens\":{total}}}}}\n\ndata: [DONE]\n\n",
            settings.model
        );
        let _ = tx.send(Bytes::from(usage)).await;
    });
    let mut response = Response::new(body.boxed());
    response
        .headers_mut()
        .insert("content-type", hyper::header::HeaderValue::from_static("text/event-stream"));
    response
}
