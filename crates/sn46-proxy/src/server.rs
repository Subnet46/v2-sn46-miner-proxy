//! The HTTP/2 listener: TLS 1.3 with the boot key, ALPN h2, a deep accept queue and no-delay
//! (experiments H, N), and the routes (P0 §1-§3, §8).

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sn46_hop::http::{
    PATH_ATTESTATION, PATH_CHAT, PATH_COMPLETIONS, PATH_DELEGATION, PATH_SNAPSHOT, PATH_STATE,
    chain_from_bytes, hex, report_data, unhex,
};
use sn46_log::events::ProxyEvent;
use tokio::net::TcpSocket;
use tokio_rustls::TlsAcceptor;

use crate::app::App;
use crate::{Body, full};

/// The proxy's port in the enclave.
pub const PORT: u16 = 8443;
/// The accept queue (experiment N).
pub const BACKLOG: u32 = 4_096;
/// Streams one router connection may run at once (P4).
pub const STREAMS_MAX: u32 = 1_024;
/// The pause after a failed accept (a full descriptor table), so the loop does not spin.
pub const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);
/// How long a TLS handshake may take.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// The largest body other than an attempt's: chains, snapshots, queries.
pub const SMALL_BODY_BYTES_MAX: usize = 1 << 20;
/// What one stream may send before the proxy reads it (issue 06): the largest whitelisted
/// provider's body limit (13.5 MiB, `PLAN.md`) and its headers' margin, so an upload never waits
/// on a window update. hyper's default (1 MiB) let one connection carry at most 1 MiB per round
/// trip: about 6 MB/s over Phala's 166 ms hop, shared by every upload on it.
pub const STREAM_WINDOW: u32 = 14 * 1024 * 1024;
/// What one connection may send before the proxy reads it: a 13.5 MiB body and a second upload's
/// start; 16 MiB per round trip is about 100 MB/s at 166 ms.
pub const CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;
/// Connections served with [`CONNECTION_WINDOW`] at once. Bytes a peer sends inside the window
/// sit in hyper's buffers until read, before any envelope is checked, so these connections may
/// hold at most `16 × 16 MiB` (the attempt bodies' own budget, `budget::TOTAL_KIB`, again).
/// Past them a connection gets hyper's 1 MiB windows: slower, never refused (a router's
/// connection is not known from an unauthenticated peer's when it is accepted).
pub const WIDE_CONNECTIONS_MAX: usize = 16;

/// What one connection knows beyond the app: the chain `POST /v1/delegation` presented. Checked
/// on every envelope, never trusted for having been presented (C11).
#[derive(Debug, Default)]
pub struct Conn {
    pub chain: Option<crate::admit::Presented>,
}

/// Binds `addr` and serves until the process ends.
pub async fn run(
    app: Arc<App>,
    addr: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    let listener = socket.listen(BACKLOG)?;
    let acceptor = TlsAcceptor::from(tls);
    let wide = Arc::new(tokio::sync::Semaphore::new(WIDE_CONNECTIONS_MAX));
    loop {
        // One connection's failure is never the server's: a peer that resets before its first
        // byte, or a full descriptor table, costs that connection only.
        let tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(_) => {
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        if tcp.set_nodelay(true).is_err() {
            continue;
        }
        let (app, acceptor, wide) = (app.clone(), acceptor.clone(), wide.clone());
        tokio::spawn(async move {
            let Ok(Ok(stream)) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
            else {
                return;
            };
            // Held for the connection's life: its windows' bytes count until it ends.
            let windows = wide.try_acquire_owned().ok();
            serve_connection(app, stream, windows.is_some()).await;
        });
    }
}

async fn serve_connection(
    app: Arc<App>,
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    wide: bool,
) {
    let conn = Arc::new(std::sync::Mutex::new(Conn::default()));
    let service = hyper::service::service_fn(move |request| {
        let (app, conn) = (app.clone(), conn.clone());
        async move { Ok::<_, std::convert::Infallible>(route(&app, &conn, request).await) }
    });
    // A broken connection ends its streams; their bodies' drop tells each attempt the hop is gone.
    let _ = http2(wide).serve_connection(TokioIo::new(stream), service).await;
}

/// The HTTP/2 settings of one connection: [`STREAM_WINDOW`] and [`CONNECTION_WINDOW`] when it
/// holds one of the [`WIDE_CONNECTIONS_MAX`] places, hyper's 1 MiB windows otherwise.
pub fn http2(wide: bool) -> hyper::server::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder.max_concurrent_streams(STREAMS_MAX);
    if wide {
        builder
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .adaptive_window(false);
    }
    builder
}

/// One request to its handler.
pub async fn route(
    app: &Arc<App>,
    conn: &std::sync::Mutex<Conn>,
    request: Request<Incoming>,
) -> Response<Body> {
    let path = request.uri().path().to_owned();
    match (request.method().clone(), path.as_str()) {
        (Method::GET, PATH_ATTESTATION) => attestation(app, request.uri().query()).await,
        (Method::POST, PATH_DELEGATION) => delegation(conn, request.into_body()).await,
        (Method::POST, PATH_SNAPSHOT) => snapshot(app, request.into_body()).await,
        (Method::GET, PATH_STATE) => crate::memory::state(app),
        (Method::POST, PATH_COMPLETIONS) => {
            let chain = conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner).chain;
            let (parts, body) = request.into_parts();
            let Some(body) = read_body(body, SMALL_BODY_BYTES_MAX).await else {
                return status(StatusCode::PAYLOAD_TOO_LARGE);
            };
            crate::memory::completions(app, chain, &parts.headers, &body)
        }
        (Method::POST, PATH_CHAT) => {
            let chain = conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner).chain;
            let (parts, body) = request.into_parts();
            crate::chat::chat(app, chain, &parts.headers, body).await
        }
        _ => status(StatusCode::NOT_FOUND),
    }
}

/// An empty answer with `status`.
pub fn status(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = status;
    response
}

/// A JSON answer.
pub fn json(status_code: StatusCode, body: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(full(body));
    *response.status_mut() = status_code;
    if let Ok(value) = hyper::header::HeaderValue::from_str("application/json") {
        response.headers_mut().insert(hyper::header::CONTENT_TYPE, value);
    }
    response
}

/// How long a peer may take to send a whole body: a stalled upload gives back what it holds
/// (Codex pass 2). The envelope's life: the envelope is checked once the body is read, and one
/// read longer than that would be refused as expired anyway.
pub const UPLOAD_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(crate::trust::ENVELOPE_LIFE_SECS as u64);

/// The whole body, at most `max` bytes, within [`UPLOAD_DEADLINE`].
pub async fn read_body<B>(body: B, max: usize) -> Option<Bytes>
where
    B: hyper::body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    read_within(body, max, UPLOAD_DEADLINE).await
}

/// The whole body, at most `max` bytes, within `deadline`; `None` past either.
pub async fn read_within<B>(body: B, max: usize, deadline: std::time::Duration) -> Option<Bytes>
where
    B: hyper::body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let collect = Limited::new(body, max).collect();
    let collected = tokio::time::timeout(deadline, collect).await.ok()?;
    collected.ok().map(http_body_util::Collected::to_bytes)
}

/// `GET /attestation?nonce=<64 hex>` (P0 §8): a quote over the boot key, the nonce and the hotkey.
async fn attestation(app: &App, query: Option<&str>) -> Response<Body> {
    let nonce = query
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("nonce=")))
        .and_then(|value| unhex::<32>(value.as_bytes()));
    let Some(nonce) = nonce else { return status(StatusCode::BAD_REQUEST) };
    let data = report_data(&app.identity.0, &nonce, &app.hotkey);
    let (quote, compose) = match (app.dstack.quote(&data).await, app.dstack.compose().await) {
        (Ok(quote), Ok(compose)) => (quote, compose),
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let doc = sn46_hop::http::AttestationDoc {
        quote: quote.quote,
        event_log: quote.event_log,
        vm_config: quote.vm_config,
        compose,
        hotkey: app.hotkey,
    };
    debug_assert_eq!(hex(&data).len(), 128);
    match doc.to_body() {
        Ok(body) => json(StatusCode::OK, body),
        Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// `POST /v1/delegation`: the chain this connection's envelopes are signed under. Only its shape
/// is checked here; the acceptor checks the chain itself on every envelope.
async fn delegation(conn: &std::sync::Mutex<Conn>, body: Incoming) -> Response<Body> {
    let Some(bytes) = read_body(body, SMALL_BODY_BYTES_MAX).await else {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    };
    match chain_from_bytes(&bytes) {
        Ok(chain) => {
            conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner).chain = Some(chain);
            status(StatusCode::NO_CONTENT)
        }
        Err(_) => status(StatusCode::BAD_REQUEST),
    }
}

/// `POST /v1/snapshot`: a control-signed snapshot a router forwards. A newer one sets the payee and
/// may carry a newer revocation list; an older or equal one is a 409, an invalid one a 403.
async fn snapshot(app: &App, body: Incoming) -> Response<Body> {
    let max = sn46_types::snapshot::SNAPSHOT_BYTES_MAX
        .saturating_add(sn46_hop::signed::SIGNED_SNAPSHOT_HEADER);
    // Read before any signature is checked, so it takes its share of the same budget as an
    // attempt's body (Codex pass 2).
    let Some(_share) = app.budget.take(max, crate::budget::WAIT).await else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Some(bytes) = read_body(body, max).await else {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let now = crate::clock::now_secs();
    let mut held = app.snapshot_version.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match crate::trust::apply_snapshot(app.holder(), &bytes, *held, now) {
        Ok(applied) => {
            *held = applied.version;
            // Taken under the version's lock: two snapshots' cards arrive in their order.
            app.rates().take(&applied.snapshot);
            drop(held);
            if applied.revocations_taken {
                let version = app.acceptor.revocation_version();
                let keys =
                    u32::try_from(app.acceptor.revocations().keys().len()).unwrap_or(u32::MAX);
                app.log(&ProxyEvent::RevocationApplied { version, keys });
            }
            status(StatusCode::NO_CONTENT)
        }
        Err(sn46_hop::signed::OpenError::Stale { .. }) => status(StatusCode::CONFLICT),
        Err(_) => status(StatusCode::FORBIDDEN),
    }
}

/// The address to listen on: `0.0.0.0:8443`, or `SN46_LISTEN` in the dev image.
pub fn listen_addr(config: &crate::config::Config) -> SocketAddr {
    #[cfg(feature = "dev")]
    if let Some(addr) = config.dev.listen.as_deref().and_then(|a| a.parse().ok()) {
        return addr;
    }
    let _ = config;
    SocketAddr::from(([0, 0, 0, 0], PORT))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests (STYLE.md)")]
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use super::*;

    /// A body that never sends a byte nor ends.
    struct Stalled;

    impl hyper::body::Body for Stalled {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn a_stalled_upload_is_given_up_at_its_deadline() {
        let started = std::time::Instant::now();
        let read = read_within(Stalled, 1 << 20, std::time::Duration::from_millis(100)).await;
        assert!(read.is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    /// A body sent one piece every `every`, `pieces` in all.
    struct Trickle {
        pieces: u32,
        every: Duration,
        next: Pin<Box<tokio::time::Sleep>>,
    }

    impl Trickle {
        fn new(pieces: u32, every: Duration) -> Self {
            Self { pieces, every, next: Box::pin(tokio::time::sleep(every)) }
        }
    }

    impl hyper::body::Body for Trickle {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            if self.pieces == 0 {
                return Poll::Ready(None);
            }
            std::task::ready!(self.next.as_mut().poll(cx));
            self.pieces -= 1;
            let every = self.every;
            self.next.as_mut().reset(tokio::time::Instant::now() + every);
            Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(&[b' '; 1024])))))
        }
    }

    /// Issue 06: concurrent 12 MiB bodies over Phala's hop take longer than 30 s to arrive.
    #[tokio::test(start_paused = true)]
    async fn an_upload_slower_than_30_s_but_inside_the_envelope_life_is_read() {
        let body = Trickle::new(45, Duration::from_secs(1));
        let started = tokio::time::Instant::now();
        let read = read_body(body, 1 << 20).await;
        assert!(started.elapsed() > Duration::from_secs(30), "slower than the old deadline");
        assert_eq!(read.map(|b| b.len()), Some(45 * 1024), "the whole body was read");
        let too_slow = Trickle::new(61, Duration::from_secs(1));
        assert!(read_body(too_slow, 1 << 20).await.is_none(), "not past the envelope's life");
    }

    #[test]
    fn the_upload_deadline_is_the_envelope_life() {
        let life = u64::from(crate::trust::ENVELOPE_LIFE_SECS);
        assert_eq!(UPLOAD_DEADLINE, Duration::from_secs(life));
        assert_eq!(life, 60, "P0 §1's longest (Niki, 1 Dec)");
    }

    #[test]
    fn the_wide_windows_fit_a_whole_body_and_the_body_budget() {
        let largest_body = 13 * 1024 * 1024 + 512 * 1024;
        assert!(STREAM_WINDOW >= largest_body, "a 13.5 MiB body never waits on the window");
        assert!(STREAM_WINDOW <= CONNECTION_WINDOW);
        let windows = u64::from(CONNECTION_WINDOW) * WIDE_CONNECTIONS_MAX as u64;
        let budget = u64::from(crate::budget::TOTAL_KIB) * 1024;
        assert!(windows <= budget, "the wide connections hold at most the bodies' budget");
        // At Phala's 166 ms round trip one connection may carry about 100 MB/s, not 6.
        let per_second = u64::from(CONNECTION_WINDOW) * 1000 / 166;
        assert!(per_second > 100_000_000);
    }

    /// Bytes `body` was asked for so far.
    #[derive(Debug, Clone, Default)]
    struct Counted(Arc<std::sync::atomic::AtomicUsize>);

    impl Counted {
        fn get(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    /// An endless body of 64 KiB pieces that counts what hyper takes.
    struct Endless(Counted);

    impl hyper::body::Body for Endless {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            const PIECE: usize = 64 * 1024;
            self.0.0.fetch_add(PIECE, std::sync::atomic::Ordering::Relaxed);
            Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(&[b' '; PIECE])))))
        }
    }

    /// How many bytes one stream sends to a server built by [`http2`] that never reads them:
    /// what its windows let through, plus the client's own send buffer.
    async fn sent_unread(wide: bool, streams: usize) -> usize {
        let (client, server) = tokio::io::duplex(64 << 20);
        let service = hyper::service::service_fn(|request: Request<Incoming>| async move {
            let _body = request.into_body();
            std::future::pending::<()>().await;
            Ok::<_, std::convert::Infallible>(Response::new(full(Bytes::new())))
        });
        tokio::spawn(http2(wide).serve_connection(TokioIo::new(server), service));
        let (sender, conn) = hyper::client::conn::http2::handshake::<_, _, Endless>(
            TokioExecutor::new(),
            TokioIo::new(client),
        )
        .await
        .unwrap();
        tokio::spawn(conn);
        let counted = Counted::default();
        for _ in 0..streams {
            let mut sender = sender.clone();
            let request = Request::post("http://p/").body(Endless(counted.clone())).unwrap();
            tokio::spawn(async move { sender.send_request(request).await });
        }
        let mut last = usize::MAX;
        while last != counted.get() {
            last = counted.get();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        last
    }

    #[tokio::test]
    async fn a_wide_connection_takes_a_whole_body_before_it_is_read() {
        const MIB: usize = 1 << 20;
        let narrow = sent_unread(false, 1).await;
        assert!(narrow < 2 * MIB, "hyper's 1 MiB window and the client's buffer ({narrow})");
        let one = sent_unread(true, 1).await;
        let window = STREAM_WINDOW as usize;
        assert!(one >= window, "a whole stream window ({one})");
        assert!(one < window + MIB, "no more than the stream window and the buffer ({one})");
        let two = sent_unread(true, 2).await;
        let window = CONNECTION_WINDOW as usize;
        assert!(two >= window, "two streams fill the connection window ({two})");
        assert!(two < window + 2 * MIB, "and no more ({two})");
    }
}
