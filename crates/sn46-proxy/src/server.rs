//! The HTTP/2 listener: TLS 1.3 with the boot key, ALPN h2, a deep accept queue and no-delay
//! (experiments H, N), and the routes (P0 §1-§3, §8).

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sn46_hop::http::{PATH_ATTESTATION, hex, report_data, unhex};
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

/// What one connection knows beyond the app: set by `POST /v1/delegation`.
#[derive(Debug, Default)]
pub struct Conn {}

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
        let (app, acceptor) = (app.clone(), acceptor.clone());
        tokio::spawn(async move {
            let Ok(Ok(stream)) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
            else {
                return;
            };
            serve_connection(app, stream).await;
        });
    }
}

async fn serve_connection(
    app: Arc<App>,
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) {
    let conn = Arc::new(std::sync::Mutex::new(Conn::default()));
    let service = hyper::service::service_fn(move |request| {
        let (app, conn) = (app.clone(), conn.clone());
        async move { Ok::<_, std::convert::Infallible>(route(&app, &conn, request).await) }
    });
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder.max_concurrent_streams(STREAMS_MAX);
    // A broken connection ends its streams; their bodies' drop tells each attempt the hop is gone.
    let _ = builder.serve_connection(TokioIo::new(stream), service).await;
}

/// One request to its handler.
pub async fn route(
    app: &App,
    conn: &std::sync::Mutex<Conn>,
    request: Request<Incoming>,
) -> Response<Body> {
    let _ = conn;
    let path = request.uri().path().to_owned();
    match (request.method().clone(), path.as_str()) {
        (Method::GET, PATH_ATTESTATION) => attestation(app, request.uri().query()).await,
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

/// The whole body, at most `max` bytes.
pub async fn read_body(body: Incoming, max: usize) -> Option<Bytes> {
    Limited::new(body, max).collect().await.ok().map(http_body_util::Collected::to_bytes)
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

/// The address to listen on: `0.0.0.0:8443`, or `SN46_LISTEN` in the dev image.
pub fn listen_addr(config: &crate::config::Config) -> SocketAddr {
    #[cfg(feature = "dev")]
    if let Some(addr) = config.dev.listen.as_deref().and_then(|a| a.parse().ok()) {
        return addr;
    }
    let _ = config;
    SocketAddr::from(([0, 0, 0, 0], PORT))
}
