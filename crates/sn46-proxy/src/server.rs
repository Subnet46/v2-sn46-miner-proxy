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
    PATH_ATTESTATION, PATH_DELEGATION, PATH_SNAPSHOT, chain_from_bytes, hex, report_data, unhex,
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
    let path = request.uri().path().to_owned();
    match (request.method().clone(), path.as_str()) {
        (Method::GET, PATH_ATTESTATION) => attestation(app, request.uri().query()).await,
        (Method::POST, PATH_DELEGATION) => delegation(conn, request.into_body()).await,
        (Method::POST, PATH_SNAPSHOT) => snapshot(app, request.into_body()).await,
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
    let Some(bytes) = read_body(body, max).await else {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let held = app.snapshot_version.load(std::sync::atomic::Ordering::Acquire);
    let now = crate::clock::now_secs();
    match crate::trust::apply_snapshot(app.holder(), &bytes, held, now) {
        Ok(applied) => {
            app.snapshot_version.fetch_max(applied.version, std::sync::atomic::Ordering::AcqRel);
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
