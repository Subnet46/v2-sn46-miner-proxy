//! The guest agent on `/var/run/dstack.sock`: plain JSON over HTTP/1.1 on a Unix socket, no SDK
//! (which would pull in alloy, P4). `POST /GetQuote` binds 64 bytes of report data into a TDX
//! quote; `GET /Info` gives the measured app compose (inside `tcb_info`).

use std::path::PathBuf;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::UnixStream;

/// The guest agent's socket inside a Phala CVM.
pub const SOCKET: &str = "/var/run/dstack.sock";
/// Most bytes of one guest agent answer: a quote is 10 KB, an event log tens of KB.
pub const ANSWER_BYTES_MAX: usize = 4 * 1024 * 1024;
/// How long a guest agent call may take.
pub const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum DstackError {
    #[error("the guest agent socket: {0}")]
    Socket(#[from] std::io::Error),
    #[error("the guest agent's HTTP: {0}")]
    Http(#[from] hyper::Error),
    #[error("a request to the guest agent: {0}")]
    Request(#[from] hyper::http::Error),
    #[error("the guest agent answered {0}")]
    Status(u16),
    #[error("the guest agent's answer is too long or does not parse")]
    Answer,
    #[error("the guest agent did not answer in time")]
    Timeout,
}

/// A quote and what a verifier replays and checks with it.
#[derive(Debug, Clone, Deserialize)]
pub struct Quote {
    /// Hex.
    pub quote: String,
    /// JSON text.
    pub event_log: String,
    #[serde(default)]
    pub vm_config: String,
}

#[derive(Deserialize)]
struct Info {
    tcb_info: String,
}

#[derive(Deserialize)]
struct TcbInfo {
    app_compose: String,
}

#[derive(Debug, Clone)]
pub struct Dstack {
    socket: PathBuf,
}

impl Dstack {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self { socket: socket.into() }
    }

    /// A quote over `report_data`.
    pub async fn quote(&self, report_data: &[u8; 64]) -> Result<Quote, DstackError> {
        let body = format!(r#"{{"report_data":"{}"}}"#, sn46_hop::http::hex(report_data));
        let answer = self.call("POST", "/GetQuote", Bytes::from(body)).await?;
        let quote: Quote = serde_json::from_slice(&answer).map_err(|_| DstackError::Answer)?;
        debug_assert!(!quote.quote.is_empty());
        Ok(quote)
    }

    /// The app compose the enclave measured, exactly as measured.
    pub async fn compose(&self) -> Result<String, DstackError> {
        let answer = self.call("GET", "/Info", Bytes::new()).await?;
        let info: Info = serde_json::from_slice(&answer).map_err(|_| DstackError::Answer)?;
        let tcb: TcbInfo = serde_json::from_str(&info.tcb_info).map_err(|_| DstackError::Answer)?;
        Ok(tcb.app_compose)
    }

    async fn call(&self, method: &str, path: &str, body: Bytes) -> Result<Bytes, DstackError> {
        tokio::time::timeout(CALL_TIMEOUT, self.call_once(method, path, body))
            .await
            .map_err(|_| DstackError::Timeout)?
    }

    async fn call_once(&self, method: &str, path: &str, body: Bytes) -> Result<Bytes, DstackError> {
        let stream = UnixStream::connect(&self.socket).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let driver = tokio::spawn(conn);
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(body))?;
        let response = sender.send_request(request).await?;
        let status = response.status().as_u16();
        let collected = Limited::new(response.into_body(), ANSWER_BYTES_MAX)
            .collect()
            .await
            .map_err(|_| DstackError::Answer)?
            .to_bytes();
        driver.abort();
        if status != 200 {
            return Err(DstackError::Status(status));
        }
        Ok(collected)
    }
}
