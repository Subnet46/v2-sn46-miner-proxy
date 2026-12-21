//! The control plane's registration API (P5): challenge, register, deregister, status; and the
//! HTTPS client the CLI's calls share.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use sn46_types::registry::{
    Challenge, ChallengeRequest, DeregisterRequest, DeregistrationMessage, RegisterRequest,
    RegistrationMessage,
};

use crate::wallet::{Wallet, hex};

/// The largest answer read from control.
pub const ANSWER_BYTES_MAX: usize = 1 << 20;
/// How long one call may take.
pub const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("the control plane could not be reached")]
    Unreachable,
    #[error("the control plane answered {status}: {body}")]
    Refused { status: u16, body: String },
    #[error("the control plane's answer does not parse")]
    Answer,
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
}

/// The HTTPS client the CLI's calls share (http for a local server in tests), with a deadline on
/// each whole exchange.
#[derive(Debug)]
pub struct Http {
    timeout: std::time::Duration,
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Http {
    pub fn new(timeout: std::time::Duration) -> Result<Self, rustls::Error> {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        Ok(Self { timeout, client: Client::builder(TokioExecutor::new()).build(https) })
    }

    /// Sends `request` and reads its answer whole (at most [`ANSWER_BYTES_MAX`]), all within the
    /// timeout: a server that sends its headers and then stalls cannot hang the CLI (Codex pass
    /// 1). Answers the status and the body; errors carry no text of the request.
    pub async fn exchange(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<(u16, Vec<u8>), ControlError> {
        tokio::time::timeout(self.timeout, self.exchange_untimed(request))
            .await
            .map_err(|_| ControlError::Unreachable)?
    }

    /// Sends `request` and answers its status once the headers arrive, within the timeout. The
    /// body is not read: a server that took the request and then stalls or cuts its body still
    /// answered (for ntfy, whose message must not be posted twice).
    pub async fn status(&self, request: Request<Full<Bytes>>) -> Result<u16, ControlError> {
        let response = tokio::time::timeout(self.timeout, self.client.request(request))
            .await
            .map_err(|_| ControlError::Unreachable)?
            .map_err(|_| ControlError::Unreachable)?;
        Ok(response.status().as_u16())
    }

    async fn exchange_untimed(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<(u16, Vec<u8>), ControlError> {
        let response = self.client.request(request).await.map_err(|_| ControlError::Unreachable)?;
        let status = response.status().as_u16();
        let bytes = Limited::new(response.into_body(), ANSWER_BYTES_MAX)
            .collect()
            .await
            .map_err(|_| ControlError::Answer)?
            .to_bytes()
            .to_vec();
        debug_assert!(bytes.len() <= ANSWER_BYTES_MAX);
        Ok((status, bytes))
    }
}

/// A client for one control plane at `base` (`https://control.example`, or http for a local one).
#[derive(Debug)]
pub struct Control {
    base: String,
    http: Http,
}

impl Control {
    pub fn new(base: &str) -> Result<Self, ControlError> {
        Self::with_timeout(base, CALL_TIMEOUT)
    }

    /// With `timeout` for each whole call, its answer's body included.
    pub fn with_timeout(base: &str, timeout: std::time::Duration) -> Result<Self, ControlError> {
        Ok(Self { base: base.trim_end_matches('/').to_owned(), http: Http::new(timeout)? })
    }

    /// One call, its answer read whole within the timeout; a status outside 2xx is refused.
    async fn call(&self, method: &str, path: &str, body: Vec<u8>) -> Result<Vec<u8>, ControlError> {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| ControlError::Unreachable)?;
        let (status, bytes) = self.http.exchange(request).await?;
        if !(200..300).contains(&status) {
            let body = String::from_utf8_lossy(&bytes).chars().take(300).collect();
            return Err(ControlError::Refused { status, body });
        }
        Ok(bytes)
    }

    async fn challenge(&self, wallet: &Wallet) -> Result<Challenge, ControlError> {
        let asked = serde_json::to_vec(&ChallengeRequest { hotkey: wallet.hotkey })
            .map_err(|_| ControlError::Answer)?;
        let answer = self.call("POST", "/v1/register/challenge", asked).await?;
        serde_json::from_slice(&answer).map_err(|_| ControlError::Answer)
    }

    /// Registers the proxy at `endpoint` for the wallet's hotkey.
    pub async fn register(&self, wallet: &Wallet, endpoint: &str) -> Result<Vec<u8>, ControlError> {
        let challenge = self.challenge(wallet).await?;
        let body = register_request(wallet, endpoint, &challenge.nonce);
        let body = serde_json::to_vec(&body).map_err(|_| ControlError::Answer)?;
        self.call("POST", "/v1/register", body).await
    }

    /// Takes the wallet's proxy off the subnet.
    pub async fn deregister(&self, wallet: &Wallet) -> Result<Vec<u8>, ControlError> {
        let challenge = self.challenge(wallet).await?;
        let body = deregister_request(wallet, &challenge.nonce);
        let body = serde_json::to_vec(&body).map_err(|_| ControlError::Answer)?;
        self.call("POST", "/v1/deregister", body).await
    }

    /// What control knows of the wallet's hotkey: slots, their states, the proxy.
    pub async fn status(&self, hotkey: &str) -> Result<Vec<u8>, ControlError> {
        self.call("GET", &format!("/v1/miner/{hotkey}"), Vec::new()).await
    }

    /// Control's signed snapshot, as routers read it (for `autoupdate`).
    pub async fn snapshot(&self) -> Result<Vec<u8>, ControlError> {
        self.call("GET", "/v1/snapshot", Vec::new()).await
    }
}

/// The signed registration of `endpoint` under `nonce`.
pub fn register_request(wallet: &Wallet, endpoint: &str, nonce: &str) -> RegisterRequest {
    let text = RegistrationMessage { hotkey: wallet.hotkey, proxy_url: endpoint, nonce }.text();
    RegisterRequest {
        hotkey: wallet.hotkey,
        proxy: endpoint.to_owned(),
        nonce: nonce.to_owned(),
        signature: hex(&wallet.sign(&text)),
    }
}

/// The signed deregistration under `nonce`.
pub fn deregister_request(wallet: &Wallet, nonce: &str) -> DeregisterRequest {
    let text = DeregistrationMessage { hotkey: wallet.hotkey, nonce }.text();
    DeregisterRequest {
        hotkey: wallet.hotkey,
        nonce: nonce.to_owned(),
        signature: hex(&wallet.sign(&text)),
    }
}
