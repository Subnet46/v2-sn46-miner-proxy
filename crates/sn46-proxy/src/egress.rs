//! The one way out of the enclave: `send(provider, body, key)` to the URL in the compiled provider
//! table (GRILL Q2). hyper-util's pooled client over rustls with aws-lc-rs and the bundled roots;
//! https only (the dev image's fake provider may be plain http); no redirects, no environment
//! proxies, no cookies, no `Accept-Encoding`; connect within 3 s, headers within 20 s. One pool per
//! provider host, kept warm.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;
use hyper::body::Incoming;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::config::ApiKey;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const HEADERS_TIMEOUT: Duration = Duration::from_secs(20);
/// Idle connections kept per provider host.
pub const POOL_IDLE_PER_HOST: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    #[error("the provider did not answer with headers in time")]
    Timeout,
    #[error("the provider could not be reached")]
    Unreachable,
    #[error("the request could not be built")]
    Request,
    #[error("the client could not be made: {0}")]
    Build(#[from] rustls::Error),
}

#[derive(Debug, Clone)]
pub struct Egress {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Egress {
    pub fn new() -> Result<Self, EgressError> {
        let mut http = HttpConnector::new();
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        http.set_nodelay(true);
        http.enforce_http(false);
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let builder = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls);
        #[cfg(feature = "dev")]
        let builder = builder.https_or_http();
        #[cfg(not(feature = "dev"))]
        let builder = builder.https_only();
        let https = builder.enable_http1().enable_http2().wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(POOL_IDLE_PER_HOST)
            .build(https);
        Ok(Self { client })
    }

    /// Posts `body` to `url` with `key`, and waits for the provider's headers.
    pub async fn send(
        &self,
        url: &str,
        key: &ApiKey,
        body: Bytes,
    ) -> Result<hyper::Response<Incoming>, EgressError> {
        let request = Request::post(url)
            .header("authorization", format!("Bearer {}", key.expose()))
            .header("content-type", "application/json")
            .header("accept", "text/event-stream")
            .body(Full::new(body))
            .map_err(|_| EgressError::Request)?;
        match tokio::time::timeout(HEADERS_TIMEOUT, self.client.request(request)).await {
            Err(_) => Err(EgressError::Timeout),
            Ok(Err(_)) => Err(EgressError::Unreachable),
            Ok(Ok(response)) => Ok(response),
        }
    }
}
