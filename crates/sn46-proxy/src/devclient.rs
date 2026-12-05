//! Dev builds only: a router's side of the hop, enough to drive a proxy before `router-bin`
//! exists. It connects over TLS 1.3 and h2, records the key the proxy presented (the pin),
//! fetches an attestation, presents a delegation chain, forwards a snapshot, sends envelopes and
//! reads the hop stream back. Tests, the simulator run and the real-provider run use it.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::SendRequest;
use hyper::{Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sn46_hop::crypto::{SigningKey, sha256};
use sn46_hop::format::{HopComment, Meta, hop_comment};
use sn46_hop::http::{
    AttestationDoc, ENVELOPE_HEADER, PATH_ATTESTATION, PATH_CHAT, PATH_DELEGATION, PATH_SNAPSHOT,
    SIGNATURE_HEADER, chain_to_bytes, hex,
};
use sn46_hop::sse::{EVENT_BYTES_MAX, Splitter};
use sn46_types::attest::Envelope;
use sn46_types::trust::SignedDelegation;

/// Accepts any certificate: the pin is the SPKI hash, checked against the attestation.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("connect: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("http: {0}")]
    Http(#[from] hyper::Error),
    #[error("request: {0}")]
    Request(#[from] hyper::http::Error),
    #[error("the proxy presented no certificate")]
    NoCert,
}

/// One h2 connection to a proxy.
#[derive(Debug)]
pub struct Client {
    sender: SendRequest<Full<Bytes>>,
    /// SHA-256 of the SPKI the proxy's certificate carries: the pin.
    pub peer_spki: [u8; 32],
}

/// One answer, whole.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub body: Bytes,
}

impl Client {
    pub async fn connect(addr: std::net::SocketAddr) -> Result<Self, ClientError> {
        let provider = crate::tls::provider();
        let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = ServerName::try_from(crate::tls::CERT_NAME).map_err(|_| ClientError::NoCert)?;
        let tls = connector.connect(name, tcp).await?;
        let cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(ClientError::NoCert)?;
        let peer_spki = crate::tls::spki_sha256_of_cert(cert).ok_or(ClientError::NoCert)?;
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        tokio::spawn(conn);
        Ok(Self { sender, peer_spki })
    }

    /// Sends one request and reads the whole answer.
    pub async fn send(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<Answer, ClientError> {
        let mut builder =
            Request::builder().method(method).uri(format!("https://sn46-proxy{path}"));
        for (name, value) in headers {
            builder = builder.header(*name, value.as_str());
        }
        let response = self.sender.send_request(builder.body(Full::new(body))?).await?;
        let status = response.status().as_u16();
        let body = response.into_body().collect().await?.to_bytes();
        Ok(Answer { status, body })
    }

    /// Sends one request and hands back the answer's body as it streams.
    pub async fn open(
        &mut self,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<(u16, hyper::body::Incoming), ClientError> {
        let mut builder =
            Request::builder().method(Method::POST).uri(format!("https://sn46-proxy{path}"));
        for (name, value) in headers {
            builder = builder.header(*name, value.as_str());
        }
        let response = self.sender.send_request(builder.body(Full::new(body))?).await?;
        Ok((response.status().as_u16(), response.into_body()))
    }

    pub async fn attestation(
        &mut self,
        nonce: &[u8; 32],
    ) -> Result<Option<AttestationDoc>, ClientError> {
        let path = format!("{PATH_ATTESTATION}?nonce={}", hex(nonce));
        let answer = self.send(Method::GET, &path, &[], Bytes::new()).await?;
        Ok((answer.status == 200).then(|| AttestationDoc::from_body(&answer.body).ok()).flatten())
    }

    pub async fn present(
        &mut self,
        issuer: &SignedDelegation,
        instance: &SignedDelegation,
    ) -> Result<u16, ClientError> {
        let body = Bytes::copy_from_slice(&chain_to_bytes(issuer, instance));
        Ok(self.send(Method::POST, PATH_DELEGATION, &[], body).await?.status)
    }

    pub async fn snapshot(&mut self, signed: Vec<u8>) -> Result<u16, ClientError> {
        Ok(self.send(Method::POST, PATH_SNAPSHOT, &[], Bytes::from(signed)).await?.status)
    }

    pub async fn state(&mut self) -> Result<Option<sn46_hop::format::State>, ClientError> {
        let answer = self.send(Method::GET, sn46_hop::http::PATH_STATE, &[], Bytes::new()).await?;
        Ok(sn46_hop::format::State::from_body(&answer.body).ok())
    }

    /// `POST /v1/completions` with `query` signed by `key`.
    pub async fn completions(
        &mut self,
        key: &SigningKey,
        query: &sn46_hop::format::CompletionsQuery,
    ) -> Result<Answer, ClientError> {
        let bytes = query.to_bytes();
        let headers = [(SIGNATURE_HEADER, hex(&key.sign(&bytes)))];
        let path = sn46_hop::http::PATH_COMPLETIONS;
        self.send(Method::POST, path, &headers, Bytes::copy_from_slice(&bytes)).await
    }

    /// One attempt: `envelope` signed by `key`, with `body`.
    pub async fn attempt(
        &mut self,
        key: &SigningKey,
        envelope: &Envelope,
        body: &[u8],
    ) -> Result<Answer, ClientError> {
        let headers = attempt_headers(key, envelope);
        self.send(Method::POST, PATH_CHAT, &headers, Bytes::copy_from_slice(body)).await
    }
}

/// The two headers of an attempt.
pub fn attempt_headers(key: &SigningKey, envelope: &Envelope) -> Vec<(&'static str, String)> {
    let bytes = envelope.to_bytes();
    vec![(ENVELOPE_HEADER, hex(&bytes)), (SIGNATURE_HEADER, hex(&key.sign(&bytes)))]
}

/// An envelope's body hash for `body`.
pub fn body_hash(body: &[u8]) -> [u8; 32] {
    sha256(body)
}

/// A hop stream as a router reads it.
#[derive(Debug, Clone, Default)]
pub struct HopRead {
    pub first: bool,
    /// The data of every `data:` event, in order.
    pub data: Vec<Vec<u8>>,
    pub meta: Option<Meta>,
    /// A comment that claimed to be ours and did not parse.
    pub broken_comment: bool,
}

pub fn read_hop(bytes: &[u8]) -> HopRead {
    let mut read = HopRead::default();
    let mut splitter = Splitter::new(EVENT_BYTES_MAX);
    let mut handle = |event: sn46_hop::sse::Event<'_>| match event.data {
        Some(data) => read.data.push(data.to_vec()),
        None => match hop_comment(event.raw) {
            Ok(Some(HopComment::First)) => read.first = true,
            Ok(Some(HopComment::Meta(meta))) => read.meta = Some(meta),
            Ok(None) => {}
            Err(_) => read.broken_comment = true,
        },
    };
    let _ = splitter.feed(bytes, &mut handle);
    let _ = splitter.finish(&mut handle);
    read
}
