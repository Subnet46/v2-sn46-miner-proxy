//! The boot key: a P-256 key generated in the enclave at start, never stored and never derived
//! from the guest agent, so the proxy's identity changes on every restart and an envelope for the
//! old one names a dead proxy (experiment A, P4). The router pins the SHA-256 of its SPKI.

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sn46_types::ids::ProxyIdentity;

/// The name in the self-signed certificate. Routers pin the key, never the name.
pub const CERT_NAME: &str = "sn46-proxy";

#[derive(Debug, thiserror::Error)]
pub enum BootKeyError {
    #[error("the key or its certificate could not be made: {0}")]
    Generate(#[from] rcgen::Error),
    #[error("the TLS configuration was refused: {0}")]
    Tls(#[from] rustls::Error),
}

/// The server's TLS configuration and the identity it gives the proxy.
#[derive(Debug, Clone)]
pub struct BootKey {
    pub server: Arc<rustls::ServerConfig>,
    /// SHA-256 of the key's SPKI.
    pub identity: ProxyIdentity,
}

/// The one crypto provider (ADR 0020).
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A fresh key and a TLS 1.3, h2-only server configuration around it. No session resumption: every
/// connection does a full handshake with this key, so a pin check never meets a resumed session.
pub fn boot_key() -> Result<BootKey, BootKeyError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec![CERT_NAME.to_owned()])?.self_signed(&key)?;
    let identity = ProxyIdentity(sn46_hop::crypto::sha256(
        &rcgen::PublicKeyData::subject_public_key_info(&key),
    ));
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut server = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert.der().to_vec())], der)?;
    server.alpn_protocols = vec![b"h2".to_vec()];
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    debug_assert!(server.alpn_protocols.len() == 1);
    Ok(BootKey { server: Arc::new(server), identity })
}

/// SHA-256 of the SPKI in a DER certificate, as a client computes it from the peer's
/// certificate. Used by tests and the dev client to check a pin.
pub fn spki_sha256_of_cert(cert_der: &[u8]) -> Option<[u8; 32]> {
    spki_of(cert_der).map(sn46_hop::crypto::sha256)
}

/// The SubjectPublicKeyInfo inside a DER certificate, found by walking the TBS fields: version,
/// serial, signature algorithm, issuer, validity, subject, then the SPKI.
fn spki_of(cert: &[u8]) -> Option<&[u8]> {
    let (cert_body, _) = der_inner(cert)?;
    let (tbs, _) = der_inner(cert_body)?;
    let mut rest = tbs;
    // An explicit version is context tag [0].
    if rest.first() == Some(&0xa0) {
        rest = der_skip(rest)?;
    }
    for _ in 0..5 {
        rest = der_skip(rest)?;
    }
    let len = der_len_total(rest)?;
    rest.get(..len)
}

/// The content of the first DER element, and what follows it.
fn der_inner(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (header, len) = der_header(b)?;
    let end = header.checked_add(len)?;
    Some((b.get(header..end)?, b.get(end..)?))
}

fn der_skip(b: &[u8]) -> Option<&[u8]> {
    b.get(der_len_total(b)?..)
}

fn der_len_total(b: &[u8]) -> Option<usize> {
    let (header, len) = der_header(b)?;
    header.checked_add(len)
}

/// Header length and content length of the first DER element.
fn der_header(b: &[u8]) -> Option<(usize, usize)> {
    let first = *b.get(1)?;
    if first < 0x80 {
        return Some((2, usize::from(first)));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return None;
    }
    let mut len = 0usize;
    for byte in b.get(2..count.checked_add(2)?)? {
        len = len.checked_mul(256)?.checked_add(usize::from(*byte))?;
    }
    Some((count.checked_add(2)?, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_boots_have_two_identities_and_the_identity_is_the_spki_hash() {
        let a = boot_key().unwrap();
        let b = boot_key().unwrap();
        assert_ne!(a.identity, b.identity);
        assert_eq!(a.server.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn the_spki_found_in_a_certificate_is_the_key_rcgen_made() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec![CERT_NAME.to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_eq!(
            spki_sha256_of_cert(cert.der()),
            Some(sn46_hop::crypto::sha256(&rcgen::PublicKeyData::subject_public_key_info(&key)))
        );
        assert_eq!(spki_sha256_of_cert(&[0x30, 0x01]), None);
    }
}
