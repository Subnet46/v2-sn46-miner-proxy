//! Whether an attempt may reach a provider: the envelope and its signature from the two headers,
//! the chain this connection presented, the body's hash, then the acceptor (P0 §1). Every check
//! runs on the whole body and before any provider call. A refusal is a typed body (P0 §2).

use hyper::HeaderMap;
use sn46_hop::accept::{AcceptorShards, Arrival, Refusal};
use sn46_hop::crypto::{Ed25519, sha256};
use sn46_hop::format::Refused;
use sn46_hop::http::{ENVELOPE_HEADER, SIGNATURE_HEADER, unhex};
use sn46_types::attest::{ENVELOPE_LEN, Envelope, EnvelopeError};
use sn46_types::ids::UnixSecs;
use sn46_types::trust::SignedDelegation;

/// The chain a connection presented.
pub type Presented = (SignedDelegation, SignedDelegation);

/// The envelope the attempt carries, checked; or the refusal to send.
pub fn admit(
    shards: &AcceptorShards,
    chain: Option<&Presented>,
    headers: &HeaderMap,
    body: &[u8],
    now: UnixSecs,
) -> Result<Envelope, Refusal> {
    let bytes: [u8; ENVELOPE_LEN] = header(headers, ENVELOPE_HEADER).ok_or(Refusal::Malformed)?;
    let signature: [u8; 64] = header(headers, SIGNATURE_HEADER).ok_or(Refusal::Signature)?;
    let Some((issuer, instance)) = chain else {
        return Err(Refusal::Delegation(sn46_types::trust::DelegationError::Signature));
    };
    let body_sha256 = sha256(body);
    let arrival = Arrival {
        bytes: &bytes,
        signature: &signature,
        body_sha256: &body_sha256,
        issuer,
        instance,
    };
    let envelope = shards.accept_arrival(arrival, now, &Ed25519)?;
    debug_assert_eq!(envelope.body_sha256, body_sha256);
    Ok(envelope)
}

/// The fixed-size value of a hex header.
pub fn header<const N: usize>(headers: &HeaderMap, name: &str) -> Option<[u8; N]> {
    unhex::<N>(headers.get(name)?.as_bytes())
}

/// The refusal body for an envelope that did not pass.
pub fn refused(refusal: Refusal) -> Refused {
    let error: EnvelopeError = refusal.as_envelope_error();
    Refused::Envelope { error: error.into() }
}

/// A short, fixed word for the log: never anything from the request.
pub const fn why(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::Malformed => "malformed",
        Refusal::Delegation(_) => "delegation",
        Refusal::Signature => "signature",
        Refusal::Destination => "destination",
        Refusal::Payee => "payee",
        Refusal::Router => "router",
        Refusal::Expired => "expired",
        Refusal::TooFarAhead => "too_far_ahead",
        Refusal::Body => "body",
        Refusal::Replay => "replay",
        Refusal::CacheFull(_) => "cache_full",
    }
}
