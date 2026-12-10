//! `sn46-proxy`: the miner's proxy in the enclave (P4). It attests with a key made at boot and the
//! miner's hotkey bound into the quote, accepts only envelopes our routers signed under a valid
//! delegation chain, calls the compiled-in providers with the miner's keys, and streams the cleaned
//! answer back on the hop (P0 §1-§3).
//!
//! - [`config`]: keys and hotkey from the environment, nothing else.
//! - [`tls`]: the boot key and the TLS 1.3 server around it.
//! - [`dstack`]: the guest agent (quotes, the measured compose).
//! - [`app`]: what one boot holds; [`server`]: the HTTP/2 listener and the routes.
#![forbid(unsafe_code)]

pub mod admit;
pub mod app;
pub mod attempt;
pub mod balance;
pub mod budget;
pub mod channel;
pub mod chat;
pub mod clock;
pub mod config;
#[cfg(feature = "dev")]
pub mod devclient;
pub mod dstack;
pub mod egress;
pub mod ending;
pub mod judge;
pub mod memory;
pub mod model;
pub mod probe;
pub mod pump;
pub mod reservation;
pub mod server;
pub mod tls;
pub mod trust;
pub mod upload;
pub mod upstream;

use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;

/// Every response body the proxy sends.
pub type Body = BoxBody<Bytes, Infallible>;

/// A whole body.
pub fn full(bytes: impl Into<Bytes>) -> Body {
    http_body_util::Full::new(bytes.into()).boxed()
}

/// The image version `/v1/state` reports: the crate version, `-dev` for the dev image.
pub const IMAGE_VERSION: &str = if cfg!(feature = "dev") {
    concat!(env!("CARGO_PKG_VERSION"), "-dev")
} else {
    env!("CARGO_PKG_VERSION")
};
