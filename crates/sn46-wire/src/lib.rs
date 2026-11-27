//! DRAFT for review: the bytes on the hot path of SN46 v2.
//!
//! Four pure pieces, no I/O, no allocation per event (experiment M):
//!
//! - [`sse`]: an incremental server-sent-events splitter. Bytes in, in any chunking; whole events
//!   out, borrowed from the chunk when they lie in it.
//! - [`classify`]: what one event means (token, terminal, error, done), its usage counts as
//!   [`sn46_types::units::Tokens`], the provider's model id and the text lengths, in one strict
//!   pass.
//! - [`rewrite`]: the single rewrite of a request body for a provider, as a byte-range splice of
//!   the top-level object.
//! - [`clean`]: the response cleaner, as byte-range edits found by the same strict pass.
//!
//! [`stream`] puts the first, second and fourth together for the router ([`stream::Tap`]) and
//! the proxy ([`stream::ProxyStream`]).
//!
//! Every corner case found while building this, the rule chosen for it and the test that pins it
//! are in `campaigns/v2-prototype-20261126/corner-cases-wire.md`.
#![forbid(unsafe_code)]

pub mod classify;
pub mod clean;
mod json;
pub mod rewrite;
pub mod sse;
pub mod stream;
