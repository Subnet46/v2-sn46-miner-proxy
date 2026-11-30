//! DRAFT for review: the bytes on the hot path of SN46 v2.
//!
//! Pure pieces, no I/O, no allocation per event (experiment M). The SSE splitter and the event
//! classifier live in `sn46-hop`, because the router reads the same events (ADR 0013); they are
//! re-exported here as [`sse`] and [`classify`].
//!
//! - [`rewrite`]: the single rewrite of a request body for a provider, as a byte-range splice of
//!   the top-level object.
//! - [`clean`]: the response cleaner, as byte-range edits found by the same strict pass.
//!
//! [`stream`] puts the splitter, the classifier and the cleaner together for the proxy
//! ([`stream::ProxyStream`]); [`document`] builds one `chat.completion` from what it forwarded,
//! for a customer who asked without streaming (C9).
//!
//! Every corner case found while building this, the rule chosen for it and the test that pins it
//! are in `campaigns/v2-prototype-20261126/corner-cases-wire.md`.
#![forbid(unsafe_code)]

pub mod clean;
pub mod document;
pub mod rewrite;
pub mod stream;

pub use sn46_hop::{classify, sse};
