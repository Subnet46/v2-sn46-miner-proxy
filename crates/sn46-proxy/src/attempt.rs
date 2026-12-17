//! An accepted attempt: its envelope, the model it asks for, and when its steps happened.

use std::time::{Duration, Instant};

use sn46_types::attest::Envelope;
use sn46_types::ids::Model;

/// An accepted attempt and when its steps happened.
#[derive(Debug, Clone, Copy)]
pub struct Attempt {
    pub envelope: Envelope,
    /// The model asked for (ADR 0028).
    pub model: Model,
    pub started: Instant,
    /// From arrival to the envelope's acceptance.
    pub verified: Duration,
    /// The body's length as it arrived, before the rewrite.
    pub body_bytes: u64,
    /// The conversation's key, when the router sent one (ADR 0031).
    pub conversation: Option<u64>,
}

/// `wait` plus the time `model`'s slowest provider takes to read the attempt's prompt, on the
/// router's bound (ADR 0028): the provider's headers and first token may wait for it.
pub fn with_prefill(wait: Duration, model: Model, attempt: &Attempt) -> Duration {
    let prefill = model.prefill_ms(u64::from(attempt.envelope.billing.prompt_bound));
    wait.saturating_add(Duration::from_millis(prefill))
}
