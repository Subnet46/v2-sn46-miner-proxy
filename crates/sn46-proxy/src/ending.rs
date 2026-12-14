//! How an attempt holding a key ended, and everything that follows from it: what the key's pool
//! learns, how the completion memory keeps the attempt, which counter it adds to, and whether the
//! router cancelled it. One table for every way out, so no exit decides these on its own.
//!
//! Every attempt that reached a provider is remembered (`sn46-recall`): `complete` for a whole
//! answer the router received, `router_gone` when the router went before it had the whole answer
//! (a recovering router pays for it), `failed` otherwise (nothing to pay). A provider's refusal
//! stays a refusal even when the router went while its error text was read.

use sn46_groups::Outcome;
use sn46_hop::format::CompletionStatus;
use sn46_hop::head::Meaning;

/// Where an attempt was when the router went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Waiting for its share of the body budget.
    Budget,
    /// Its body arriving.
    Upload,
    /// The provider called, nothing answered yet.
    Provider,
    /// The answer streaming.
    Answer,
}

impl Stage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Budget => "budget",
            Self::Upload => "upload",
            Self::Provider => "provider",
            Self::Answer => "answer",
        }
    }
}

/// A provider's error status before any answer byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    /// Its `Retry-After`, for a 429.
    pub retry_after_ms: Option<u64>,
}

impl Refusal {
    /// What the key's pool learns: busy for a while, a key the provider refuses (an unpaid
    /// account's too), or nothing.
    pub const fn outcome(self, sent: u32) -> Outcome {
        match Meaning::of(self.status) {
            Meaning::Busy => Outcome::Refused { retry_after_ms: self.retry_after_ms, sent },
            Meaning::KeyRefused | Meaning::Unpaid => Outcome::Dead,
            Meaning::Request(_) | Meaning::Timeout | Meaning::Unreachable | Meaning::Failed => {
                Outcome::Failed
            }
        }
    }

    /// What the log says of it.
    pub const fn said(self) -> Said {
        match Meaning::of(self.status) {
            Meaning::Busy => Said::Nothing,
            Meaning::KeyRefused => Said::KeyRefused { unpaid: false },
            Meaning::Unpaid => Said::KeyRefused { unpaid: true },
            Meaning::Request(_) | Meaning::Timeout | Meaning::Unreachable | Meaning::Failed => {
                Said::ProviderError
            }
        }
    }
}

/// What the log says of a provider's refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// Nothing: a busy account is the pool's to learn, not an error.
    Nothing,
    /// The provider refuses the key; `unpaid` when its account has nothing left (ADR 0027).
    KeyRefused { unpaid: bool },
    /// The provider failed the call.
    ProviderError,
}

/// Where an answer's bytes went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hop {
    /// The router took all of it, the meta line included.
    Delivered,
    /// The router dropped the answer's body: it reset the stream or its connection went.
    Closed,
    /// The router kept the body but stopped reading (a send past its deadline): not a cancel.
    Stalled,
    /// The answer had already failed when the router dropped its body, before the meta line that
    /// said so: the failure stays the provider's, the cancel is the router's.
    Abandoned,
}

/// How an attempt holding a key ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The key could not be read: the provider was not called.
    NotCalled,
    /// No answer: the provider could not be reached, or sent no headers in time.
    Unreachable { timed_out: bool },
    /// The provider refused the call with an error status.
    Refused(Refusal),
    /// The provider answered; `whole` is a whole generation (the shared test, a clean close, not
    /// ended by `finish_reason: "error"`, or cut whole at the customer's limit).
    Answered { whole: bool, hop: Hop },
    /// The provider answered and the proxy could not relay it; `cancelled` when the router then
    /// dropped the answer before the line that said so.
    Unrelayable { cancelled: bool },
    /// The attempt's task was dropped at `stage` (the router reset its stream, or the proxy is
    /// stopping), after the provider's refusal if one had come.
    Dropped { stage: Stage, refused: Option<Refusal> },
}

/// Which counter of `/v1/state` an ending adds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    /// A whole answer.
    Served,
    /// The provider failed the call: unreachable, refused, or an answer that broke.
    ProviderError,
}

/// Everything that follows from an ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closing {
    pub outcome: Outcome,
    /// How the completion memory keeps the attempt; `None` when the provider was not called.
    pub remembered: Option<CompletionStatus>,
    pub count: Option<Count>,
    /// The router cancelled the attempt at this stage.
    pub cancelled: Option<Stage>,
}

/// What follows from `ending` for a call sent at the group's generation `sent`, judged late or
/// not (`slow`, [`crate::judge`]). Only a whole generation teaches the pool a success (or, late,
/// congestion); cut, errored or abandoned answers teach nothing (Codex pass 2).
pub const fn closing(ending: Ending, sent: u32, slow: bool) -> Closing {
    use CompletionStatus::{Complete, Failed, RouterGone};
    let (outcome, remembered, count, cancelled) = match ending {
        Ending::NotCalled => (Outcome::Failed, None, None, None),
        Ending::Unreachable { .. } => {
            (Outcome::Failed, Some(Failed), Some(Count::ProviderError), None)
        }
        Ending::Refused(refusal) => {
            (refusal.outcome(sent), Some(Failed), Some(Count::ProviderError), None)
        }
        Ending::Answered { whole, hop } => {
            let outcome = match (whole, slow) {
                (true, false) => Outcome::Success,
                (true, true) => Outcome::Slow { sent },
                (false, _) => Outcome::Failed,
            };
            let (remembered, count) = match (hop, whole) {
                (Hop::Delivered, true) => (Complete, Some(Count::Served)),
                (Hop::Delivered | Hop::Abandoned, false) => (Failed, Some(Count::ProviderError)),
                (Hop::Closed | Hop::Stalled | Hop::Abandoned, true) => {
                    (RouterGone, Some(Count::Served))
                }
                (Hop::Closed | Hop::Stalled, false) => (RouterGone, None),
            };
            let cancelled = match hop {
                Hop::Closed | Hop::Abandoned => Some(Stage::Answer),
                Hop::Delivered | Hop::Stalled => None,
            };
            (outcome, Some(remembered), count, cancelled)
        }
        Ending::Unrelayable { cancelled } => {
            let cancelled = if cancelled { Some(Stage::Answer) } else { None };
            (Outcome::Failed, Some(Failed), None, cancelled)
        }
        Ending::Dropped { stage, refused: Some(refusal) } => {
            (refusal.outcome(sent), Some(Failed), Some(Count::ProviderError), Some(stage))
        }
        Ending::Dropped { stage, refused: None } => {
            (Outcome::Failed, Some(RouterGone), None, Some(stage))
        }
    };
    Closing { outcome, remembered, count, cancelled }
}

#[cfg(test)]
mod tests {
    use CompletionStatus::{Complete, Failed, RouterGone};

    use super::*;

    const SENT: u32 = 7;

    fn refusal(status: u16) -> Refusal {
        Refusal { status, retry_after_ms: Some(2_000) }
    }

    fn row(
        outcome: Outcome,
        remembered: Option<CompletionStatus>,
    ) -> (Outcome, Option<CompletionStatus>) {
        (outcome, remembered)
    }

    #[test]
    fn every_ending_has_one_outcome_one_memory_entry_and_one_count() {
        let busy = Outcome::Refused { retry_after_ms: Some(2_000), sent: SENT };
        let table: [(Ending, bool, Outcome, Option<CompletionStatus>, Option<Count>, Option<Stage>);
            18] = [
            (Ending::NotCalled, false, Outcome::Failed, None, None, None),
            (
                Ending::Unreachable { timed_out: true },
                false,
                Outcome::Failed,
                Some(Failed),
                Some(Count::ProviderError),
                None,
            ),
            (
                Ending::Refused(refusal(429)),
                false,
                busy,
                Some(Failed),
                Some(Count::ProviderError),
                None,
            ),
            (
                Ending::Refused(refusal(402)),
                false,
                Outcome::Dead,
                Some(Failed),
                Some(Count::ProviderError),
                None,
            ),
            (
                Ending::Refused(refusal(500)),
                false,
                Outcome::Failed,
                Some(Failed),
                Some(Count::ProviderError),
                None,
            ),
            (
                Ending::Answered { whole: true, hop: Hop::Delivered },
                false,
                Outcome::Success,
                Some(Complete),
                Some(Count::Served),
                None,
            ),
            (
                Ending::Answered { whole: true, hop: Hop::Delivered },
                true,
                Outcome::Slow { sent: SENT },
                Some(Complete),
                Some(Count::Served),
                None,
            ),
            (
                Ending::Answered { whole: false, hop: Hop::Delivered },
                true,
                Outcome::Failed,
                Some(Failed),
                Some(Count::ProviderError),
                None,
            ),
            (
                Ending::Answered { whole: true, hop: Hop::Stalled },
                false,
                Outcome::Success,
                Some(RouterGone),
                Some(Count::Served),
                None,
            ),
            (
                Ending::Answered { whole: true, hop: Hop::Closed },
                true,
                Outcome::Slow { sent: SENT },
                Some(RouterGone),
                Some(Count::Served),
                Some(Stage::Answer),
            ),
            (
                Ending::Answered { whole: false, hop: Hop::Closed },
                false,
                Outcome::Failed,
                Some(RouterGone),
                None,
                Some(Stage::Answer),
            ),
            (
                Ending::Answered { whole: false, hop: Hop::Stalled },
                false,
                Outcome::Failed,
                Some(RouterGone),
                None,
                None,
            ),
            (
                Ending::Answered { whole: false, hop: Hop::Abandoned },
                false,
                Outcome::Failed,
                Some(Failed),
                Some(Count::ProviderError),
                Some(Stage::Answer),
            ),
            (
                Ending::Unrelayable { cancelled: false },
                false,
                Outcome::Failed,
                Some(Failed),
                None,
                None,
            ),
            (
                Ending::Unrelayable { cancelled: true },
                false,
                Outcome::Failed,
                Some(Failed),
                None,
                Some(Stage::Answer),
            ),
            (
                Ending::Dropped { stage: Stage::Provider, refused: None },
                true,
                Outcome::Failed,
                Some(RouterGone),
                None,
                Some(Stage::Provider),
            ),
            (
                Ending::Dropped { stage: Stage::Provider, refused: Some(refusal(429)) },
                false,
                busy,
                Some(Failed),
                Some(Count::ProviderError),
                Some(Stage::Provider),
            ),
            (
                Ending::Dropped { stage: Stage::Answer, refused: None },
                false,
                Outcome::Failed,
                Some(RouterGone),
                None,
                Some(Stage::Answer),
            ),
        ];
        for (ending, slow, outcome, remembered, count, cancelled) in table {
            let got = closing(ending, SENT, slow);
            assert_eq!(row(got.outcome, got.remembered), row(outcome, remembered), "{ending:?}");
            assert_eq!((got.count, got.cancelled), (count, cancelled), "{ending:?}");
        }
    }

    #[test]
    fn a_refusal_the_router_left_during_is_never_paid_and_still_teaches_the_pool() {
        for status in [401, 402, 403, 429] {
            let dropped =
                Ending::Dropped { stage: Stage::Provider, refused: Some(refusal(status)) };
            let got = closing(dropped, SENT, false);
            assert_eq!(got.remembered, Some(Failed), "a recovering router settles no failed entry");
            assert_eq!(got.outcome, refusal(status).outcome(SENT));
        }
    }

    /// The status tables this module and the reservation held before `Meaning` (Part H).
    #[test]
    fn every_status_teaches_the_pool_and_is_logged_as_before_meaning() {
        for status in 0..=599 {
            let refusal = refusal(status);
            let outcome = match status {
                429 => Outcome::Refused { retry_after_ms: Some(2_000), sent: SENT },
                401..=403 => Outcome::Dead,
                _ => Outcome::Failed,
            };
            assert_eq!(refusal.outcome(SENT), outcome, "{status}");
            let said = match status {
                429 => Said::Nothing,
                401..=403 => Said::KeyRefused { unpaid: status == 402 },
                _ => Said::ProviderError,
            };
            assert_eq!(refusal.said(), said, "{status}");
        }
    }

    #[test]
    fn only_a_whole_generation_teaches_the_pool_a_success() {
        for hop in [Hop::Delivered, Hop::Closed, Hop::Stalled, Hop::Abandoned] {
            for slow in [false, true] {
                let got = closing(Ending::Answered { whole: false, hop }, SENT, slow);
                assert_eq!(got.outcome, Outcome::Failed, "{hop:?}");
            }
        }
    }
}
