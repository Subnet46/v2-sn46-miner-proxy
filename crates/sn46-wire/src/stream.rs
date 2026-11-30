//! The proxy's side of one answer in flight: the splitter, the classifier and the cleaner in one
//! pass per event. When the provider's output floor is above the customer's limit (Surplus gives
//! 16 tokens for any limit under 16, ADR 0005), [`ProxyStream::cut_at`] makes the stream end at
//! the customer's limit: after that many token events our own `length` event closes the answer,
//! and later tokens and finishes are dropped. An event usually carries one token; the provider's
//! usage still arrives and is still read, so billing knows what the provider made and what was
//! sent. [`ProxyStream`] reads the provider's own bytes and hands on cleaned, whole
//! events, keeping the same [`Totals`] as the router's `Tap` (`sn46-hop`). Fixed-size state, no
//! allocation per event (experiment M2, M3).

pub use sn46_hop::tap::Totals;

use crate::classify::{Signal, UsageSeen};
use crate::clean::{Cleaner, Dropped, Emitted};
use crate::sse::{Event, SplitError, Splitter};

/// What the proxy keeps per stream besides the splitter.
#[derive(Debug)]
struct Cleaning {
    cleaner: Cleaner,
    expected_model: &'static str,
    totals: Totals,
    /// Blocks not forwarded, by reason: no data, unreadable, error withheld, past the limit.
    dropped: [u64; 4],
    /// Answer events (content or tool calls the customer receives) before the answer is cut;
    /// `None`: no cut.
    cut_at: Option<u32>,
    /// Answer events forwarded: events whose content or tool calls reached the customer.
    token_events: u32,
    /// Our `length` event was sent, or the provider's own finish arrived within the limit.
    cut_done: bool,
}

const fn dropped_slot(reason: Dropped) -> usize {
    match reason {
        Dropped::NoData => 0,
        Dropped::Unreadable => 1,
        Dropped::ErrorWithheld => 2,
        Dropped::PastLimit => 3,
    }
}

impl Cleaning {
    /// Cleans one block into `out` and adds it to the totals.
    fn handle(&mut self, event: &Event<'_>, out: &mut Vec<u8>) {
        let before = out.len();
        let (verdict, mut emitted) = self.cleaner.event(event, out);
        if let (Some(data), Emitted::Forwarded) = (event.data, emitted) {
            self.cleaner.note_created(data);
        }
        if event.data.is_some() {
            self.totals.note(&verdict, self.expected_model);
        }
        let token = matches!(verdict.signal, Signal::Token | Signal::TokenTerminal);
        // What counts toward the cut is answer text the customer receives, not the provider's
        // raw tokens: reasoning the allow list strips is none (Codex gate pass 3).
        let answer = self.cleaner.retains_answer(&verdict);
        if emitted == Emitted::Forwarded && self.cut_at.is_some() {
            // Past the cut, refusal text goes like tokens: it is answer text too.
            if self.cut_done && (token || verdict.finished || verdict.refusal_chars > 0) {
                out.truncate(before);
                emitted = Emitted::Dropped(Dropped::PastLimit);
                // Its usage is not past the limit: the event goes out without its choices.
                if verdict.usage != UsageSeen::Absent {
                    if let Some(count) = self.dropped.get_mut(dropped_slot(Dropped::PastLimit)) {
                        *count = count.saturating_add(1);
                    }
                    let (_, usage_only) = self.cleaner.event_without_choices(event, out);
                    emitted = usage_only;
                }
            } else if answer {
                self.token_events = self.token_events.saturating_add(1);
                self.cut_done |= verdict.finished;
                if !self.cut_done && Some(self.token_events) >= self.cut_at {
                    self.cleaner.cut_event(out);
                    self.cut_done = true;
                }
            }
        } else if emitted == Emitted::Forwarded && answer {
            self.token_events = self.token_events.saturating_add(1);
        }
        if let Emitted::Dropped(reason) = emitted {
            debug_assert_eq!(out.len(), before, "a dropped block leaves no bytes");
            if let Some(count) = self.dropped.get_mut(dropped_slot(reason)) {
                *count = count.saturating_add(1);
            }
        }
        debug_assert!(out.len() >= before);
        debug_assert!(self.cut_at.is_none_or(|cut| self.token_events <= cut));
    }
}

/// The proxy's pipeline: provider bytes in, cleaned whole events out, totals kept.
#[derive(Debug)]
pub struct ProxyStream {
    splitter: Splitter,
    cleaning: Cleaning,
}

impl ProxyStream {
    pub fn new(cleaner: Cleaner, expected_model: &'static str, event_bytes_max: usize) -> Self {
        debug_assert!(!expected_model.is_empty());
        let cleaning = Cleaning {
            cleaner,
            expected_model,
            totals: Totals::default(),
            dropped: [0; 4],
            cut_at: None,
            token_events: 0,
            cut_done: false,
        };
        Self { splitter: Splitter::new(event_bytes_max), cleaning }
    }

    pub fn totals(&self) -> &Totals {
        &self.cleaning.totals
    }

    /// Blocks not forwarded for `reason`.
    pub fn dropped(&self, reason: Dropped) -> u64 {
        self.cleaning.dropped.get(dropped_slot(reason)).copied().unwrap_or(0)
    }

    pub fn cleaner(&self) -> &Cleaner {
        &self.cleaning.cleaner
    }

    pub fn cleaner_mut(&mut self) -> &mut Cleaner {
        &mut self.cleaning.cleaner
    }

    /// Cuts this answer after `limit` token events (the customer's output limit), when the
    /// provider's floor is above it (`sn46-providers`, `output_floor`). Set before the first byte.
    pub fn cut_at(&mut self, limit: u32) {
        debug_assert!(limit >= 1);
        debug_assert_eq!(self.cleaning.token_events, 0, "set before the answer starts");
        self.cleaning.cut_at = Some(limit.max(1));
    }

    /// Answer events forwarded to the customer so far (content or tool calls it received; stripped
    /// reasoning is none): what was sent, when the answer is cut.
    pub fn token_events(&self) -> u32 {
        self.cleaning.token_events
    }

    /// Ready for the next stream; buffers keep their capacity.
    pub fn reset(&mut self) {
        self.splitter.reset();
        // The last answer's id never reaches the next one (overnight review W4).
        self.cleaning.cleaner.clear_completion_id();
        self.cleaning.cleaner.clear_finish();
        self.cleaning.totals = Totals::default();
        self.cleaning.dropped = [0; 4];
        self.cleaning.cut_at = None;
        self.cleaning.token_events = 0;
        self.cleaning.cut_done = false;
    }

    /// The stream broke: the unfinished event is dropped, never sent as half an event.
    pub fn discard(&mut self) {
        self.splitter.discard();
    }

    /// Feeds provider bytes; appends the cleaned events they complete to `out`.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), SplitError> {
        let Self { splitter, cleaning } = self;
        splitter.feed(chunk, |event| cleaning.handle(&event, out))
    }

    /// The provider ended its stream cleanly: a tail without its blank line is completed and
    /// handled like any event.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), SplitError> {
        let Self { splitter, cleaning } = self;
        splitter.finish(|event| cleaning.handle(&event, out))
    }
}
