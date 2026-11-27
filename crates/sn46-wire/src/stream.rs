//! One answer in flight: the splitter, the classifier and the cleaner in one pass per event, and
//! the per-stream totals that settle a request.
//!
//! [`Tap`] is the router's side: it reads the events of bytes it forwards untouched.
//! [`ProxyStream`] is the proxy's side: it reads the provider's own bytes and hands on cleaned,
//! whole events. Both keep fixed-size state and allocate nothing per event (experiment M2, M3).

use bytes::Bytes;
use sn46_types::units::Tokens;
use sn46_types::upstream::UpstreamReport;

use crate::classify::{self, Signal, UsageError, UsageSeen, Verdict};
use crate::clean::{Cleaner, Dropped, Emitted};
use crate::sse::{Event, Origin, SplitError, Splitter};

/// Whether the provider named the model it was asked for, in the first event that named one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModelSeen {
    /// No event carried a `model` string.
    #[default]
    Unnamed,
    Expected,
    Other,
}

/// What a stream added up to. Fixed size, `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    /// Blocks with data.
    pub events: u64,
    /// Events that carried a token.
    pub tokens: u64,
    /// Events whose data was neither `[DONE]` nor a chat chunk.
    pub unreadable: u64,
    /// Provider error events.
    pub errors: u64,
    /// A non-null `finish_reason` or `usage` was seen (v1's terminal signal).
    pub terminal: bool,
    /// A non-null `finish_reason` was seen: the generation itself ended.
    pub finished: bool,
    /// `[DONE]` was seen.
    pub done: bool,
    /// An event came after `[DONE]`: the provider kept talking past its own end marker.
    pub after_done: bool,
    pub visible_chars: u64,
    pub reasoning_chars: u64,
    pub tool_calls_bytes: u64,
    /// The LAST usage object of the stream. An earlier valid one does not survive a later broken
    /// one: the last word is what the provider bills by.
    pub usage: Option<Result<Tokens, UsageError>>,
    pub model: ModelSeen,
}

impl Totals {
    /// Adds one event's verdict. `expected_model` is the provider's own name for the model asked
    /// for.
    pub fn note(&mut self, verdict: &Verdict<'_>, expected_model: &str) {
        debug_assert!(!expected_model.is_empty());
        self.events = self.events.saturating_add(1);
        self.after_done |= self.done;
        match verdict.signal {
            Signal::Token => self.tokens = self.tokens.saturating_add(1),
            Signal::TokenTerminal => {
                self.tokens = self.tokens.saturating_add(1);
                self.terminal = true;
            }
            Signal::Terminal => self.terminal = true,
            Signal::Error => self.errors = self.errors.saturating_add(1),
            Signal::Done => self.done = true,
            Signal::Other => {}
        }
        self.finished |= verdict.finished;
        self.unreadable = self.unreadable.saturating_add(u64::from(verdict.unreadable));
        self.visible_chars = self.visible_chars.saturating_add(u64::from(verdict.visible_chars));
        self.reasoning_chars =
            self.reasoning_chars.saturating_add(u64::from(verdict.reasoning_chars));
        self.tool_calls_bytes =
            self.tool_calls_bytes.saturating_add(u64::from(verdict.tool_calls_bytes));
        if let UsageSeen::Object(counts) = verdict.usage {
            self.usage = Some(counts);
        }
        if let (ModelSeen::Unnamed, Some(model)) = (self.model, verdict.model) {
            self.model =
                if model.is(expected_model) { ModelSeen::Expected } else { ModelSeen::Other };
        }
        debug_assert!(self.tokens <= self.events);
        debug_assert!(self.errors <= self.events);
    }

    /// The stream reached its normal end and nothing in it was an error. A usage object alone is
    /// not an end: a provider that reports usage with every chunk would make a stream cut after
    /// its first token "complete".
    pub fn complete(&self) -> bool {
        (self.done || self.finished) && self.errors == 0
    }

    /// The report the router settles by, and the reason when the provider's usage could not be
    /// used (`UpstreamReport` has no place for it).
    pub fn report(&self) -> (UpstreamReport, Option<UsageError>) {
        let (usage, flaw) = match self.usage {
            Some(Ok(tokens)) => (Some(tokens), None),
            Some(Err(flaw)) => (None, Some(flaw)),
            None => (None, None),
        };
        let report = UpstreamReport {
            model_matches: self.model == ModelSeen::Expected,
            usage,
            complete: self.complete(),
        };
        debug_assert!(report.usage.is_none() || flaw.is_none());
        (report, flaw)
    }
}

/// The router's reader: classifies the events of bytes that are forwarded as they are.
#[derive(Debug)]
pub struct Tap {
    splitter: Splitter,
    expected_model: &'static str,
    totals: Totals,
}

impl Tap {
    pub fn new(expected_model: &'static str, event_bytes_max: usize) -> Self {
        debug_assert!(!expected_model.is_empty());
        Self { splitter: Splitter::new(event_bytes_max), expected_model, totals: Totals::default() }
    }

    pub fn totals(&self) -> &Totals {
        &self.totals
    }

    /// Ready for the next stream; buffers keep their capacity.
    pub fn reset(&mut self) {
        self.splitter.reset();
        self.totals = Totals::default();
    }

    /// Reads a chunk. `on_event` gets the verdict of every event with data that the chunk
    /// completes. The chunk itself is what gets forwarded.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        mut on_event: impl FnMut(&Verdict<'_>),
    ) -> Result<(), SplitError> {
        let Self { splitter, expected_model, totals } = self;
        splitter.feed(chunk, |event| {
            if let Some(data) = event.data {
                let verdict = classify::classify(data);
                totals.note(&verdict, expected_model);
                on_event(&verdict);
            }
        })
    }

    /// The stream ended cleanly. A tail without its blank line is read like any event.
    pub fn finish(&mut self, mut on_event: impl FnMut(&Verdict<'_>)) -> Result<(), SplitError> {
        let Self { splitter, expected_model, totals } = self;
        splitter.finish(|event| {
            if let Some(data) = event.data {
                let verdict = classify::classify(data);
                totals.note(&verdict, expected_model);
                on_event(&verdict);
            }
        })
    }
}

/// What the proxy keeps per stream besides the splitter.
#[derive(Debug)]
struct Cleaning {
    cleaner: Cleaner,
    expected_model: &'static str,
    totals: Totals,
    /// Blocks not forwarded, by reason: no data, unreadable, error withheld.
    dropped: [u64; 3],
}

const fn dropped_slot(reason: Dropped) -> usize {
    match reason {
        Dropped::NoData => 0,
        Dropped::Unreadable => 1,
        Dropped::ErrorWithheld => 2,
    }
}

impl Cleaning {
    /// Cleans one block into `out` and adds it to the totals.
    fn handle(&mut self, event: &Event<'_>, out: &mut Vec<u8>) {
        let before = out.len();
        let (verdict, emitted) = self.cleaner.event(event, out);
        if event.data.is_some() {
            self.totals.note(&verdict, self.expected_model);
        }
        if let Emitted::Dropped(reason) = emitted {
            debug_assert_eq!(out.len(), before, "a dropped block leaves no bytes");
            if let Some(count) = self.dropped.get_mut(dropped_slot(reason)) {
                *count = count.saturating_add(1);
            }
        }
        debug_assert!(out.len() >= before);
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
        let cleaning =
            Cleaning { cleaner, expected_model, totals: Totals::default(), dropped: [0; 3] };
        Self { splitter: Splitter::new(event_bytes_max), cleaning }
    }

    pub fn totals(&self) -> &Totals {
        &self.cleaning.totals
    }

    /// Blocks not forwarded for `reason`.
    pub fn dropped(&self, reason: Dropped) -> u64 {
        self.cleaning.dropped.get(dropped_slot(reason)).copied().unwrap_or(0)
    }

    pub fn cleaner_mut(&mut self) -> &mut Cleaner {
        &mut self.cleaning.cleaner
    }

    /// Ready for the next stream; buffers keep their capacity.
    pub fn reset(&mut self) {
        self.splitter.reset();
        self.cleaning.totals = Totals::default();
        self.cleaning.dropped = [0; 3];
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

/// The bytes of `event` as a `Bytes`: a slice of `chunk` (no copy) when the event lies in it.
/// `chunk` must be the chunk that was fed when the event was handed over.
pub fn event_bytes(event: &Event<'_>, chunk: &Bytes) -> Bytes {
    match event.origin {
        Origin::Chunk { at } => {
            let end = at.saturating_add(event.raw.len());
            debug_assert!(end <= chunk.len());
            debug_assert_eq!(chunk.get(at..end), Some(event.raw));
            if end <= chunk.len() {
                chunk.slice(at..end)
            } else {
                Bytes::copy_from_slice(event.raw)
            }
        }
        Origin::Carried => Bytes::copy_from_slice(event.raw),
    }
}
