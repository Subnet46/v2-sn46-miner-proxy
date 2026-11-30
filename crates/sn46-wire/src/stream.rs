//! The proxy's side of one answer in flight: the splitter, the classifier and the cleaner in one
//! pass per event. [`ProxyStream`] reads the provider's own bytes and hands on cleaned, whole
//! events, keeping the same [`Totals`] as the router's `Tap` (`sn46-hop`). Fixed-size state, no
//! allocation per event (experiment M2, M3).

pub use sn46_hop::tap::Totals;

use crate::clean::{Cleaner, Dropped, Emitted};
use crate::sse::{Event, SplitError, Splitter};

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
        // The last answer's id never reaches the next one (overnight review W4).
        self.cleaning.cleaner.clear_completion_id();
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
