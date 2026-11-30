//! Pure: the proxy's memory of the attempts it finished (P0 §3, O1), so a router that crashed
//! before its settlement reached disk can ask for them and write them itself (C9).
//!
//! A ring of fixed size, in the order attempts finished. Each entry gets a sequence number, which
//! is the cursor of [`Recall::page`]. A full ring evicts its oldest entry and counts it; an entry
//! older than [`KEEP_MS`] is no longer answered. Everything is lost on a restart (accepted).
//!
//! An entry is built from the envelope the proxy accepted ([`entry`]), so it carries the billing
//! fields, the prompt bound and the output limit that bound what a lost attempt is paid (S3), and
//! is answered only to the router instance the envelope named.
#![forbid(unsafe_code)]

use sn46_hop::format::{
    COMPLETIONS_PAGE_MAX, Completion, CompletionStatus, CompletionsPage, HopUsage,
};
use sn46_log::trace::ProxyTimings;
use sn46_types::attest::Envelope;
use sn46_types::ids::{Provider, RouterInstance};

/// How long an attempt is remembered: a router asks for 20 minutes after its crash.
pub const KEEP_MS: u64 = 20 * 60 * 1_000;
/// The largest ring a proxy may keep.
pub const CAPACITY_MAX: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecallError {
    #[error("a ring of no entries, or above CAPACITY_MAX")]
    Capacity,
}

/// What the proxy knows of an attempt when it ends, besides the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    pub provider: Provider,
    pub group: u16,
    /// The provider's usage, or what came of it before the hop was lost; `None` when none came.
    pub usage: Option<HopUsage>,
    /// Output tokens the proxy itself streamed.
    pub own_output: u64,
    pub raw_model: Option<String>,
    pub status: CompletionStatus,
    pub timings: ProxyTimings,
}

/// The entry for an attempt the proxy accepted under `envelope`.
pub fn entry(envelope: &Envelope, served: Served, finished_at_ms: u64) -> Completion {
    debug_assert!(envelope.billing.prompt_bound >= 1);
    debug_assert!(envelope.limit_tokens >= 1);
    Completion {
        request: envelope.request,
        attempt: envelope.attempt,
        billing: envelope.billing,
        payee: envelope.payee,
        slot: envelope.slot,
        limit_tokens: envelope.limit_tokens,
        provider: served.provider,
        group: served.group,
        usage: served.usage,
        own_output: served.own_output,
        raw_model: served.raw_model,
        status: served.status,
        timings: served.timings,
        finished_at_ms,
    }
}

/// The ring.
#[derive(Debug)]
pub struct Recall {
    slots: Vec<Option<Completion>>,
    /// The sequence number the next entry gets; the entry with number `n` sits at `n % len`.
    next: u64,
    evicted: u64,
    /// Slots in use: counted, never scanned (a scan per record is a million slots at the most).
    held: usize,
}

impl Recall {
    pub fn new(capacity: usize) -> Result<Self, RecallError> {
        if capacity == 0 || capacity > CAPACITY_MAX {
            return Err(RecallError::Capacity);
        }
        Ok(Self { slots: vec![None; capacity], next: 0, evicted: 0, held: 0 })
    }

    fn capacity(&self) -> u64 {
        u64::try_from(self.slots.len()).unwrap_or(u64::MAX)
    }

    fn slot(&self, seq: u64) -> usize {
        usize::try_from(seq.checked_rem(self.capacity()).unwrap_or(0)).unwrap_or(0)
    }

    /// The oldest sequence number still held.
    fn oldest(&self) -> u64 {
        self.next.saturating_sub(self.capacity())
    }

    /// Entries pushed out by newer ones before they aged out.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Entries held, aged out or not.
    pub fn len(&self) -> usize {
        self.held
    }

    pub fn is_empty(&self) -> bool {
        self.next == 0
    }

    /// Remembers a finished attempt; returns its sequence number.
    pub fn record(&mut self, completion: Completion) -> u64 {
        let seq = self.next;
        let at = self.slot(seq);
        if let Some(slot) = self.slots.get_mut(at) {
            if slot.is_some() {
                self.evicted = self.evicted.saturating_add(1);
            } else {
                self.held = self.held.saturating_add(1);
            }
            *slot = Some(completion);
        }
        self.next = self.next.saturating_add(1);
        debug_assert!(self.held <= self.slots.len());
        debug_assert_eq!(u64::try_from(self.held).ok(), Some(self.next.min(self.capacity())));
        seq
    }

    fn answerable(entry: &Completion, router: RouterInstance, since_ms: u64, now_ms: u64) -> bool {
        entry.billing.router == router
            && entry.finished_at_ms >= since_ms
            && now_ms.saturating_sub(entry.finished_at_ms) <= KEEP_MS
    }

    /// The entries for `router` that finished at or after `since_ms`, after the cursor `after`,
    /// oldest first, at most [`COMPLETIONS_PAGE_MAX`]. `next` is set while more remain. Another
    /// router's entries are never in it (the query's signature and delegation are the acceptor's).
    pub fn page(
        &self,
        router: RouterInstance,
        since_ms: u64,
        after: Option<u64>,
        now_ms: u64,
    ) -> CompletionsPage {
        let start = after.map_or(0, |after| after.saturating_add(1)).max(self.oldest());
        let mut entries = Vec::new();
        let mut last = None;
        let mut more = false;
        // Bounded by the ring: at most its capacity is walked.
        for seq in start..self.next {
            let Some(Some(entry)) = self.slots.get(self.slot(seq)) else { continue };
            if !Self::answerable(entry, router, since_ms, now_ms) {
                continue;
            }
            if entries.len() == COMPLETIONS_PAGE_MAX {
                more = true;
                break;
            }
            entries.push(entry.clone());
            last = Some(seq);
        }
        debug_assert!(entries.len() <= COMPLETIONS_PAGE_MAX);
        CompletionsPage { entries, next: if more { last } else { None } }
    }
}
