//! A key chosen for an attempt, held until the call ends. The pool counted it in flight when it
//! chose it, so every way out must give it back: [`Reservation::finish`] when the call ends, and
//! `Drop` when the attempt's future is dropped half way (a router resetting its stream while the
//! provider has not answered yet). Dropped unfinished, the key is released as failed, the attempt
//! is remembered as `router_gone`, so a recovering router still finds it (Codex pass 1), and logged
//! as cancelled before the provider answered (issue 07).
//!
//! It also judges whether the provider queued the call (congestion, sn46-groups): a first token
//! later than the model's bound for the router's prompt bound after the call was sent, or none by
//! then when the call ends however it ends (a router that gave up waiting included), cuts the
//! key's group once. The pump re-judges a whole answer with the provider's own usage.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sn46_groups::{KeyId, Outcome};
use sn46_hop::format::CompletionStatus;
use sn46_types::ids::{Model, Provider};

use crate::app::App;
use crate::chat::done;
use crate::clock;
use crate::pump::Attempt;
use crate::upload::Claimed;
use crate::upstream::{ModelUpstream, Upstream, group_id};

/// Added to the model's first-token bound before a call counts as late; a quarter of a group's
/// recent calls late cuts it (`sn46_groups::SLOW_CUT_AT`). At 3 s a cold long prompt on a
/// provider without the conversation cached counted, so the keys of providers that queue such
/// prompts shrank to a few calls and never grew back (the production test of 7 Dec: 4 to 9 per
/// miner, against 20 to 51 before the cut existed). Concurrency comes first: only a call 30 s
/// late is late (ADR 0029).
pub const SLOW_GRACE: Duration = Duration::from_secs(27);

#[derive(Debug)]
pub struct Reservation {
    app: Arc<App>,
    provider: Provider,
    model: Model,
    id: KeyId,
    /// The group's generation when the key was chosen.
    sent: u32,
    attempt: Attempt,
    /// Since the attempt started: when the provider was called, and its first token.
    dispatched: Option<Duration>,
    first_token: OnceLock<Duration>,
    /// Whether this call already reported its provider slow.
    slowed: AtomicBool,
    /// The call's sample number, once counted on time at its first token (`Pool::on_time`).
    counted: OnceLock<u64>,
    open: bool,
}

impl Reservation {
    pub fn new(
        app: Arc<App>,
        (provider, model): (Provider, Model),
        (id, sent): (KeyId, u32),
        attempt: Attempt,
    ) -> Self {
        let (first_token, slowed) = (OnceLock::new(), AtomicBool::new(false));
        let dispatched = None;
        Self {
            app,
            provider,
            model,
            id,
            sent,
            attempt,
            dispatched,
            first_token,
            slowed,
            counted: OnceLock::new(),
            open: true,
        }
    }

    pub const fn id(&self) -> KeyId {
        self.id
    }

    /// The group's generation when the key was chosen, for the call's [`Outcome`].
    pub const fn sent(&self) -> u32 {
        self.sent
    }

    /// The provider is being called now: the first-token clock starts, after the upload.
    pub fn dispatched(&mut self) {
        self.dispatched = Some(self.attempt.started.elapsed());
    }

    /// The first token arrived `at` (since the attempt started): slow past the model's bound for
    /// the router's prompt bound, which never undercounts the prompt.
    pub fn first_token(&self, at: Duration) {
        let _ = self.first_token.set(at);
        let bound = self.attempt.envelope.billing.prompt_bound;
        if self.waited(at) > self.slow_after(u64::from(bound)) {
            self.slow();
        } else if let Some((_, mu)) = self.upstream() {
            // Counted now, as a late one would be: a long answer still streaming is on time.
            let sample = mu.pool().on_time(self.id);
            let _ = self.counted.set(sample);
        }
    }

    /// From the provider call to the first token, the provider's own usage known: slow past the
    /// bound for the prompt tokens it had to read, the cached ones not counted.
    pub fn judge(&self, uncached_tokens: u64) {
        if let Some(&at) = self.first_token.get()
            && self.waited(at) > self.slow_after(uncached_tokens)
        {
            self.slow();
        }
    }

    /// Whether the call was judged slow.
    pub fn was_slow(&self) -> bool {
        self.slowed.load(Ordering::Relaxed)
    }

    fn waited(&self, at: Duration) -> Duration {
        at.saturating_sub(self.dispatched.unwrap_or(at))
    }

    fn slow_after(&self, prompt_tokens: u64) -> Duration {
        Duration::from_millis(self.model.slow_first_token_ms(prompt_tokens))
            .saturating_add(SLOW_GRACE)
    }

    /// Before the first token (`now` since the attempt started): how long until the call is late
    /// on the router's prompt bound. Judges it slow once it is, and then, as after a first token or
    /// a call never sent, says `None`: the pump reads on without a second deadline.
    pub fn slow_wait(&self, now: Duration) -> Option<Duration> {
        if self.was_slow() || self.first_token.get().is_some() || self.dispatched.is_none() {
            return None;
        }
        let bound = self.slow_after(u64::from(self.attempt.envelope.billing.prompt_bound));
        let left = bound.checked_sub(self.waited(now)).filter(|left| !left.is_zero());
        if left.is_none() {
            self.slow();
        }
        left
    }

    /// No first token yet, though the provider was called longer ago than the bound allows.
    fn judge_waiting(&self) {
        let now = self.attempt.started.elapsed();
        let bound = u64::from(self.attempt.envelope.billing.prompt_bound);
        if self.dispatched.is_some()
            && self.first_token.get().is_none()
            && self.waited(now) > self.slow_after(bound)
        {
            self.slow();
        }
    }

    /// Cuts the key's group once for this call (sn46-groups drops a stale or too-early cut).
    fn slow(&self) {
        if self.slowed.swap(true, Ordering::Relaxed) {
            return;
        }
        let Some((up, mu)) = self.upstream() else { return };
        let now = clock::now_ms();
        // Counted on time at its first token: that count becomes the late one.
        let learned = if let Some(&sample) = self.counted.get() {
            mu.pool().late_after_all(self.id, sample, self.sent, now)
        } else {
            mu.pool().slow(self.id, self.sent, now)
        };
        crate::chat::log_learned(&self.app, (up, mu), learned);
    }

    pub fn app(&self) -> &Arc<App> {
        &self.app
    }

    /// The upstream the key belongs to, and the model it was chosen for.
    pub fn upstream(&self) -> Option<(&Upstream, &ModelUpstream)> {
        self.app.reserved(self.provider, self.model)
    }

    /// The call ended: the pool learns from `outcome`. Remembering the attempt is the caller's.
    pub fn finish(mut self, outcome: Outcome) {
        self.judge_waiting();
        self.open = false;
        if let Some(served) = self.app.reserved(self.provider, self.model) {
            done(&self.app, served, self.id, outcome);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        self.judge_waiting();
        self.open = false;
        let attempt = self.attempt;
        let ids = Claimed::from_envelope(&attempt.envelope);
        self.app.log(&ids.cancelled("provider", attempt.body_bytes, attempt.started.elapsed()));
        let Some(served) = self.app.reserved(self.provider, self.model) else { return };
        done(&self.app, served, self.id, Outcome::Failed);
        let served = sn46_recall::Served {
            provider: self.provider,
            group: group_id(self.provider, self.id),
            usage: None,
            own_output: 0,
            raw_model: None,
            status: CompletionStatus::RouterGone,
            timings: sn46_log::trace::ProxyTimings::default(),
        };
        self.app.remember(sn46_recall::entry(&attempt.envelope, served, clock::now_ms()));
    }
}
