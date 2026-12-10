//! A key chosen for an attempt, held until the call ends. The pool counted it in flight when it
//! chose it, so every way out must give it back: [`Reservation::finish`] when the call ends, and
//! `Drop` when the attempt's future is dropped half way (a router resetting its stream while the
//! provider has not answered yet). Dropped unfinished, the key is released as failed, the attempt
//! is remembered as `router_gone`, so a recovering router still finds it (Codex pass 1), and logged
//! as cancelled before the provider answered (issue 07).
//!
//! It also judges whether the provider queued the call ([`crate::judge`]).

use std::sync::Arc;
use std::time::Duration;

use sn46_groups::{KeyId, Outcome};
use sn46_hop::format::CompletionStatus;
use sn46_types::ids::{Model, Provider};

use crate::app::App;
use crate::chat::done;
use crate::clock;
use crate::judge::Judge;
use crate::pump::Attempt;
use crate::upload::Claimed;
use crate::upstream::{ModelUpstream, Upstream, group_id};

#[derive(Debug)]
pub struct Reservation {
    app: Arc<App>,
    provider: Provider,
    model: Model,
    judge: Judge,
    attempt: Attempt,
    open: bool,
}

impl Reservation {
    pub fn new(
        app: Arc<App>,
        (provider, model): (Provider, Model),
        (id, sent): (KeyId, u32),
        attempt: Attempt,
    ) -> Self {
        let bound = u64::from(attempt.envelope.billing.prompt_bound);
        let judge = Judge::new(id, sent, model, bound);
        Self { app, provider, model, judge, attempt, open: true }
    }

    pub const fn id(&self) -> KeyId {
        self.judge.id()
    }

    /// The group's generation when the key was chosen, for the call's [`Outcome`].
    pub const fn sent(&self) -> u32 {
        self.judge.sent()
    }

    /// The provider is being called now: the first-token clock starts, after the upload.
    pub fn dispatched(&mut self) {
        self.judge.dispatched(self.attempt.started.elapsed());
    }

    /// The first token arrived `at` (since the attempt started).
    pub fn first_token(&self, at: Duration) {
        self.judged(|judge, pool, now_ms| judge.first_token(pool, at, now_ms));
    }

    /// A whole answer, the provider's own usage known: judged on the prompt tokens it had to read.
    pub fn judge(&self, uncached_tokens: u64) {
        self.judged(|judge, pool, now_ms| judge.usage(pool, uncached_tokens, now_ms));
    }

    /// Whether the call was judged slow.
    pub fn was_slow(&self) -> bool {
        self.judge.was_slow()
    }

    /// Before the first token (`now` since the attempt started): how long until the call is late.
    /// Judges it slow once it is, and then, as after a first token or a call never sent, says
    /// `None`: the pump reads on without a second deadline.
    pub fn slow_wait(&self, now: Duration) -> Option<Duration> {
        let left = self.judge.left(now);
        if left.is_none() {
            self.judged(|judge, pool, now_ms| judge.waiting(pool, now, now_ms));
        }
        left
    }

    /// No first token yet, though the provider was called longer ago than the bound allows.
    fn judge_waiting(&self) {
        let now = self.attempt.started.elapsed();
        self.judged(|judge, pool, now_ms| judge.waiting(pool, now, now_ms));
    }

    /// Runs one judgement against the key's pool and logs what the pool learned.
    fn judged(
        &self,
        f: impl FnOnce(&Judge, &mut sn46_groups::Pool, u64) -> Option<sn46_groups::Learned>,
    ) {
        let Some((up, mu)) = self.upstream() else { return };
        let learned = f(&self.judge, &mut mu.pool(), clock::now_ms());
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
            done(&self.app, served, self.id(), outcome);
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
        done(&self.app, served, self.id(), Outcome::Failed);
        let served = sn46_recall::Served {
            provider: self.provider,
            group: group_id(self.provider, self.id()),
            usage: None,
            own_output: 0,
            raw_model: None,
            status: CompletionStatus::RouterGone,
            timings: sn46_log::trace::ProxyTimings::default(),
        };
        self.app.remember(sn46_recall::entry(&attempt.envelope, served, clock::now_ms()));
    }
}
