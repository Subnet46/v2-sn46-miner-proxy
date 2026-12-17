//! A key chosen for an attempt, held until the call ends. The pool counted it in flight when it
//! chose it, so every way out gives it back through one place: [`Reservation::end`] with how the
//! call ended, or `Drop` when the attempt's future is dropped half way (a router resetting its
//! stream, the proxy stopping). Both apply [`crate::ending::closing`]: the pool learns, the counter
//! moves, a cancel is logged, and the attempt is remembered, so a recovering router finds it
//! (Codex pass 1).
//!
//! It also judges whether the provider queued the call ([`crate::judge`]).

use std::sync::Arc;
use std::time::Duration;

use sn46_groups::{KeyId, Learned, Pool};
use sn46_hop::format::HopUsage;
use sn46_log::Detail;
use sn46_log::events::ProxyEvent;
use sn46_log::trace::ProxyTimings;
use sn46_types::ids::{Model, Provider};

use crate::app::App;
use crate::attempt::Attempt;
use crate::clock;
use crate::ending::{Count, Ending, Refusal, Said, Stage, closing};
use crate::judge::Judge;
use crate::upload::Claimed;
use crate::upstream::{ModelUpstream, Upstream, group_id, view_id};

/// What the completion memory keeps of an answer, and the provider's own words for a refusal.
#[derive(Clone, Default)]
pub struct Report {
    /// The provider's usage, or what came of it before the hop was lost.
    pub usage: Option<HopUsage>,
    /// Our count of the output relayed.
    pub own_output: u64,
    pub raw_model: Option<String>,
    pub timings: ProxyTimings,
    /// The group the answer's meta line named, so the memory names the same one: groups may
    /// merge while the line waits to be sent. `None`: the group as the pool shows it at the end.
    pub group: Option<u16>,
    /// A refusal's error text, scrubbed.
    pub detail: Option<Detail>,
}

/// The detail can echo a customer's text back (a provider quoting the prompt it refused), so
/// Debug shows only its length (AGENTS.md: customer text never in Debug).
impl std::fmt::Debug for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Report")
            .field("usage", &self.usage)
            .field("own_output", &self.own_output)
            .field("raw_model", &self.raw_model)
            .field("timings", &self.timings)
            .field("group", &self.group)
            .field("detail_bytes", &self.detail.as_ref().map(|d| d.as_str().len()))
            .finish()
    }
}

#[derive(Debug)]
pub struct Reservation {
    app: Arc<App>,
    provider: Provider,
    model: Model,
    judge: Judge,
    attempt: Attempt,
    /// Where the attempt is, for a cancel.
    stage: Stage,
    /// The provider's refusal, as soon as its status came (before its error text).
    refused: Option<Refusal>,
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
        let (stage, refused, open) = (Stage::Provider, None, true);
        Self { app, provider, model, judge, attempt, stage, refused, open }
    }

    pub const fn id(&self) -> KeyId {
        self.judge.id()
    }

    /// The provider is being called now: the first-token clock starts, after the upload.
    pub fn dispatched(&mut self) {
        self.judge.dispatched(self.attempt.started.elapsed());
    }

    /// The provider refused with `refusal`: kept before its error text is read, so a router that
    /// goes meanwhile does not turn the refusal into a lost answer.
    pub const fn refused(&mut self, refusal: Refusal) {
        self.refused = Some(refusal);
    }

    /// The provider answered: the answer streams from here.
    pub const fn answering(&mut self) {
        self.stage = Stage::Answer;
    }

    /// The first token arrived `at` (since the attempt started).
    pub fn first_token(&self, at: Duration) {
        self.judged(|judge, pool, now_ms| judge.first_token(pool, at, now_ms));
    }

    /// A whole answer, the provider's own usage known: judged on the prompt tokens it had to read.
    pub fn judge(&self, uncached_tokens: u64) {
        self.judged(|judge, pool, now_ms| judge.usage(pool, uncached_tokens, now_ms));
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

    /// The upstream the key belongs to, and the model it was chosen for.
    pub fn upstream(&self) -> Option<(&Upstream, &ModelUpstream)> {
        self.app.reserved(self.provider, self.model)
    }

    pub fn app(&self) -> &Arc<App> {
        &self.app
    }

    /// The call ended as `ending`: everything that follows from it, once.
    pub fn end(mut self, ending: Ending, report: Report) {
        self.open = false;
        self.close(ending, report);
    }

    /// No first token yet, though the provider was called longer ago than the bound allows.
    fn judge_waiting(&self) {
        let now = self.attempt.started.elapsed();
        self.judged(|judge, pool, now_ms| judge.waiting(pool, now, now_ms));
    }

    /// Runs one judgement against the key's pool and logs what the pool learned.
    fn judged(&self, f: impl FnOnce(&Judge, &mut Pool, u64) -> Option<Learned>) {
        let Some((up, mu)) = self.upstream() else { return };
        let learned = f(&self.judge, &mut mu.pool(), clock::now_ms());
        log_learned(&self.app, (up, mu), learned);
    }

    /// Applies [`closing`]: judged late first if the first token never came, so the pool sees the
    /// lateness before the key comes back.
    fn close(&self, ending: Ending, report: Report) {
        self.judge_waiting();
        let closing = closing(ending, self.judge.sent(), self.judge.was_slow());
        let attempt = &self.attempt;
        if let Some(stage) = closing.cancelled {
            let ids = Claimed::from_envelope(&attempt.envelope);
            self.app.log(&ids.cancelled(stage, attempt.body_bytes, attempt.started.elapsed()));
        }
        let Some((up, mu)) = self.upstream() else { return };
        let (id, now_ms) = (self.id(), clock::now_ms());
        // The group is read after the pool learned the ending, under the same lock: a refusal
        // that merges two groups retires the id of the one joined (Codex pass 2).
        let (learned, group) = {
            let mut pool = mu.pool();
            let learned = pool.done(id, closing.outcome, now_ms);
            let view = pool.group_view(id, now_ms);
            let now = view.map_or(group_id(self.provider, id), |v| view_id(self.provider, &v));
            (learned, report.group.unwrap_or(now))
        };
        self.log_provider(ending, group, report.detail.as_ref());
        log_learned(&self.app, (up, mu), learned);
        match closing.count {
            Some(Count::Served) => self.app.counters.served(),
            Some(Count::ProviderError) => self.app.counters.provider_error(),
            None => {}
        }
        let Some(status) = closing.remembered else { return };
        let Report { usage, own_output, raw_model, timings, .. } = report;
        let provider = self.provider;
        let served =
            sn46_recall::Served { provider, group, usage, own_output, raw_model, status, timings };
        self.app.remember(sn46_recall::entry(&attempt.envelope, served, now_ms));
    }

    /// What the provider did wrong, for the log; an account with nothing left is marked unpaid
    /// (ADR 0027).
    fn log_provider(&self, ending: Ending, slot: u16, detail: Option<&Detail>) {
        let provider = self.provider;
        let refusal = match ending {
            Ending::Refused(refusal) | Ending::Dropped { refused: Some(refusal), .. } => refusal,
            Ending::Unreachable { timed_out } => {
                let why = if timed_out { "no answer in time" } else { "could not connect" };
                let detail = Detail::from_untrusted(why);
                self.app.log(&ProxyEvent::ProviderError { slot, provider, status: 0, detail });
                return;
            }
            _ => return,
        };
        let status = refusal.status;
        match refusal.said() {
            Said::Nothing => {}
            Said::KeyRefused { unpaid } => {
                if unpaid && let Some((up, _)) = self.upstream() {
                    up.balances().unpaid(self.id(), clock::now_ms());
                }
                self.app.log(&ProxyEvent::KeyRefused { slot, provider, status });
            }
            Said::ProviderError => {
                let detail = detail.cloned().unwrap_or_else(|| Detail::from_untrusted(""));
                self.app.log(&ProxyEvent::ProviderError { slot, provider, status, detail });
            }
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        self.open = false;
        let ending = Ending::Dropped { stage: self.stage, refused: self.refused };
        let provider_status = self.refused.map_or(0, |r| r.status);
        let timings = ProxyTimings { provider_status, ..ProxyTimings::default() };
        self.close(ending, Report { timings, ..Report::default() });
    }
}

/// Logs what a call taught the model's pool.
pub fn log_learned(app: &App, (up, mu): (&Upstream, &ModelUpstream), learned: Option<Learned>) {
    let provider = up.entry.provider;
    match learned {
        Some(Learned::Merged { kept, capacity, .. }) => {
            let group = group_id(provider, kept);
            let keys = u32::try_from(up.keys.len()).unwrap_or(u32::MAX);
            app.log(&ProxyEvent::GroupLearned { provider, group, keys });
            debug_assert!(capacity >= 1);
        }
        Some(Learned::Capacity { group, before, after, in_flight, why }) => {
            app.log(&ProxyEvent::GroupCapacityChanged {
                provider,
                model: mu.model(),
                group: group_id(provider, group),
                before,
                capacity: after,
                in_flight,
                reason: why.as_str(),
            });
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "tests (STYLE.md)")]
    use std::time::Instant;

    use sn46_groups::{Choice, Wish};
    use sn46_hop::format::CompletionStatus;
    use sn46_types::attest::{Envelope, Route};
    use sn46_types::ids::{
        AttemptNo, CustomerId, Payee, ProxyIdentity, RateVersion, RequestId, RouterInstance,
        SlotNo, UnixSecs,
    };
    use sn46_types::money::Funding;
    use sn46_types::upstream::Billing;

    use super::*;
    use crate::config::{ApiKey, ProviderKeys};

    const ROUTER: RouterInstance = RouterInstance::new(1);

    /// A proxy with one DeepInfra key serving Kimi; nothing is ever called.
    fn app() -> Arc<App> {
        app_with(1)
    }

    fn app_with(keys: usize) -> Arc<App> {
        let entry = sn46_providers::entry(Provider::DeepInfra).unwrap();
        let key = ApiKey::parse("sk-test-0000000000000000").unwrap();
        let keys = ProviderKeys { entry, keys: vec![key; keys], models: vec![Model::KimiK31Pro] };
        let up = Upstream::new(keys, "http://127.0.0.1:1/".to_owned()).unwrap();
        crate::app::for_tests(std::io::sink(), vec![up])
    }

    fn attempt(request: u128) -> Attempt {
        let envelope = Envelope {
            destination: ProxyIdentity([5; 32]),
            route: Route::ChatCompletions,
            request: RequestId::from_random(request),
            attempt: AttemptNo::FIRST,
            slot: SlotNo::new(9).unwrap(),
            limit_tokens: 64,
            stream: true,
            hedge: false,
            body_sha256: [0; 32],
            expires_at: UnixSecs::new(clock::now_secs().get() + 60),
            payee: Payee::House,
            billing: Billing {
                customer: CustomerId::new(7),
                rate: RateVersion::new(1),
                funding: Funding::Cash,
                router: ROUTER,
                prompt_bound: 40,
            },
        };
        let started = Instant::now();
        let model = Model::KimiK31Pro;
        let verified = Duration::ZERO;
        Attempt { envelope, model, started, verified, body_bytes: 100, conversation: None }
    }

    /// A key reserved for a new attempt, the provider called.
    fn reserve(app: &Arc<App>, request: u128) -> Reservation {
        reserve_in(app, request, None)
    }

    /// The same, through a key of `group` when one is named.
    fn reserve_in(app: &Arc<App>, request: u128, group: Option<KeyId>) -> Reservation {
        let (up, mu) = app.served(Provider::DeepInfra, Model::KimiK31Pro).unwrap();
        let wish = Wish { group, ..Wish::default() };
        let (Choice::Key(id), sent) = up.choose(mu, clock::now_ms(), wish) else { panic!("a key") };
        let key = (Provider::DeepInfra, Model::KimiK31Pro);
        let mut reservation = Reservation::new(app.clone(), key, (id, sent), attempt(request));
        reservation.dispatched();
        reservation
    }

    fn remembered(app: &App) -> Vec<CompletionStatus> {
        let page = app.recall.lock().unwrap().page(ROUTER, 0, None, clock::now_ms());
        page.entries.iter().map(|c| c.status).collect()
    }

    fn in_flight(app: &App) -> u32 {
        let (_, mu) = app.served(Provider::DeepInfra, Model::KimiK31Pro).unwrap();
        mu.pool().groups(clock::now_ms()).iter().map(|g| g.in_flight).sum()
    }

    #[test]
    fn a_router_leaving_while_a_refusal_is_read_leaves_a_refusal_not_a_paid_answer() {
        let app = app();
        let mut reservation = reserve(&app, 1);
        assert_eq!(in_flight(&app), 1);
        reservation.refused(Refusal { status: 429, retry_after_ms: Some(30_000) });
        drop(reservation);
        assert_eq!(remembered(&app), [CompletionStatus::Failed], "a recovering router pays none");
        assert_eq!(in_flight(&app), 0, "the key is back");
        let (up, mu) = app.served(Provider::DeepInfra, Model::KimiK31Pro).unwrap();
        let (choice, _) = up.choose(mu, clock::now_ms(), Wish::default());
        assert_eq!(choice, Choice::Busy, "the pool learned the 429, not a failure");
        assert_eq!(app.counters.provider_errors.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn a_router_leaving_before_the_provider_answers_is_remembered_as_gone() {
        let app = app();
        drop(reserve(&app, 2));
        assert_eq!(remembered(&app), [CompletionStatus::RouterGone]);
        assert_eq!(in_flight(&app), 0);
    }

    #[test]
    fn an_answer_the_proxy_could_not_relay_is_remembered_as_failed() {
        let app = app();
        let mut reservation = reserve(&app, 3);
        reservation.answering();
        reservation.end(Ending::Unrelayable { cancelled: false }, Report::default());
        assert_eq!(remembered(&app), [CompletionStatus::Failed]);
        assert_eq!(in_flight(&app), 0);
    }

    #[test]
    fn a_key_never_called_is_given_back_and_not_remembered() {
        let app = app();
        reserve(&app, 4).end(Ending::NotCalled, Report::default());
        assert!(remembered(&app).is_empty());
        assert_eq!(in_flight(&app), 0);
    }

    #[test]
    fn an_answer_is_remembered_under_the_group_its_meta_line_named() {
        let app = app();
        let report = Report { group: Some(4_242), ..Report::default() };
        let whole = Ending::Answered { whole: true, hop: crate::ending::Hop::Delivered };
        reserve(&app, 7).end(whole, report);
        let page = app.recall.lock().unwrap().page(ROUTER, 0, None, clock::now_ms());
        assert_eq!(page.entries.iter().map(|c| c.group).collect::<Vec<_>>(), [4_242]);
    }

    #[test]
    fn a_refusal_that_merges_two_groups_is_remembered_under_the_merged_group() {
        let app = app_with(2);
        let (_, mu) = app.served(Provider::DeepInfra, Model::KimiK31Pro).unwrap();
        let firsts = |mu: &ModelUpstream| {
            mu.pool().groups(clock::now_ms()).iter().map(|g| g.first).collect::<Vec<_>>()
        };
        let [low, high] = firsts(mu)[..] else { panic!("a group for each key") };
        let refused = Ending::Refused(Refusal { status: 429, retry_after_ms: Some(0) });
        // The first refusals cut each group to what it carried: enough that later ones, carrying
        // one call each, are refusals load does not explain.
        let held: Vec<_> = (100..116)
            .map(|request| {
                reserve_in(&app, request, Some(if request % 2 == 0 { low } else { high }))
            })
            .collect();
        reserve_in(&app, 8, Some(low)).end(refused, Report::default());
        reserve_in(&app, 9, Some(high)).end(refused, Report::default());
        held.into_iter().for_each(|held| held.end(Ending::NotCalled, Report::default()));
        let mut request = 10;
        while firsts(mu).len() == 2 {
            assert!(request < 40, "the two groups never merged");
            let first = reserve_in(&app, request, Some(low));
            let second = reserve_in(&app, request + 1, Some(high));
            assert_ne!(first.id(), second.id());
            first.end(refused, Report::default());
            second.end(refused, Report::default());
            request += 2;
        }
        let page = app.recall.lock().unwrap().page(ROUTER, 0, None, clock::now_ms());
        let merging = RequestId::from_random(request - 1);
        let last = page.entries.iter().find(|c| c.request == merging).unwrap();
        assert_eq!(last.group, group_id(Provider::DeepInfra, low), "not the id the pool retired");
        assert_ne!(last.group, group_id(Provider::DeepInfra, high));
    }

    #[test]
    fn a_report_shows_only_the_length_of_a_providers_words_in_debug() {
        let detail = Some(Detail::from_untrusted("your prompt: tell me a secret"));
        let shown = format!("{:?}", Report { detail, ..Report::default() });
        assert!(!shown.contains("secret") && shown.contains("detail_bytes: Some(29)"), "{shown}");
    }

    #[test]
    fn every_ending_remembers_the_group_as_the_pool_shows_it() {
        let app = app();
        reserve(&app, 5).end(Ending::Unreachable { timed_out: true }, Report::default());
        drop(reserve(&app, 6));
        let page = app.recall.lock().unwrap().page(ROUTER, 0, None, clock::now_ms());
        let (_, mu) = app.served(Provider::DeepInfra, Model::KimiK31Pro).unwrap();
        let view = mu.pool().groups(clock::now_ms())[0].clone();
        let id = view_id(Provider::DeepInfra, &view);
        assert!(page.entries.iter().all(|c| c.group == id), "{:?}", page.entries);
    }
}
