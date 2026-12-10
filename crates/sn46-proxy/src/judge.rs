//! Whether the provider queued one call (congestion, sn46-groups), judged from when the call was
//! sent and when its first token came. A first token later than the model's bound for the
//! router's prompt bound, or none by then however the call ends (a router that gave up waiting
//! included), cuts the key's group once; a whole answer is judged again on the provider's own count
//! of the prompt it had to read.
//!
//! Pure: the pool and both clocks are arguments (time since the attempt started, and the wall
//! clock the pool keeps its windows in), so every rule is tested without a provider or a sleep.
//! The pool's order is kept here: a call is counted on time or late while it is still in flight,
//! before its key is given back.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sn46_groups::{KeyId, Learned, Pool};
use sn46_types::ids::Model;

/// Added to the model's first-token bound before a call counts as late; a quarter of a group's
/// recent calls late cuts it (`sn46_groups::SLOW_CUT_AT`). At 3 s a cold long prompt on a
/// provider without the conversation cached counted, so the keys of providers that queue such
/// prompts shrank to a few calls and never grew back (the production test of 7 Dec: 4 to 9 per
/// miner, against 20 to 51 before the cut existed). Concurrency comes first: only a call 30 s
/// late is late (ADR 0029).
pub const SLOW_GRACE: Duration = Duration::from_secs(27);

/// One call's judgement. Shared by reference while the answer streams, so its marks are set once.
#[derive(Debug)]
pub struct Judge {
    id: KeyId,
    /// The group's generation when the key was chosen.
    sent: u32,
    model: Model,
    /// The router's bound on the prompt, which never undercounts it.
    prompt_bound: u64,
    /// Since the attempt started: when the provider was called, and its first token.
    dispatched: Option<Duration>,
    first_token: OnceLock<Duration>,
    /// Whether this call already reported its provider slow.
    slowed: AtomicBool,
    /// The call's sample number, once counted on time at its first token (`Pool::on_time`).
    counted: OnceLock<u64>,
}

impl Judge {
    pub fn new(id: KeyId, sent: u32, model: Model, prompt_bound: u64) -> Self {
        debug_assert!(prompt_bound >= 1, "an envelope's prompt bound is at least one token");
        Self {
            id,
            sent,
            model,
            prompt_bound,
            dispatched: None,
            first_token: OnceLock::new(),
            slowed: AtomicBool::new(false),
            counted: OnceLock::new(),
        }
    }

    pub const fn id(&self) -> KeyId {
        self.id
    }

    /// The group's generation when the key was chosen, for the call's `Outcome`.
    pub const fn sent(&self) -> u32 {
        self.sent
    }

    /// The provider is called `at` (after the upload): the first-token clock starts.
    pub fn dispatched(&mut self, at: Duration) {
        debug_assert!(self.dispatched.is_none(), "a call is sent once");
        self.dispatched = Some(at);
    }

    /// The first token came `at`: late past the bound for the router's prompt bound, else counted
    /// on time now, as a late one would be (a long answer still streaming is on time).
    pub fn first_token(&self, pool: &mut Pool, at: Duration, now_ms: u64) -> Option<Learned> {
        if self.first_token.set(at).is_err() {
            return None;
        }
        if self.waited(at) > self.slow_after(self.prompt_bound) {
            return self.slow(pool, now_ms);
        }
        let _ = self.counted.set(pool.on_time(self.id));
        None
    }

    /// A whole answer, with the provider's own count of the prompt it had to read (the cached
    /// tokens not counted): late past the bound for that count.
    pub fn usage(&self, pool: &mut Pool, uncached_tokens: u64, now_ms: u64) -> Option<Learned> {
        let &at = self.first_token.get()?;
        (self.waited(at) > self.slow_after(uncached_tokens)).then(|| self.slow(pool, now_ms))?
    }

    /// Before the first token, at `now`: how long until the call turns late on the router's bound;
    /// `None` once it is late, after its first token, or before it was sent.
    pub fn left(&self, now: Duration) -> Option<Duration> {
        if self.was_slow() || self.first_token.get().is_some() {
            return None;
        }
        let waited = self.dispatched.map(|sent| now.saturating_sub(sent))?;
        self.slow_after(self.prompt_bound).checked_sub(waited).filter(|left| !left.is_zero())
    }

    /// Still no first token at `now`, the whole bound after the call was sent: late, from the
    /// very moment [`Judge::left`] has nothing left to say (a pump woken exactly then has no
    /// later wake). Run while the call waits and once more when it ends, however it ends.
    pub fn waiting(&self, pool: &mut Pool, now: Duration, now_ms: u64) -> Option<Learned> {
        let sent = self.dispatched?;
        let late = self.first_token.get().is_none()
            && now.saturating_sub(sent) >= self.slow_after(self.prompt_bound);
        late.then(|| self.slow(pool, now_ms))?
    }


    /// Whether the call was judged late.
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

    /// Reports the call late once (sn46-groups drops a stale or too-early cut); counted on time at
    /// its first token, that count becomes the late one.
    fn slow(&self, pool: &mut Pool, now_ms: u64) -> Option<Learned> {
        if self.slowed.swap(true, Ordering::Relaxed) {
            return None;
        }
        match self.counted.get() {
            Some(&sample) => pool.late_after_all(self.id, sample, self.sent, now_ms),
            None => pool.slow(self.id, self.sent, now_ms),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "tests (STYLE.md)")]
    use sn46_groups::{Choice, Outcome, SLOW_CUT_AT};

    use super::*;

    const CAPACITY: u32 = 512;
    /// The wall clock the pool keeps its windows in; far from zero, as a real one is.
    const T0: u64 = 1_800_000_000_000;
    const SECOND: Duration = Duration::from_secs(1);

    fn pool() -> Pool {
        Pool::new(1, CAPACITY, CAPACITY).unwrap()
    }

    /// A call through the pool's only key, sent one second into its attempt.
    fn call(pool: &mut Pool, prompt_bound: u64) -> Judge {
        let Choice::Key(id) = pool.choose(T0) else { panic!("a key") };
        let mut judge = Judge::new(id, pool.generation(id), Model::DeepSeekV41Flash, prompt_bound);
        judge.dispatched(SECOND);
        judge
    }

    fn capacity(pool: &Pool) -> u32 {
        pool.groups(T0).first().unwrap().capacity
    }

    /// The bound of a short prompt, from the call's dispatch.
    fn bound(prompt_bound: u64) -> Duration {
        Duration::from_millis(Model::DeepSeekV41Flash.slow_first_token_ms(prompt_bound))
            + SLOW_GRACE
    }

    /// `SLOW_CUT_AT` calls in flight at once, each first token `ttft` after its dispatch.
    fn queued(pool: &mut Pool, prompt_bound: u64, ttft: Duration) -> Vec<Judge> {
        let calls: Vec<Judge> = (0..SLOW_CUT_AT).map(|_| call(pool, prompt_bound)).collect();
        for judge in &calls {
            let _ = judge.first_token(pool, SECOND + ttft, T0 + 31_000);
        }
        calls
    }

    #[test]
    fn a_provider_that_queues_calls_is_cut_at_their_first_tokens() {
        let mut pool = pool();
        let calls = queued(&mut pool, 20, bound(20) + SECOND / 2);
        assert!(calls.iter().all(Judge::was_slow));
        assert_eq!(capacity(&pool), CAPACITY / 2, "a slow cut takes at most half, still streaming");
    }

    #[test]
    fn one_queued_call_cuts_nothing() {
        let mut pool = pool();
        let judge = call(&mut pool, 20);
        let _ = judge.first_token(&mut pool, SECOND + bound(20) + SECOND, T0 + 32_000);
        assert!(judge.was_slow());
        let _ = pool.done(judge.id(), Outcome::Slow { sent: judge.sent() }, T0 + 33_000);
        assert_eq!(capacity(&pool), CAPACITY);
    }

    #[test]
    fn a_first_token_inside_the_bound_keeps_the_capacity() {
        let mut pool = pool();
        let calls = queued(&mut pool, 20, Duration::from_secs(20));
        assert!(!calls.iter().any(Judge::was_slow));
        assert_eq!(capacity(&pool), CAPACITY);
    }

    #[test]
    fn a_cached_prompt_slow_to_start_is_cut_when_its_usage_comes() {
        let mut pool = pool();
        // The router's bound says 100,000 tokens: 30.3 s to read them is no queue. The provider's
        // usage then says it read twenty: 30.3 s was.
        let ttft = bound(20) + SECOND / 2;
        assert!(ttft < bound(100_000));
        let calls = queued(&mut pool, 100_000, ttft);
        assert_eq!(capacity(&pool), CAPACITY, "on time on the router's bound");
        for judge in &calls {
            let _ = judge.usage(&mut pool, 20, T0 + 40_000);
        }
        assert!(calls.iter().all(Judge::was_slow));
        assert_eq!(capacity(&pool), CAPACITY / 2, "late after all");
    }

    #[test]
    fn a_call_still_queued_at_its_bound_is_judged_then() {
        let mut pool = pool();
        let calls: Vec<Judge> = (0..SLOW_CUT_AT).map(|_| call(&mut pool, 20)).collect();
        let before = SECOND + bound(20) - SECOND / 2;
        assert_eq!(calls[0].left(before), Some(SECOND / 2), "the pump wakes then");
        for judge in &calls {
            assert!(judge.waiting(&mut pool, before, T0 + 30_000).is_none());
        }
        assert_eq!(capacity(&pool), CAPACITY);
        let after = SECOND + bound(20) + SECOND / 2;
        assert_eq!(calls[0].left(after), None);
        for judge in &calls {
            let _ = judge.waiting(&mut pool, after, T0 + 31_000);
        }
        assert_eq!(capacity(&pool), CAPACITY / 2, "cut while the calls wait");
        assert!(calls.iter().all(|j| j.left(after).is_none()), "judged once");
    }

    /// The pump wakes exactly when the bound ends and is given no later wake: it must be judged
    /// then, not at the next provider frame.
    #[test]
    fn a_call_still_waiting_exactly_at_its_bound_is_late() {
        let mut pool = pool();
        let judge = call(&mut pool, 20);
        let exactly = SECOND + bound(20);
        assert_eq!(judge.left(exactly), None, "no later wake");
        let _ = judge.waiting(&mut pool, exactly, T0 + 31_000);
        assert!(judge.was_slow());
    }

    #[test]
    fn a_call_is_judged_late_once_and_never_before_it_was_sent() {
        let mut pool = pool();
        let Choice::Key(id) = pool.choose(T0) else { panic!("a key") };
        let unsent = Judge::new(id, pool.generation(id), Model::DeepSeekV41Flash, 20);
        assert_eq!(unsent.left(Duration::from_secs(600)), None);
        assert!(unsent.waiting(&mut pool, Duration::from_secs(600), T0).is_none());
        assert!(!unsent.was_slow());
        let judge = call(&mut pool, 20);
        let late = SECOND + bound(20) + SECOND;
        let _ = judge.waiting(&mut pool, late, T0 + 32_000);
        assert!(judge.first_token(&mut pool, late, T0 + 32_000).is_none(), "a second report");
        assert!(judge.usage(&mut pool, 1, T0 + 33_000).is_none());
    }
}
