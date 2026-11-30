//! The rules of GRILL Q1, one test each.

use sn46_groups::{
    BACKOFF_MAX_MS, Choice, DEAD_MS, GROW_AFTER, KeyId, Learned, Outcome, Pool, PoolError,
};

fn key(index: u8) -> KeyId {
    KeyId::new(index).unwrap()
}

fn chosen(pool: &mut Pool, now: u64) -> KeyId {
    match pool.choose(now) {
        Choice::Key(id) => id,
        other => panic!("{other:?}"),
    }
}

const REFUSED: Outcome = Outcome::Refused { retry_after_ms: None };

#[test]
fn each_key_starts_as_its_own_group_and_a_full_group_is_busy() {
    let mut pool = Pool::new(2, 2, 512).unwrap();
    assert_eq!(pool.groups(0).len(), 2);
    let picks: Vec<u8> = (0..4).map(|_| chosen(&mut pool, 0).get()).collect();
    assert_eq!(picks, [0, 1, 0, 1], "fewest in flight first, then the lowest index");
    assert_eq!(pool.choose(0), Choice::Busy);
    pool.done(key(1), Outcome::Success, 1);
    assert_eq!(chosen(&mut pool, 1), key(1));
}

#[test]
fn a_full_group_grows_after_its_successes_and_stops_at_the_maximum() {
    let mut pool = Pool::new(1, 1, 2).unwrap();
    for _ in 0..GROW_AFTER {
        assert_eq!(pool.groups(0)[0].capacity, 1);
        chosen(&mut pool, 0);
        pool.done(key(0), Outcome::Success, 0);
    }
    assert_eq!(pool.groups(0)[0].capacity, 2);
    for _ in 0..(GROW_AFTER * 3) {
        chosen(&mut pool, 0);
        chosen(&mut pool, 0);
        pool.done(key(0), Outcome::Success, 0);
        pool.done(key(0), Outcome::Success, 0);
    }
    assert_eq!(pool.groups(0)[0].capacity, 2, "never above the provider's maximum");
}

#[test]
fn successes_below_capacity_teach_nothing() {
    let mut pool = Pool::new(1, 4, 512).unwrap();
    for _ in 0..(GROW_AFTER * 2) {
        chosen(&mut pool, 0);
        pool.done(key(0), Outcome::Success, 0);
    }
    assert_eq!(pool.groups(0)[0].capacity, 4);
}

#[test]
fn a_refusal_halves_capacity_never_below_one_and_closes_the_key_with_backoff() {
    let mut pool = Pool::new(1, 5, 512).unwrap();
    chosen(&mut pool, 0);
    pool.done(key(0), REFUSED, 0);
    assert_eq!(pool.groups(0)[0].capacity, 2);
    assert_eq!(pool.choose(1_999), Choice::Busy, "closed for 2 s");
    let mut now = 2_000;
    let mut waits = Vec::new();
    for _ in 0..7 {
        chosen(&mut pool, now);
        pool.done(key(0), REFUSED, now);
        let reopens = pool.groups(now)[0].closed_until_ms;
        waits.push(reopens - now);
        now = reopens;
    }
    assert_eq!(waits, [4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000]);
    assert_eq!(pool.groups(now)[0].capacity, 1, "never below one");
    chosen(&mut pool, now);
    pool.done(key(0), Outcome::Success, now);
    chosen(&mut pool, now);
    pool.done(key(0), REFUSED, now);
    assert_eq!(pool.groups(now)[0].closed_until_ms - now, 2_000, "a success resets the backoff");
}

#[test]
fn a_retry_after_is_kept_up_to_a_minute() {
    let mut pool = Pool::new(1, 4, 512).unwrap();
    chosen(&mut pool, 0);
    pool.done(key(0), Outcome::Refused { retry_after_ms: Some(7_000) }, 0);
    assert_eq!(pool.groups(0)[0].closed_until_ms, 7_000);
    chosen(&mut pool, 7_000);
    pool.done(key(0), Outcome::Refused { retry_after_ms: Some(3_600_000) }, 7_000);
    assert_eq!(pool.groups(7_000)[0].closed_until_ms, 7_000 + BACKOFF_MAX_MS);
}

/// Both keys refused within `apart` ms of each other, while carrying `load` each.
fn correlated(pool: &mut Pool, at: u64, apart: u64, load: u32) -> Option<Learned> {
    for _ in 0..load {
        assert!(matches!(pool.choose(at), Choice::Key(_)));
    }
    let first = pool.done(key(0), REFUSED, at);
    assert!(first.is_none() || load > 0);
    pool.done(key(1), REFUSED, at + apart)
}

#[test]
fn two_keys_refused_together_three_times_merge_into_one_group() {
    let mut pool = Pool::new(2, 8, 512).unwrap();
    let mut learned = None;
    for round in 0..3u64 {
        let at = round * 120_000;
        learned = correlated(&mut pool, at, 500, 2);
        if round < 2 {
            assert_eq!(learned, None, "round {round}");
        }
    }
    let Some(Learned::Merged { kept, joined, capacity }) = learned else { panic!("{learned:?}") };
    assert_eq!((kept, joined), (key(0), key(1)));
    let groups = pool.groups(600_000);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].keys, 2);
    assert_eq!(capacity, groups[0].capacity, "the larger capacity, not the sum");
}

#[test]
fn refusals_further_apart_or_of_full_groups_never_merge() {
    let mut apart = Pool::new(2, 8, 512).unwrap();
    for round in 0..5u64 {
        assert_eq!(correlated(&mut apart, round * 120_000, 1_001, 2), None);
    }
    assert_eq!(apart.groups(1_000_000).len(), 2);
    // Each group at its capacity: refusals are explained by load, not by a shared limit.
    let mut full = Pool::new(2, 1, 1).unwrap();
    for round in 0..5u64 {
        assert_eq!(correlated(&mut full, round * 120_000, 100, 2), None);
    }
    assert_eq!(full.groups(1_000_000).len(), 2);
    // Three times, but spread over more than ten minutes.
    let mut slow = Pool::new(2, 8, 512).unwrap();
    for round in 0..3u64 {
        assert_eq!(correlated(&mut slow, round * 400_000, 100, 2), None);
    }
}

#[test]
fn a_dead_key_is_never_chosen_for_ten_minutes() {
    let mut pool = Pool::new(2, 4, 512).unwrap();
    assert_eq!(chosen(&mut pool, 0), key(0));
    pool.done(key(0), Outcome::Dead, 0);
    for now in [0, 1, DEAD_MS - 1] {
        let id = chosen(&mut pool, now);
        assert_eq!(id, key(1));
        pool.done(id, Outcome::Success, now);
    }
    assert_eq!(pool.groups(0)[0].keys_dead, 1);
    assert_eq!(chosen(&mut pool, DEAD_MS), key(0), "alive again");
}

#[test]
fn no_live_key_is_said_so() {
    let mut pool = Pool::new(1, 4, 512).unwrap();
    chosen(&mut pool, 0);
    pool.done(key(0), Outcome::Dead, 0);
    assert_eq!(pool.choose(1), Choice::NoLiveKey);
}

#[test]
fn among_equals_the_key_refused_longest_ago_goes_first() {
    let mut pool = Pool::new(3, 4, 512).unwrap();
    for (index, at) in [(0, 10_000), (1, 5_000)] {
        while chosen(&mut pool, at) != key(index) {}
        pool.done(key(index), Outcome::Refused { retry_after_ms: Some(1) }, at);
        for other in 0..3 {
            while pool.groups(at).iter().any(|g| g.first == key(other) && g.in_flight > 0) {
                pool.done(key(other), Outcome::Failed, at);
            }
        }
    }
    assert_eq!(chosen(&mut pool, 20_000), key(2), "never refused first");
    assert_eq!(chosen(&mut pool, 20_000), key(1), "then the one refused longest ago");
}

#[test]
fn a_pool_cannot_be_built_from_impossible_settings() {
    assert_eq!(Pool::new(0, 4, 512).unwrap_err(), PoolError::Keys);
    assert_eq!(Pool::new(9, 4, 512).unwrap_err(), PoolError::Keys);
    assert_eq!(Pool::new(1, 0, 512).unwrap_err(), PoolError::Capacity);
    assert_eq!(Pool::new(1, 600, 512).unwrap_err(), PoolError::Capacity);
    assert_eq!(Pool::new(1, 4, 5_000).unwrap_err(), PoolError::Capacity);
    assert!(KeyId::new(8).is_none());
}

#[test]
fn a_correlated_refusal_at_time_zero_counts_like_any_other() {
    // Found by the model fuzz: an empty record slot and a refusal at 0 ms looked alike, so the
    // refusal at 0 was overwritten and the third correlation never came.
    let mut pool = Pool::new(2, 8, 512).unwrap();
    let mut learned = None;
    for round in 0..3u64 {
        learned = correlated(&mut pool, round * 70_000, 0, 2);
    }
    assert!(matches!(learned, Some(Learned::Merged { .. })), "{learned:?}");
}

#[test]
fn a_shorter_retry_after_never_shortens_a_longer_cooldown() {
    // Codex gate pass 7: two calls in flight through one key, refused 60 s then 1 s.
    let mut pool = Pool::new(1, 4, 512).unwrap();
    chosen(&mut pool, 0);
    chosen(&mut pool, 0);
    pool.done(key(0), Outcome::Refused { retry_after_ms: Some(60_000) }, 0);
    pool.done(key(0), Outcome::Refused { retry_after_ms: Some(1_000) }, 10);
    assert_eq!(pool.groups(10)[0].closed_until_ms, 60_000);
    assert_eq!(pool.choose(30_000), Choice::Busy);
}
