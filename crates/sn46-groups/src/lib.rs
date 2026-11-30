//! Pure: a provider's keys in one proxy, grouped by the limit they share, with what each group can
//! carry learned from the provider's answers (GRILL Q1, decision R1). No clock, no I/O: the time
//! is an argument, so every rule is deterministic and fuzzable.
//!
//! - Each key starts as its own group, at the provider's starting capacity (`sn46-providers`).
//! - A group grows by one after [`GROW_AFTER`] successes in a row while it was full, up to the
//!   provider's maximum.
//! - A refusal (429, account busy) halves the group's capacity, never below one, and closes the
//!   refused key for the provider's Retry-After, or for 2 s doubling to 60 s.
//! - Two groups merge when, [`MERGE_AFTER`] times within ten minutes, a key of one is refused
//!   within a second of a key of the other while the two together carried less than their
//!   capacities: they share a limit. The merged group keeps the larger capacity, not the sum.
//!   Groups never split within a boot; what was learned is lost on a restart (accepted).
//! - A key refused as unauthorised or unpaid (401, 402, 403) is dead for ten minutes.
//! - The next request goes to the open, live key with the fewest in flight whose group has room;
//!   among equals, the one refused longest ago, then the lowest index.
#![forbid(unsafe_code)]

/// Most keys a proxy holds per provider (`SN46_KEYS_<PROVIDER>`, P4).
pub const KEYS_MAX: usize = 8;
/// Successes in a row while full before a group grows by one.
pub const GROW_AFTER: u32 = 32;
/// The first wait after a refusal without Retry-After; doubled on each refusal in a row.
pub const BACKOFF_FIRST_MS: u64 = 2_000;
/// The longest wait after a refusal, Retry-After included.
pub const BACKOFF_MAX_MS: u64 = 60_000;
/// How long a key refused as unauthorised or unpaid stays dead.
pub const DEAD_MS: u64 = 600_000;
/// Two refusals this close are correlated.
pub const CORRELATED_WITHIN_MS: u64 = 1_000;
/// Correlated refusals of a pair of keys needed within [`MERGE_WINDOW_MS`] to merge their groups.
pub const MERGE_AFTER: usize = 3;
pub const MERGE_WINDOW_MS: u64 = 600_000;
/// The largest capacity a group may be given.
pub const CAPACITY_CEILING: u32 = 4_096;

/// A key of one provider in this proxy: its position in `SN46_KEYS_<PROVIDER>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(u8);

impl KeyId {
    pub const fn new(index: u8) -> Option<Self> {
        if (index as usize) < KEYS_MAX { Some(Self(index)) } else { None }
    }
    pub const fn get(self) -> u8 {
        self.0
    }
    const fn at(self) -> usize {
        self.0 as usize
    }
}

/// How a call through a key ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The provider answered.
    Success,
    /// 429 or "account busy", with the provider's Retry-After if it gave one. A refusal counts
    /// whenever it arrives, also after 17 s.
    Refused { retry_after_ms: Option<u64> },
    /// 401, 402 or 403: the key is unusable for now.
    Dead,
    /// Anything else (a broken connection, a 5xx): the request is released, nothing is learned.
    Failed,
}

/// Where the next request goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Key(KeyId),
    /// Every live key's group is full or its key closed: the router gets an immediate `busy`.
    Busy,
    /// No key is alive.
    NoLiveKey,
}

/// What a call taught, for the log (`GroupLearned`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Learned {
    /// The groups of `kept` and `joined` share a limit; the merged group carries `capacity`.
    Merged { kept: KeyId, joined: KeyId, capacity: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    #[error("no key, or more than KEYS_MAX")]
    Keys,
    #[error("a starting capacity of zero, or above the maximum, or a maximum above the ceiling")]
    Capacity,
}

/// One group, as `/v1/state` and `sn46-meta` show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupView {
    /// The lowest key of the group: its stable name within the provider for this boot.
    pub first: KeyId,
    pub keys: u8,
    pub keys_dead: u8,
    pub capacity: u32,
    pub in_flight: u32,
    /// 0 while one of its live keys is open; else when the first of them opens.
    pub closed_until_ms: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Key {
    /// The lowest key of its group.
    group: u8,
    in_flight: u32,
    closed_until_ms: u64,
    /// The wait the next refusal without Retry-After gets; 0 after a success.
    backoff_ms: u64,
    refused_at_ms: Option<u64>,
    /// At its last refusal: what its group carried (the refused call included) and could carry.
    refused_carrying: u32,
    refused_capacity: u32,
    dead_until_ms: u64,
}

/// A group's own numbers, kept at its lowest key.
#[derive(Debug, Clone, Copy, Default)]
struct Group {
    capacity: u32,
    full_successes: u32,
}

/// The keys of one provider in this proxy.
#[derive(Debug, Clone)]
pub struct Pool {
    keys: Vec<Key>,
    groups: [Group; KEYS_MAX],
    capacity_max: u32,
    /// Times of correlated refusals per pair of keys (lower index first), oldest overwritten.
    pairs: [[Option<u64>; MERGE_AFTER]; KEYS_MAX * KEYS_MAX],
}

impl Pool {
    pub fn new(keys: usize, capacity_start: u32, capacity_max: u32) -> Result<Self, PoolError> {
        if keys == 0 || keys > KEYS_MAX {
            return Err(PoolError::Keys);
        }
        if capacity_start == 0 || capacity_start > capacity_max || capacity_max > CAPACITY_CEILING {
            return Err(PoolError::Capacity);
        }
        let mut pool = Self {
            keys: vec![Key::default(); keys],
            groups: [Group::default(); KEYS_MAX],
            capacity_max,
            pairs: [[None; MERGE_AFTER]; KEYS_MAX * KEYS_MAX],
        };
        for (index, key) in pool.keys.iter_mut().enumerate() {
            key.group = u8::try_from(index).unwrap_or(0);
        }
        for group in pool.groups.iter_mut().take(keys) {
            group.capacity = capacity_start;
        }
        pool.debug_check();
        Ok(pool)
    }

    pub fn keys(&self) -> usize {
        self.keys.len()
    }

    fn key(&self, id: KeyId) -> Key {
        self.keys.get(id.at()).copied().unwrap_or_default()
    }

    fn group_of(&self, id: KeyId) -> u8 {
        self.key(id).group
    }

    fn group(&self, first: u8) -> Group {
        self.groups.get(usize::from(first)).copied().unwrap_or_default()
    }

    fn group_in_flight(&self, first: u8) -> u32 {
        let members = self.keys.iter().filter(|key| key.group == first);
        members.fold(0u32, |sum, key| sum.saturating_add(key.in_flight))
    }

    fn live(key: &Key, now_ms: u64) -> bool {
        key.dead_until_ms <= now_ms
    }

    fn open(key: &Key, now_ms: u64) -> bool {
        Self::live(key, now_ms) && key.closed_until_ms <= now_ms
    }

    /// Where the next request goes; a chosen key counts it in flight until [`Pool::done`].
    pub fn choose(&mut self, now_ms: u64) -> Choice {
        self.debug_check();
        if !self.keys.iter().any(|key| Self::live(key, now_ms)) {
            return Choice::NoLiveKey;
        }
        let mut best: Option<(usize, Key)> = None;
        for (index, key) in self.keys.iter().enumerate() {
            let room = self.group_in_flight(key.group) < self.group(key.group).capacity;
            if !Self::open(key, now_ms) || !room {
                continue;
            }
            // Fewest in flight; then refused longest ago (never refused first); then lowest index.
            let better = best.is_none_or(|(_, held)| {
                (key.in_flight, key.refused_at_ms) < (held.in_flight, held.refused_at_ms)
            });
            if better {
                best = Some((index, *key));
            }
        }
        let Some((index, _)) = best else {
            return Choice::Busy;
        };
        let Some(key) = self.keys.get_mut(index) else {
            return Choice::Busy;
        };
        key.in_flight = key.in_flight.saturating_add(1);
        let chosen = KeyId(u8::try_from(index).unwrap_or(0));
        let first = self.group_of(chosen);
        debug_assert!(self.group_in_flight(first) <= self.group(first).capacity);
        Choice::Key(chosen)
    }

    /// A call through `id` ended. Returns what it taught, if anything.
    pub fn done(&mut self, id: KeyId, outcome: Outcome, now_ms: u64) -> Option<Learned> {
        self.debug_check();
        let first = self.group_of(id);
        let in_flight = self.group_in_flight(first);
        debug_assert!(self.key(id).in_flight > 0, "done for a call that was never chosen");
        let learned = match outcome {
            Outcome::Success => {
                self.succeeded(id, in_flight >= self.group(first).capacity);
                None
            }
            Outcome::Refused { retry_after_ms } => self.refused(id, retry_after_ms, now_ms),
            Outcome::Dead => {
                if let Some(key) = self.keys.get_mut(id.at()) {
                    key.dead_until_ms = now_ms.saturating_add(DEAD_MS);
                }
                None
            }
            Outcome::Failed => None,
        };
        if let Some(key) = self.keys.get_mut(id.at()) {
            key.in_flight = key.in_flight.saturating_sub(1);
        }
        self.debug_check();
        learned
    }

    fn succeeded(&mut self, id: KeyId, full: bool) {
        let first = usize::from(self.group_of(id));
        if let Some(key) = self.keys.get_mut(id.at()) {
            key.backoff_ms = 0;
        }
        let capacity_max = self.capacity_max;
        let Some(group) = self.groups.get_mut(first) else { return };
        if !full {
            return;
        }
        group.full_successes = group.full_successes.saturating_add(1);
        if group.full_successes >= GROW_AFTER {
            group.full_successes = 0;
            group.capacity = group.capacity.saturating_add(1).min(capacity_max);
        }
    }

    fn refused(&mut self, id: KeyId, retry_after_ms: Option<u64>, now_ms: u64) -> Option<Learned> {
        let first = self.group_of(id);
        let carrying = self.group_in_flight(first);
        let capacity = self.group(first).capacity;
        if let Some(group) = self.groups.get_mut(usize::from(first)) {
            group.capacity = (group.capacity / 2).max(1);
            group.full_successes = 0;
        }
        if let Some(key) = self.keys.get_mut(id.at()) {
            let backoff = key.backoff_ms.clamp(BACKOFF_FIRST_MS, BACKOFF_MAX_MS);
            let wait = retry_after_ms.map_or(backoff, |after| after.min(BACKOFF_MAX_MS));
            // Never shorter than a cooldown already running: a later refusal of a call that was
            // in flight with a shorter Retry-After must not reopen the key early (Codex pass 7).
            key.closed_until_ms = key.closed_until_ms.max(now_ms.saturating_add(wait));
            key.backoff_ms = backoff.saturating_mul(2).min(BACKOFF_MAX_MS);
            key.refused_at_ms = Some(now_ms);
            key.refused_carrying = carrying;
            key.refused_capacity = capacity;
        }
        self.correlate(id, now_ms)
    }

    /// Notes the refusal of `id` against every key of another group refused within a second, when
    /// the two groups, each at its own refusal, carried less together than they could: refusals
    /// that load does not explain. Merges a pair seen [`MERGE_AFTER`] times.
    fn correlate(&mut self, id: KeyId, now_ms: u64) -> Option<Learned> {
        let mine = self.group_of(id);
        let me = self.key(id);
        for other in 0..self.keys.len() {
            let other = KeyId(u8::try_from(other).unwrap_or(0));
            let theirs = self.group_of(other);
            let them = self.key(other);
            let Some(refused_at) = them.refused_at_ms else { continue };
            if theirs == mine || now_ms.abs_diff(refused_at) > CORRELATED_WITHIN_MS {
                continue;
            }
            let carried = me.refused_carrying.saturating_add(them.refused_carrying);
            let could = me.refused_capacity.saturating_add(them.refused_capacity);
            if carried >= could {
                continue;
            }
            if self.note_pair(id, other, now_ms) {
                return Some(self.merge(id, other));
            }
        }
        None
    }

    /// Records a correlated refusal of the pair; whether it now has [`MERGE_AFTER`] in the window.
    fn note_pair(&mut self, a: KeyId, b: KeyId, now_ms: u64) -> bool {
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        let Some(times) =
            self.pairs.get_mut(low.at().saturating_mul(KEYS_MAX).saturating_add(high.at()))
        else {
            return false;
        };
        // An empty slot first (`None` orders below every time), else the oldest.
        let oldest = times.iter_mut().min_by_key(|time| **time);
        if let Some(slot) = oldest {
            *slot = Some(now_ms);
        }
        let recent =
            times.iter().flatten().filter(|time| now_ms.saturating_sub(**time) <= MERGE_WINDOW_MS);
        recent.count() >= MERGE_AFTER
    }

    /// Joins the group of `b` into the group of `a` (under the lower of their first keys).
    fn merge(&mut self, a: KeyId, b: KeyId) -> Learned {
        let (ga, gb) = (self.group_of(a), self.group_of(b));
        let (kept, joined) = if ga < gb { (ga, gb) } else { (gb, ga) };
        let capacity = self.group(kept).capacity.max(self.group(joined).capacity);
        for key in self.keys.iter_mut().filter(|key| key.group == joined) {
            key.group = kept;
        }
        if let Some(group) = self.groups.get_mut(usize::from(kept)) {
            *group = Group { capacity, full_successes: 0 };
        }
        if let Some(group) = self.groups.get_mut(usize::from(joined)) {
            *group = Group::default();
        }
        // Every record is spent: the groups changed, so the next merge needs evidence of its own.
        self.pairs = [[None; MERGE_AFTER]; KEYS_MAX * KEYS_MAX];
        self.debug_check();
        Learned::Merged { kept: KeyId(kept), joined: KeyId(joined), capacity }
    }

    /// The groups, lowest first key first.
    pub fn groups(&self, now_ms: u64) -> Vec<GroupView> {
        let mut views = Vec::new();
        for (index, key) in self.keys.iter().enumerate() {
            if usize::from(key.group) != index {
                continue;
            }
            let members = || self.keys.iter().filter(|other| other.group == key.group);
            let keys = u8::try_from(members().count()).unwrap_or(u8::MAX);
            let dead = members().filter(|other| !Self::live(other, now_ms)).count();
            let open = members().any(|other| Self::open(other, now_ms));
            let reopens = members()
                .filter(|other| Self::live(other, now_ms))
                .map(|other| other.closed_until_ms);
            views.push(GroupView {
                first: KeyId(key.group),
                keys,
                keys_dead: u8::try_from(dead).unwrap_or(u8::MAX),
                capacity: self.group(key.group).capacity,
                in_flight: self.group_in_flight(key.group),
                closed_until_ms: if open { 0 } else { reopens.min().unwrap_or(0) },
            });
        }
        views
    }

    /// The group of `id` as `sn46-meta` reports it.
    pub fn group_view(&self, id: KeyId, now_ms: u64) -> Option<GroupView> {
        let first = self.group_of(id);
        self.groups(now_ms).into_iter().find(|view| view.first.get() == first)
    }

    pub fn debug_check(&self) {
        debug_assert!(!self.keys.is_empty() && self.keys.len() <= KEYS_MAX);
        debug_assert!(self.capacity_max <= CAPACITY_CEILING);
        for (index, key) in self.keys.iter().enumerate() {
            debug_assert!(usize::from(key.group) <= index, "a group is named by its lowest key");
            let first = self.keys.get(usize::from(key.group));
            debug_assert!(first.is_some_and(|first| first.group == key.group));
            let group = self.group(key.group);
            debug_assert!((1..=self.capacity_max).contains(&group.capacity));
            debug_assert!(key.backoff_ms <= BACKOFF_MAX_MS);
        }
    }
}
