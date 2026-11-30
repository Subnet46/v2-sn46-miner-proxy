//! The pool against a reference written apart from it, on any sequence of choices, outcomes and time
//! steps. After every step: the same choice, the same groups (keys, dead keys, capacity, load, when
//! closed), and capacity between 1 and the provider's maximum. Also: a chosen key was open, alive and
//! had room in its group; merges happen only where the reference saw three correlated refusals.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_groups::{Choice, GroupView, KeyId, Learned, Outcome, Pool};

#[derive(Clone, Copy, Default)]
struct K {
    group: usize,
    in_flight: u32,
    closed_until: u64,
    backoff: u64,
    refused_at: Option<u64>,
    snap: (u32, u32),
    dead_until: u64,
}

struct Model {
    keys: Vec<K>,
    cap: [u32; 8],
    streak: [u32; 8],
    max: u32,
    pairs: Vec<Vec<u64>>,
}

impl Model {
    fn load(&self, g: usize) -> u32 {
        self.keys.iter().filter(|k| k.group == g).map(|k| k.in_flight).sum()
    }
    fn choose(&mut self, now: u64) -> Choice {
        if self.keys.iter().all(|k| k.dead_until > now) {
            return Choice::NoLiveKey;
        }
        let eligible = (0..self.keys.len()).filter(|&i| {
            let k = self.keys[i];
            k.dead_until <= now && k.closed_until <= now && self.load(k.group) < self.cap[k.group]
        });
        let Some(i) = eligible.min_by_key(|&i| (self.keys[i].in_flight, self.keys[i].refused_at, i)) else {
            return Choice::Busy;
        };
        self.keys[i].in_flight += 1;
        Choice::Key(KeyId::new(i as u8).unwrap())
    }
    fn done(&mut self, i: usize, outcome: Outcome, now: u64) -> Option<Learned> {
        let g = self.keys[i].group;
        let mut learned = None;
        match outcome {
            Outcome::Success => {
                self.keys[i].backoff = 0;
                if self.load(g) >= self.cap[g] {
                    self.streak[g] += 1;
                    if self.streak[g] >= 32 {
                        self.streak[g] = 0;
                        self.cap[g] = (self.cap[g] + 1).min(self.max);
                    }
                }
            }
            Outcome::Refused { retry_after_ms } => {
                let snap = (self.load(g), self.cap[g]);
                self.cap[g] = (self.cap[g] / 2).max(1);
                self.streak[g] = 0;
                let k = &mut self.keys[i];
                let backoff = k.backoff.clamp(2_000, 60_000);
                k.closed_until = k.closed_until.max(now + retry_after_ms.map_or(backoff, |r| r.min(60_000)));
                k.backoff = (backoff * 2).min(60_000);
                k.refused_at = Some(now);
                k.snap = snap;
                learned = self.correlate(i, now);
            }
            Outcome::Dead => self.keys[i].dead_until = now + 600_000,
            Outcome::Failed => {}
        }
        self.keys[i].in_flight -= 1;
        learned
    }
    fn correlate(&mut self, i: usize, now: u64) -> Option<Learned> {
        for o in 0..self.keys.len() {
            let (me, them) = (self.keys[i], self.keys[o]);
            let Some(at) = them.refused_at else { continue };
            if them.group == me.group || now.abs_diff(at) > 1_000 || me.snap.0 + them.snap.0 >= me.snap.1 + them.snap.1 {
                continue;
            }
            let pair = i.min(o) * 8 + i.max(o);
            let times = &mut self.pairs[pair];
            if times.len() == 3 {
                let oldest = (0..3).min_by_key(|&s| times[s]).unwrap();
                times.remove(oldest);
            }
            times.push(now);
            if times.iter().filter(|&&t| now - t <= 600_000).count() >= 3 {
                let (kept, joined) = (me.group.min(them.group), me.group.max(them.group));
                let capacity = self.cap[kept].max(self.cap[joined]);
                self.keys.iter_mut().filter(|k| k.group == joined).for_each(|k| k.group = kept);
                (self.cap[kept], self.streak[kept]) = (capacity, 0);
                self.pairs.iter_mut().for_each(Vec::clear);
                let id = |g: usize| KeyId::new(g as u8).unwrap();
                return Some(Learned::Merged { kept: id(kept), joined: id(joined), capacity });
            }
        }
        None
    }
    fn groups(&self, now: u64) -> Vec<GroupView> {
        (0..self.keys.len())
            .filter(|&i| self.keys[i].group == i)
            .map(|g| {
                let members: Vec<K> = self.keys.iter().copied().filter(|k| k.group == g).collect();
                let live: Vec<K> = members.iter().copied().filter(|k| k.dead_until <= now).collect();
                let open = live.iter().any(|k| k.closed_until <= now);
                GroupView {
                    first: KeyId::new(g as u8).unwrap(),
                    keys: members.len() as u8,
                    keys_dead: (members.len() - live.len()) as u8,
                    capacity: self.cap[g],
                    in_flight: self.load(g),
                    closed_until_ms: if open { 0 } else { live.iter().map(|k| k.closed_until).min().unwrap_or(0) },
                }
            })
            .collect()
    }
}

fuzz_target!(|data: &[u8]| {
    let [keys, start, max, ops @ ..] = data else { return };
    let keys = usize::from(keys % 8) + 1;
    let max = u32::from(*max % 64) + 1;
    let start = u32::from(*start) % max + 1;
    let mut pool = Pool::new(keys, start, max).unwrap();
    let mut model = Model {
        keys: (0..keys).map(|i| K { group: i, ..K::default() }).collect(),
        cap: [start; 8],
        streak: [0; 8],
        max,
        pairs: vec![Vec::new(); 64],
    };
    let mut outstanding: Vec<KeyId> = Vec::new();
    let mut now: u64 = 0;
    for op in ops.chunks(2) {
        let (kind, arg) = (op[0], op.get(1).copied().unwrap_or(0));
        match kind % 4 {
            0 | 1 => {
                let got = pool.choose(now);
                assert_eq!(got, model.choose(now));
                if let Choice::Key(id) = got {
                    outstanding.push(id);
                }
            }
            2 if !outstanding.is_empty() => {
                let id = outstanding.swap_remove(usize::from(arg) % outstanding.len());
                let outcome = match (kind >> 2) % 6 {
                    0 | 1 => Outcome::Success,
                    2 => Outcome::Refused { retry_after_ms: None },
                    3 => Outcome::Refused { retry_after_ms: Some(u64::from(arg) * 500) },
                    4 => Outcome::Dead,
                    _ => Outcome::Failed,
                };
                assert_eq!(pool.done(id, outcome, now), model.done(usize::from(id.get()), outcome, now));
            }
            _ => now += u64::from(arg) * u64::from(kind >> 2) * 37,
        }
        let groups = pool.groups(now);
        assert_eq!(groups, model.groups(now));
        for g in &groups {
            assert!((1..=max).contains(&g.capacity));
        }
        let held: u32 = groups.iter().map(|g| g.in_flight).sum();
        assert_eq!(held as usize, outstanding.len());
    }
});
