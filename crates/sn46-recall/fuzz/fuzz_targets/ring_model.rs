//! The ring against a plain list, on any sequence of records and page queries: the same entries in the same
//! order, the same cursor, the same count of evictions, never another router's entry, never more than the ring
//! holds.
#![no_main]
use std::collections::VecDeque;

use libfuzzer_sys::fuzz_target;
use sn46_hop::format::{COMPLETIONS_PAGE_MAX, CompletionStatus};
use sn46_log::trace::ProxyTimings;
use sn46_recall::{KEEP_MS, Recall, Served, entry};
use sn46_types::attest::{Envelope, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Payee, Provider, ProxyIdentity, RateVersion, RequestId, RouterInstance, SlotNo, Uid,
    UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

fn envelope(id: u128, router: u16) -> Envelope {
    Envelope {
        destination: ProxyIdentity([1; 32]),
        route: Route::ChatCompletions,
        request: RequestId::from_random(id),
        attempt: AttemptNo::from_wire(1).unwrap(),
        slot: SlotNo::new(1).unwrap(),
        limit_tokens: 64,
        stream: true,
        hedge: false,
        body_sha256: [0; 32],
        expires_at: UnixSecs::new(1),
        payee: Payee::Uid(Uid::new(1)),
        billing: Billing {
            customer: CustomerId::new(1),
            rate: RateVersion::new(1),
            funding: Funding::Cash,
            router: RouterInstance::new(router),
            prompt_bound: 1,
        },
    }
}

fn served() -> Served {
    Served {
        provider: Provider::DeepInfra,
        group: 0,
        usage: None,
        own_output: 0,
        raw_model: None,
        status: CompletionStatus::Failed,
        timings: ProxyTimings::default(),
    }
}

fuzz_target!(|data: &[u8]| {
    let [capacity, ops @ ..] = data else { return };
    let capacity = usize::from(*capacity % 32) + 1;
    let mut recall = Recall::new(capacity).unwrap();
    // (seq, id, router, finished_at)
    let mut model: VecDeque<(u64, u128, u16, u64)> = VecDeque::new();
    let (mut next_seq, mut evicted, mut now, mut id) = (0u64, 0u64, 0u64, 0u128);
    for op in ops.chunks(3) {
        let (kind, a, b) = (op[0], op.get(1).copied().unwrap_or(0), op.get(2).copied().unwrap_or(0));
        match kind % 3 {
            0 => {
                let router = u16::from(a % 3) + 1;
                // Finish times may step back (a clock step): order is by finish, not by time.
                let at = now.saturating_sub(u64::from(b) * 10);
                assert_eq!(recall.record(entry(&envelope(id, router), served(), at)), next_seq);
                if model.len() == capacity {
                    model.pop_front();
                    evicted += 1;
                }
                model.push_back((next_seq, id, router, at));
                next_seq += 1;
                id += 1;
            }
            1 => {
                let router = RouterInstance::new(u16::from(a % 4) + 1);
                let since = now.saturating_sub(u64::from(b) * 1_000);
                let after = (kind & 4 == 4).then(|| next_seq.saturating_sub(u64::from(a % 16) + 1));
                let got = recall.page(router, since, after, now);
                let wanted: Vec<_> = model
                    .iter()
                    .filter(|(seq, _, r, at)| {
                        after.is_none_or(|after| *seq > after)
                            && *r == router.get()
                            && *at >= since
                            && now.saturating_sub(*at) <= KEEP_MS
                    })
                    .collect();
                let take = wanted.len().min(COMPLETIONS_PAGE_MAX);
                let got_ids: Vec<u128> = got.entries.iter().map(|e| u128::from_be_bytes(e.request.to_bytes())).collect();
                let want_ids: Vec<u128> = wanted[..take].iter().map(|(_, id, _, _)| *id).collect();
                assert_eq!(got_ids, want_ids);
                let next = (wanted.len() > take).then(|| wanted[take - 1].0);
                assert_eq!(got.next, next);
                assert!(got.entries.iter().all(|e| e.billing.router == router));
            }
            _ => now += u64::from(a) * u64::from(b) * 1_000,
        }
        assert_eq!(recall.evicted(), evicted);
        assert!(recall.len() <= capacity);
    }
});
