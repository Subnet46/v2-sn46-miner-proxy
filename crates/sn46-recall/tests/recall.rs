//! The completion memory (P0 §3): fixed memory, eviction order, paging, another router's entries,
//! a lost hop, and the envelope's bounds carried (S3).

use sn46_hop::format::{COMPLETIONS_PAGE_MAX, CompletionStatus, HopUsage};
use sn46_log::trace::ProxyTimings;
use sn46_recall::{KEEP_MS, Recall, RecallError, Served, entry};
use sn46_types::attest::{Envelope, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Payee, Provider, ProxyIdentity, RateVersion, RequestId, RouterInstance,
    SlotNo, Uid, UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

fn envelope(id: u128, router: u16) -> Envelope {
    Envelope {
        destination: ProxyIdentity([1; 32]),
        route: Route::ChatCompletions,
        request: RequestId::from_random(id),
        attempt: AttemptNo::from_wire(1).unwrap(),
        slot: SlotNo::new(3).unwrap(),
        limit_tokens: 256,
        stream: true,
        hedge: false,
        body_sha256: [0; 32],
        expires_at: UnixSecs::new(1_800_000_000),
        payee: Payee::Uid(Uid::new(7)),
        billing: Billing {
            customer: CustomerId::new(9),
            rate: RateVersion::new(1),
            funding: Funding::Cash,
            router: RouterInstance::new(router),
            prompt_bound: 1_200,
        },
    }
}

fn served(status: CompletionStatus, usage: Option<HopUsage>, own_output: u64) -> Served {
    Served {
        provider: Provider::Surplus,
        group: 2,
        usage,
        own_output,
        raw_model: Some("deepseek-v4.1-flash-1017".into()),
        status,
        timings: ProxyTimings::default(),
    }
}

fn done(recall: &mut Recall, id: u128, router: u16, at: u64) -> u64 {
    let usage = HopUsage { prompt: 1_000, cached: 0, output: 40 };
    recall.record(entry(
        &envelope(id, router),
        served(CompletionStatus::Complete, Some(usage), 40),
        at,
    ))
}

fn ids(page: &sn46_hop::format::CompletionsPage) -> Vec<u128> {
    page.entries.iter().map(|e| u128::from_be_bytes(e.request.to_bytes())).collect()
}

#[test]
fn an_entry_carries_the_envelopes_bounds_and_billing() {
    let e = entry(&envelope(5, 1), served(CompletionStatus::Complete, None, 3), 77);
    assert_eq!(e.limit_tokens, 256, "S3: a recovered attempt is paid at most up to the limit");
    assert_eq!(e.billing.prompt_bound, 1_200);
    assert_eq!(e.billing.router, RouterInstance::new(1));
    assert_eq!((e.slot, e.payee), (SlotNo::new(3).unwrap(), Payee::Uid(Uid::new(7))));
    assert_eq!(
        (e.provider, e.group, e.own_output, e.finished_at_ms),
        (Provider::Surplus, 2, 3, 77)
    );
}

#[test]
fn a_lost_hop_is_remembered_as_router_gone_with_the_usage_so_far() {
    let mut recall = Recall::new(8).unwrap();
    let partial = HopUsage { prompt: 1_000, cached: 200, output: 12 };
    let gone = entry(&envelope(1, 1), served(CompletionStatus::RouterGone, Some(partial), 12), 10);
    recall.record(gone);
    let page = recall.page(RouterInstance::new(1), 0, None, 10);
    assert_eq!(page.entries[0].status, CompletionStatus::RouterGone);
    assert_eq!(page.entries[0].usage, Some(partial));
    assert_eq!(page.entries[0].own_output, 12);
}

#[test]
fn memory_is_fixed_and_the_oldest_goes_first() {
    let mut recall = Recall::new(3).unwrap();
    for id in 1..=5 {
        done(&mut recall, id, 1, id as u64);
    }
    assert_eq!(recall.len(), 3, "never more than the ring holds");
    assert_eq!(recall.evicted(), 2);
    assert_eq!(ids(&recall.page(RouterInstance::new(1), 0, None, 5)), [3, 4, 5]);
    // A cursor into what was evicted starts at the oldest held.
    assert_eq!(ids(&recall.page(RouterInstance::new(1), 0, Some(0), 5)), [3, 4, 5]);
}

#[test]
fn pages_hold_at_most_a_thousand_and_the_cursor_walks_them_all() {
    let mut recall = Recall::new(2_600).unwrap();
    for id in 0..2_500u128 {
        done(&mut recall, id, 1, 100);
    }
    let mut seen = Vec::new();
    let mut after = None;
    let mut pages = 0;
    loop {
        let page = recall.page(RouterInstance::new(1), 0, after, 100);
        assert!(page.entries.len() <= COMPLETIONS_PAGE_MAX);
        page.to_body().expect("a page the hop format accepts");
        seen.extend(ids(&page));
        pages += 1;
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, (0..2_500).collect::<Vec<_>>(), "every entry once, in order");
}

#[test]
fn another_routers_entries_are_never_answered() {
    let mut recall = Recall::new(16).unwrap();
    done(&mut recall, 1, 1, 10);
    done(&mut recall, 2, 2, 10);
    done(&mut recall, 3, 1, 10);
    assert_eq!(ids(&recall.page(RouterInstance::new(1), 0, None, 10)), [1, 3]);
    assert_eq!(ids(&recall.page(RouterInstance::new(2), 0, None, 10)), [2]);
    assert!(recall.page(RouterInstance::new(3), 0, None, 10).entries.is_empty());
}

#[test]
fn since_and_age_bound_what_is_answered() {
    let mut recall = Recall::new(16).unwrap();
    done(&mut recall, 1, 1, 1_000);
    done(&mut recall, 2, 1, 5_000);
    assert_eq!(ids(&recall.page(RouterInstance::new(1), 2_000, None, 5_000)), [2]);
    assert_eq!(ids(&recall.page(RouterInstance::new(1), 0, None, 1_000 + KEEP_MS)), [1, 2]);
    assert_eq!(
        ids(&recall.page(RouterInstance::new(1), 0, None, 1_001 + KEEP_MS)),
        [2],
        "aged out"
    );
}

#[test]
fn a_ring_cannot_be_built_empty_or_unbounded() {
    assert_eq!(Recall::new(0).unwrap_err(), RecallError::Capacity);
    assert_eq!(Recall::new(sn46_recall::CAPACITY_MAX + 1).unwrap_err(), RecallError::Capacity);
}

#[test]
fn recording_into_the_largest_ring_takes_constant_time() {
    // Codex gate pass 1: a debug check that counted the ring scanned a million slots per record.
    let mut recall = Recall::new(sn46_recall::CAPACITY_MAX).unwrap();
    let started = std::time::Instant::now();
    for id in 0..2_000u128 {
        done(&mut recall, id, 1, 10);
    }
    assert!(started.elapsed().as_millis() < 2_000, "took {:?}", started.elapsed());
    assert_eq!(recall.len(), 2_000);
}
