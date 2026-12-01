//! The proxy's trust: payee from a forwarded snapshot, revocations, and the envelope check.
#![cfg(feature = "dev")]

use hyper::HeaderMap;
use sn46_hop::accept::Refusal;
use sn46_hop::crypto::sha256;
use sn46_hop::http::{ENVELOPE_HEADER, SIGNATURE_HEADER, hex};
use sn46_hop::kit::{House, KIT_ROUTER, Kit, Seeds, sample_os};
use sn46_proxy::admit::admit;
use sn46_proxy::trust::{Holder, acceptor, apply_snapshot, payee_in};
use sn46_types::attest::{Envelope, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Hotkey, Payee, Provider, ProxyIdentity, RateVersion, RequestId, SlotNo,
    UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

const NOW: UnixSecs = UnixSecs::new(1_800_000_000);
const ME: ProxyIdentity = ProxyIdentity([7; 32]);
const BODY: &[u8] = br#"{"model":"deepseek-ai/DeepSeek-V4.1-Flash-1017","messages":[]}"#;

fn kit() -> Kit {
    Kit::new(&Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] }, NOW)
        .unwrap()
}

fn house_snapshot(kit: &Kit, version: u64) -> Vec<u8> {
    let house = House {
        version,
        now: NOW,
        endpoint: "https://127.0.0.1:18443",
        providers: &[Provider::Engy],
        os: sample_os(1),
        image: [2; 32],
    };
    kit.house_snapshot(&house).unwrap().to_bytes()
}

fn envelope(request: u128, payee: Payee) -> Envelope {
    Envelope {
        destination: ME,
        route: Route::ChatCompletions,
        request: RequestId::from_random(request),
        attempt: AttemptNo::FIRST,
        slot: SlotNo::new(1).unwrap(),
        limit_tokens: 16,
        stream: true,
        hedge: false,
        body_sha256: sha256(BODY),
        expires_at: UnixSecs::new(NOW.get() + 30),
        payee,
        billing: Billing {
            customer: CustomerId::new(9),
            rate: RateVersion::new(1),
            funding: Funding::Cash,
            router: KIT_ROUTER,
            prompt_bound: 20,
        },
    }
}

fn headers(kit: &Kit, envelope: &Envelope) -> HeaderMap {
    let bytes = envelope.to_bytes();
    let mut h = HeaderMap::new();
    h.insert(ENVELOPE_HEADER, hex(&bytes).parse().unwrap());
    h.insert(SIGNATURE_HEADER, hex(&kit.router_key.sign(&bytes)).parse().unwrap());
    h
}

#[test]
fn a_house_snapshot_makes_the_proxy_the_house_and_an_older_one_is_stale() {
    let kit = kit();
    let shards = acceptor(ME, kit.root_public()).unwrap();
    let me = Hotkey::from_public_key([5; 32]);
    let root = kit.root_public();
    let holder = Holder { shards: &shards, root: &root, hotkey: &me };
    let applied = apply_snapshot(holder, &house_snapshot(&kit, 3), 0, NOW).unwrap();
    assert_eq!((applied.version, applied.payee), (3, Some(Payee::House)));
    assert!(matches!(
        apply_snapshot(holder, &house_snapshot(&kit, 3), 3, NOW),
        Err(sn46_hop::signed::OpenError::Stale { .. })
    ));
    let other = Kit::new(&Seeds::random().unwrap(), NOW).unwrap();
    let other_root = other.root_public();
    let wrong = Holder { root: &other_root, ..holder };
    assert!(apply_snapshot(wrong, &house_snapshot(&kit, 4), 3, NOW).is_err());
}

#[test]
fn an_envelope_passes_once_and_every_listed_fault_is_refused() {
    let kit = kit();
    let shards = acceptor(ME, kit.root_public()).unwrap();
    let chain = (kit.issuer, kit.router);
    let good = envelope(1, Payee::House);
    // Before any snapshot the proxy does not know its payee: refused.
    assert_eq!(admit(&shards, Some(&chain), &headers(&kit, &good), BODY, NOW), Err(Refusal::Payee));
    shards.set_payee(Payee::House);
    assert_eq!(admit(&shards, Some(&chain), &headers(&kit, &good), BODY, NOW), Ok(good));
    let replay = admit(&shards, Some(&chain), &headers(&kit, &good), BODY, NOW);
    assert_eq!(replay, Err(Refusal::Replay));
    let elsewhere = Envelope { destination: ProxyIdentity([8; 32]), ..envelope(2, Payee::House) };
    assert_eq!(
        admit(&shards, Some(&chain), &headers(&kit, &elsewhere), BODY, NOW),
        Err(Refusal::Destination)
    );
    let expired =
        Envelope { expires_at: UnixSecs::new(NOW.get() - 1), ..envelope(3, Payee::House) };
    assert_eq!(
        admit(&shards, Some(&chain), &headers(&kit, &expired), BODY, NOW),
        Err(Refusal::Expired)
    );
    let other_payee = envelope(4, Payee::Uid(sn46_types::ids::Uid::new(9)));
    assert_eq!(
        admit(&shards, Some(&chain), &headers(&kit, &other_payee), BODY, NOW),
        Err(Refusal::Payee)
    );
    assert_eq!(
        admit(&shards, Some(&chain), &headers(&kit, &envelope(5, Payee::House)), b"{}", NOW),
        Err(Refusal::Body)
    );
    assert!(matches!(
        admit(&shards, None, &headers(&kit, &envelope(6, Payee::House)), BODY, NOW),
        Err(Refusal::Delegation(_))
    ));
    assert_eq!(admit(&shards, Some(&chain), &HeaderMap::new(), BODY, NOW), Err(Refusal::Malformed));
}

/// Niki, 1 Dec (issue 06): a router's envelope lives 60 s, and a proxy whose clock runs up to
/// `CLOCK_SKEW_SECS` behind the router's still takes it.
#[test]
fn an_envelope_lives_60_s_and_a_clock_a_little_behind_still_takes_it() {
    use sn46_proxy::trust::{CLOCK_SKEW_SECS, ENVELOPE_LIFE_SECS};
    let kit = kit();
    let chain = (kit.issuer, kit.router);
    // A fresh acceptor each time: its replay cache's clock never runs back.
    let admit_at = |expires_in: u32, now: u32| {
        let shards = acceptor(ME, kit.root_public()).unwrap();
        shards.set_payee(Payee::House);
        let envelope = Envelope {
            expires_at: UnixSecs::new(NOW.get() + expires_in),
            ..envelope(1, Payee::House)
        };
        let headers = headers(&kit, &envelope);
        admit(&shards, Some(&chain), &headers, BODY, UnixSecs::new(now)).map(|_| ())
    };
    assert_eq!(ENVELOPE_LIFE_SECS, 60);
    let read_for_45_s = NOW.get() + 45;
    assert_eq!(admit_at(ENVELOPE_LIFE_SECS, read_for_45_s), Ok(()), "a 45 s upload is in time");
    assert_eq!(admit_at(ENVELOPE_LIFE_SECS, NOW.get() + 60), Err(Refusal::Expired));
    let router_ahead = ENVELOPE_LIFE_SECS + CLOCK_SKEW_SECS;
    assert_eq!(admit_at(router_ahead, NOW.get()), Ok(()), "a proxy clock 10 s behind");
    assert_eq!(admit_at(router_ahead + 1, NOW.get()), Err(Refusal::TooFarAhead));
}

#[test]
fn a_miner_listed_by_hotkey_is_paid_to_its_uid() {
    use sn46_types::snapshot::{Endpoint, PolicyId, ProxyEntry, Snapshot, SnapshotParts};
    let kit = kit();
    let me = Hotkey::from_public_key([5; 32]);
    let parts = |proxies| SnapshotParts {
        version: 1,
        issued_at: NOW,
        proxies,
        policies: vec![sn46_types::snapshot::Policy {
            id: PolicyId::new(1),
            dev: true,
            os: vec![sample_os(1)],
            images: vec![[2; 32]],
            accept_out_of_date_for_secs: 0,
            reattest_every_secs: 300,
        }],
        whitelist: Vec::new(),
        excluded: Vec::new(),
        rates: Vec::new(),
        speed: Vec::new(),
        revocations: kit.revocations.clone(),
    };
    let miner = ProxyEntry::Miner {
        hotkey: me,
        uid: sn46_types::ids::Uid::new(12),
        coldkey: sn46_types::ids::Coldkey::from_public_key([6; 32]),
        endpoint: Endpoint::new("https://miner.example:8443").unwrap(),
        policy: PolicyId::new(1),
    };
    let house = ProxyEntry::House {
        endpoint: Endpoint::new("https://house.example:8443").unwrap(),
        policy: PolicyId::new(1),
    };
    let snapshot = Snapshot::new(parts(vec![house.clone(), miner])).unwrap();
    assert_eq!(payee_in(&snapshot, &me), Some(Payee::Uid(sn46_types::ids::Uid::new(12))));
    let snapshot = Snapshot::new(parts(vec![house])).unwrap();
    assert_eq!(payee_in(&snapshot, &me), Some(Payee::House));
}
