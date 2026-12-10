//! `/v1/state`, the completion memory, and an attempt whose hop is lost mid-answer.
#![cfg(feature = "dev")]

mod common;

use std::time::Duration;

use http_body_util::BodyExt;
use sn46_groups::{KeyId, SLOW_CUT_AT};
use sn46_hop::format::{CompletionStatus, CompletionsPage, CompletionsQuery, Refused};
use sn46_hop::http::hex;
use sn46_hop::kit::{House, KIT_ROUTER, Kit, Seeds, sample_os};
use sn46_proxy::devclient::{Client, attempt_headers};
use sn46_proxy::upstream::group_id;
use sn46_types::attest::{Envelope, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Model, Payee, Provider, ProxyIdentity, RateVersion, RequestId,
    RouterInstance, SlotNo, UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

const BODY: &[u8] =
    br#"{"model":"deepseek-ai/DeepSeek-V4.1-Flash-1017","messages":[],"stream":true}"#;

fn now() -> UnixSecs {
    sn46_proxy::clock::now_secs()
}

fn envelope(to: ProxyIdentity, request: u128) -> Envelope {
    Envelope {
        destination: to,
        route: Route::ChatCompletions,
        request: RequestId::from_random(request),
        attempt: AttemptNo::FIRST,
        slot: SlotNo::new(group_id(Provider::Fake, KeyId::new(0).unwrap())).unwrap(),
        limit_tokens: 64,
        stream: true,
        hedge: false,
        body_sha256: sn46_proxy::devclient::body_hash(BODY),
        expires_at: UnixSecs::new(now().get() + 30),
        payee: Payee::House,
        billing: Billing {
            customer: CustomerId::new(7),
            rate: RateVersion::new(1),
            funding: Funding::Cash,
            router: KIT_ROUTER,
            prompt_bound: 40,
        },
    }
}

async fn ready(kit: &Kit, addr: std::net::SocketAddr) -> Client {
    let mut client = Client::connect(addr).await.unwrap();
    assert_eq!(client.present(&kit.issuer, &kit.router).await.unwrap(), 204);
    let house = House {
        version: 1,
        now: now(),
        endpoint: "https://127.0.0.1:8443",
        providers: &[Provider::Fake],
        os: sample_os(1),
        image: [2; 32],
    };
    assert_eq!(client.snapshot(kit.house_snapshot(&house).unwrap().to_bytes()).await.unwrap(), 204);
    client
}

fn query(to: ProxyIdentity, router: RouterInstance) -> CompletionsQuery {
    CompletionsQuery {
        router,
        since_ms: 0,
        after: None,
        destination: to,
        expires_at: UnixSecs::new(now().get() + 30),
    }
}

#[tokio::test]
async fn state_lists_the_groups_and_the_memory_keeps_complete_and_lost_attempts() {
    let kit = Kit::new(&Seeds::random().unwrap(), now()).unwrap();
    let fake = common::fake(&[("SN46_FAKE_TOKENS", "40"), ("SN46_FAKE_TOKEN_MS", "50")]);
    let vars =
        [("SN46_KEYS_FAKE", "fake-key-0001".to_owned()), ("SN46_FAKE_URL", fake.url.clone())];
    let proxy = common::proxy(&hex(&kit.root_public()), &vars);
    let mut client = ready(&kit, proxy.addr).await;
    let me = ProxyIdentity(client.peer_spki);
    let state = client.state().await.unwrap().unwrap();
    assert_eq!(state.groups.len(), 1);
    assert_eq!(state.groups[0].provider, Provider::Fake);
    assert_eq!(state.groups[0].id, group_id(Provider::Fake, KeyId::new(0).unwrap()));
    assert_eq!(state.hotkey.map(|h| h.to_string()).as_deref(), Some(common::HOTKEY));
    // One whole answer.
    assert_eq!(client.attempt(&kit.router_key, &envelope(me, 1), BODY).await.unwrap().status, 200);
    // One the router walks away from after the first bytes: its connection closes mid-answer.
    let mut leaving = Client::connect(proxy.addr).await.unwrap();
    assert_eq!(leaving.present(&kit.issuer, &kit.router).await.unwrap(), 204);
    let headers = attempt_headers(&kit.router_key, &envelope(me, 2));
    let (status, mut body) = leaving
        .open(sn46_hop::http::PATH_CHAT, &headers, bytes::Bytes::from_static(BODY))
        .await
        .unwrap();
    assert_eq!(status, 200);
    let _ = body.frame().await;
    drop(body);
    drop(leaving);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let page = client.completions(&kit.router_key, &query(me, KIT_ROUTER)).await.unwrap();
    assert_eq!(page.status, 200);
    let page = CompletionsPage::from_body(&page.body).unwrap();
    let status_of = |request: u128| {
        page.entries.iter().find(|e| e.request == RequestId::from_random(request)).map(|e| e.status)
    };
    assert_eq!(status_of(1), Some(CompletionStatus::Complete));
    assert_eq!(status_of(2), Some(CompletionStatus::RouterGone));
    let lost = page.entries.iter().find(|e| e.request == RequestId::from_random(2)).unwrap();
    assert!(lost.own_output < 40, "cancelled before the end: {}", lost.own_output);
    let line = proxy.logged("AttemptCancelled").unwrap();
    let ids = format!("rid={} attempt=1 slot=", RequestId::from_random(2));
    let bytes = format!("stage=answer bytes={} elapsed_ms=", BODY.len());
    assert!(line.contains(&ids) && line.contains(&bytes), "issue 07: {line}");
    // Another router's query, and a query for another proxy, get nothing.
    let foreign =
        client.completions(&kit.router_key, &query(me, RouterInstance::new(9))).await.unwrap();
    assert!(matches!(Refused::from_body(&foreign.body), Ok(Refused::Envelope { .. })));
    let elsewhere =
        client.completions(&kit.router_key, &query(ProxyIdentity([3; 32]), KIT_ROUTER)).await;
    assert!(matches!(Refused::from_body(&elsewhere.unwrap().body), Ok(Refused::Envelope { .. })));
}

#[tokio::test]
async fn a_router_leaving_a_json_attempt_before_any_token_is_noticed_at_once() {
    let kit = Kit::new(&Seeds::random().unwrap(), now()).unwrap();
    // The provider takes a minute and a half to its first token.
    let fake = common::fake(&[("SN46_FAKE_TTFT_MS", "90000")]);
    let vars =
        [("SN46_KEYS_FAKE", "fake-key-0001".to_owned()), ("SN46_FAKE_URL", fake.url.clone())];
    let proxy = common::proxy(&hex(&kit.root_public()), &vars);
    let mut client = ready(&kit, proxy.addr).await;
    let me = ProxyIdentity(client.peer_spki);
    let mut leaving = Client::connect(proxy.addr).await.unwrap();
    assert_eq!(leaving.present(&kit.issuer, &kit.router).await.unwrap(), 204);
    let json = Envelope { stream: false, ..envelope(me, 3) };
    let headers = attempt_headers(&kit.router_key, &json);
    let (status, body) = leaving
        .open(sn46_hop::http::PATH_CHAT, &headers, bytes::Bytes::from_static(BODY))
        .await
        .unwrap();
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(body);
    drop(leaving);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let page = client.completions(&kit.router_key, &query(me, KIT_ROUTER)).await.unwrap();
    let page = CompletionsPage::from_body(&page.body).unwrap();
    let entry = page.entries.iter().find(|e| e.request == RequestId::from_random(3));
    assert_eq!(entry.map(|e| e.status), Some(CompletionStatus::RouterGone), "{page:?}");
    let state = client.state().await.unwrap().unwrap();
    assert_eq!(state.groups[0].in_flight, 0, "the group's slot is free again");
}

fn page_status(page: &CompletionsPage, request: u128) -> Option<CompletionStatus> {
    page.entries.iter().find(|e| e.request == RequestId::from_random(request)).map(|e| e.status)
}

async fn setup(fake_vars: &[(&str, &str)]) -> (Kit, common::Fake, common::Proxy, Client) {
    let kit = Kit::new(&Seeds::random().unwrap(), now()).unwrap();
    let fake = common::fake(fake_vars);
    let vars =
        [("SN46_KEYS_FAKE", "fake-key-0001".to_owned()), ("SN46_FAKE_URL", fake.url.clone())];
    let proxy = common::proxy(&hex(&kit.root_public()), &vars);
    let client = ready(&kit, proxy.addr).await;
    (kit, fake, proxy, client)
}

#[tokio::test]
async fn a_router_leaving_before_the_provider_answers_frees_the_key_and_is_remembered() {
    // The provider takes three seconds to its headers; the router gives up after a third of one.
    let (kit, _fake, proxy, mut client) = setup(&[("SN46_FAKE_HEADERS_MS", "3000")]).await;
    let me = ProxyIdentity(client.peer_spki);
    let mut leaving = Client::connect(proxy.addr).await.unwrap();
    assert_eq!(leaving.present(&kit.issuer, &kit.router).await.unwrap(), 204);
    let headers = attempt_headers(&kit.router_key, &envelope(me, 4));
    let gave_up = tokio::time::timeout(
        Duration::from_millis(300),
        leaving.open(sn46_hop::http::PATH_CHAT, &headers, bytes::Bytes::from_static(BODY)),
    )
    .await;
    assert!(gave_up.is_err(), "no headers within 300 ms");
    drop(leaving);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let state = client.state().await.unwrap().unwrap();
    assert_eq!(state.groups[0].in_flight, 0, "the key's slot came back");
    let page = client.completions(&kit.router_key, &query(me, KIT_ROUTER)).await.unwrap();
    let page = CompletionsPage::from_body(&page.body).unwrap();
    assert_eq!(page_status(&page, 4), Some(CompletionStatus::RouterGone));
    let line = proxy.logged("AttemptCancelled").unwrap();
    let ids = format!("rid={} attempt=1 slot=", RequestId::from_random(4));
    let bytes = format!("stage=provider bytes={} elapsed_ms=", BODY.len());
    assert!(line.contains(&ids) && line.contains(&bytes), "issue 07: {line}");
    let elapsed_ms: u32 = line.rsplit("elapsed_ms=").next().unwrap().parse().unwrap();
    assert!((300..3_000).contains(&elapsed_ms), "cancelled after 300 ms: {line}");
}

#[tokio::test]
async fn a_cut_or_errored_generation_is_remembered_as_failed() {
    for (vars, request) in [
        (&[("SN46_FAKE_CUT_PERCENT", "100"), ("SN46_FAKE_TOKEN_MS", "1")][..], 5u128),
        (&[("SN46_FAKE_FINISH", "error"), ("SN46_FAKE_TOKEN_MS", "1")][..], 6u128),
    ] {
        let (kit, _fake, _proxy, mut client) = setup(vars).await;
        let me = ProxyIdentity(client.peer_spki);
        let answer = client.attempt(&kit.router_key, &envelope(me, request), BODY).await.unwrap();
        let meta = sn46_proxy::devclient::read_hop(&answer.body).meta.unwrap();
        assert!(!meta.complete, "{vars:?}: not a whole generation");
        let page = client.completions(&kit.router_key, &query(me, KIT_ROUTER)).await.unwrap();
        let page = CompletionsPage::from_body(&page.body).unwrap();
        assert_eq!(page_status(&page, request), Some(CompletionStatus::Failed), "{vars:?}");
    }
}

#[tokio::test]
async fn a_stream_ended_by_done_without_a_finish_reason_is_complete_and_rated_by_its_tokens() {
    // Ten tokens 10 ms apart, no finish reason, the usage a second and a half later, then [DONE].
    let vars =
        [("SN46_FAKE_FINISH", "none"), ("SN46_FAKE_TOKENS", "10"), ("SN46_FAKE_USAGE_MS", "1500")];
    let (kit, _fake, _proxy, mut client) = setup(&vars).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer = client.attempt(&kit.router_key, &envelope(me, 7), BODY).await.unwrap();
    let meta = sn46_proxy::devclient::read_hop(&answer.body).meta.unwrap();
    assert!(meta.complete, "[DONE] ends a generation (Totals::complete)");
    assert!(
        meta.timings.tokens_per_sec > 30,
        "rated by its tokens: {}",
        meta.timings.tokens_per_sec
    );
    let page = client.completions(&kit.router_key, &query(me, KIT_ROUTER)).await.unwrap();
    let page = CompletionsPage::from_body(&page.body).unwrap();
    assert_eq!(page_status(&page, 7), Some(CompletionStatus::Complete));
}

#[tokio::test]
async fn a_provider_that_packs_tokens_into_events_is_rated_by_its_tokens_not_its_events() {
    // 64 tokens, eight to a chunk, chunks 20 ms apart: 56 after the first chunk over 140 ms is
    // 400 a second; counting chunks read 7 over 140 ms, 50 a second (production, 8 Dec).
    let vars = [
        ("SN46_FAKE_TOKENS", "64"),
        ("SN46_FAKE_TOKENS_PER_EVENT", "8"),
        ("SN46_FAKE_TOKEN_MS", "20"),
        ("SN46_FAKE_REASONING", "0"),
    ];
    let (kit, _fake, _proxy, mut client) = setup(&vars).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer = client.attempt(&kit.router_key, &envelope(me, 8), BODY).await.unwrap();
    let meta = sn46_proxy::devclient::read_hop(&answer.body).meta.unwrap();
    let rate = meta.timings.tokens_per_sec;
    // Scheduling only stretches the span, so the rate can come out lower, never higher.
    assert!((250..=410).contains(&rate), "rated by its tokens: {rate}");
}

/// A proxy on the fake provider with `proxy_vars` added, its snapshot carrying a card per model.
async fn four_models(
    fake_vars: &[(&str, &str)],
    proxy_vars: &[(&str, String)],
) -> (Kit, common::Fake, common::Proxy, Client) {
    let kit = Kit::new(&Seeds::random().unwrap(), now()).unwrap();
    let fake = common::fake(fake_vars);
    let mut vars =
        vec![("SN46_KEYS_FAKE", "fake-key-0001".to_owned()), ("SN46_FAKE_URL", fake.url.clone())];
    vars.extend_from_slice(proxy_vars);
    let proxy = common::proxy(&hex(&kit.root_public()), &vars);
    let mut client = Client::connect(proxy.addr).await.unwrap();
    assert_eq!(client.present(&kit.issuer, &kit.router).await.unwrap(), 204);
    assert_eq!(client.snapshot(common::four_models(&kit, 1)).await.unwrap(), 204);
    (kit, fake, proxy, client)
}

fn models_of(state: &sn46_hop::format::State) -> Vec<Model> {
    state.groups[0].models.iter().map(|m| m.model).collect()
}

#[tokio::test]
async fn state_lists_each_model_a_group_serves_with_its_own_capacity() {
    let (_kit, _fake, _proxy, mut client) = four_models(&[], &[]).await;
    let state = client.state().await.unwrap().unwrap();
    assert!(state.reads_multimodel);
    assert_eq!(state.groups.len(), 1, "one key, one group");
    assert_eq!(models_of(&state), Model::ALL, "every model of the fake's row");
    let group = &state.groups[0];
    // Every group starts at its provider's maximum, the fake's the ceiling of 512.
    assert!(group.models.iter().all(|m| m.capacity == 512 && m.in_flight == 0));
    assert_eq!(group.capacity, 4 * 512, "the group's capacity is its models' total");
    // The miner names two: only they are served.
    let named = [("SN46_MODELS_FAKE", "kimi-k3.1-pro,deepseek-v4.1-flash-1017".to_owned())];
    let (_kit, _fake, _proxy, mut client) = four_models(&[], &named).await;
    let state = client.state().await.unwrap().unwrap();
    assert_eq!(models_of(&state), [Model::DeepSeekV41Flash, Model::KimiK31Pro]);
}

#[tokio::test]
async fn a_model_the_boot_probe_finds_unserved_is_left_out_and_the_others_serve() {
    let fake_vars = [("SN46_FAKE_MISSING", "qwen3.8-27b"), ("SN46_FAKE_TOKEN_MS", "1")];
    let (kit, fake, proxy, mut client) = four_models(&fake_vars, &[]).await;
    let line = proxy.logged("ProviderError").unwrap();
    assert!(line.contains("provider=fake status=404"), "{line}");
    assert!(line.contains("probe qwen3.8-27b refused: left out"), "{line}");
    let state = client.state().await.unwrap().unwrap();
    let others = [Model::DeepSeekV41Flash, Model::Glm53Flash, Model::KimiK31Pro];
    assert_eq!(models_of(&state), others);
    let me = ProxyIdentity(client.peer_spki);
    let before = common::requests(&fake);
    let qwen = br#"{"model":"Qwen/Qwen3.8-27B","messages":[{"role":"user","content":"hi"}]}"#;
    let asked = model_envelope(me, 20, Model::Qwen38_27b, qwen);
    let refused = client.attempt(&kit.router_key, &asked, qwen).await.unwrap();
    assert_eq!(
        Refused::from_body(&refused.body).unwrap(),
        Refused::NoKey { provider: Provider::Fake }
    );
    assert_eq!(common::requests(&fake), before, "no provider call for a model left out");
    let glm = br#"{"model":"glm-5.3-flash","messages":[{"role":"user","content":"hi"}]}"#;
    let asked = model_envelope(me, 21, Model::Glm53Flash, glm);
    let served = client.attempt(&kit.router_key, &asked, glm).await.unwrap();
    assert_eq!(served.status, 200);
    let meta = sn46_proxy::devclient::read_hop(&served.body).meta.unwrap();
    assert!(meta.complete && meta.usage.unwrap().reasoning > 0, "GLM thinks");
}

fn model_envelope(to: ProxyIdentity, request: u128, model: Model, body: &[u8]) -> Envelope {
    let mut envelope = envelope(to, request);
    envelope.body_sha256 = sn46_proxy::devclient::body_hash(body);
    envelope.billing.rate = common::rate_of(model);
    envelope
}

fn deepseek_capacity(state: &sn46_hop::format::State) -> u32 {
    let models = &state.groups[0].models;
    models.iter().find(|m| m.model == Model::DeepSeekV41Flash).map(|m| m.capacity).unwrap()
}

/// A second router connection, ready to send an attempt.
async fn second(kit: &Kit, proxy: &common::Proxy) -> Client {
    let mut other = Client::connect(proxy.addr).await.unwrap();
    assert_eq!(other.present(&kit.issuer, &kit.router).await.unwrap(), 204);
    other
}

/// Sends `envelope`'s attempt on a second connection and reads its whole answer in a task.
async fn in_background(
    kit: &Kit,
    proxy: &common::Proxy,
    envelope: &Envelope,
) -> tokio::task::JoinHandle<bytes::Bytes> {
    let mut other = second(kit, proxy).await;
    let headers = attempt_headers(&kit.router_key, envelope);
    tokio::spawn(async move {
        let path = sn46_hop::http::PATH_CHAT;
        let (status, body) =
            other.open(path, &headers, bytes::Bytes::from_static(BODY)).await.unwrap();
        assert_eq!(status, 200);
        body.collect().await.unwrap().to_bytes()
    })
}

/// [`SLOW_CUT_AT`] attempts in the background, request ids from `first`: one late call alone is
/// no queue, this many are.
async fn queued(
    kit: &Kit,
    proxy: &common::Proxy,
    envelope: impl Fn(u128) -> Envelope,
    first: u128,
) -> Vec<tokio::task::JoinHandle<bytes::Bytes>> {
    let mut calls = Vec::new();
    for request in first..first + u128::from(SLOW_CUT_AT) {
        calls.push(in_background(kit, proxy, &envelope(request)).await);
    }
    calls
}

/// A provider 30.3 s to its first token, then 30 tokens 100 ms apart: past the 30 s bound of a
/// short prompt, while the answer is still streaming at 31 s.
const QUEUED: [(&str, &str); 3] =
    [("SN46_FAKE_TTFT_MS", "30300"), ("SN46_FAKE_TOKENS", "30"), ("SN46_FAKE_TOKEN_MS", "100")];

#[tokio::test]
async fn a_provider_that_queues_calls_is_cut_at_their_first_tokens() {
    let (kit, _fake, proxy, mut client) = setup(&QUEUED).await;
    let me = ProxyIdentity(client.peer_spki);
    assert_eq!(deepseek_capacity(&client.state().await.unwrap().unwrap()), 512, "at its maximum");
    let calls = queued(&kit, &proxy, |r| envelope(me, r), 20).await;
    tokio::time::sleep(Duration::from_millis(31_000)).await;
    let state = client.state().await.unwrap().unwrap();
    assert_eq!(state.groups[0].in_flight, SLOW_CUT_AT, "still streaming");
    assert_eq!(deepseek_capacity(&state), 256, "a slow cut takes at most half");
    for call in calls {
        call.await.unwrap();
    }
    let line = proxy.logged("GroupCapacityChanged").unwrap();
    assert!(line.contains("before=512 capacity=256 in_flight=5 reason=slow"), "{line}");
}

#[tokio::test]
async fn one_queued_call_cuts_nothing() {
    let (kit, _fake, proxy, mut client) = setup(&QUEUED).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer = in_background(&kit, &proxy, &envelope(me, 26)).await.await.unwrap();
    assert!(sn46_proxy::devclient::read_hop(&answer).meta.unwrap().complete);
    assert_eq!(deepseek_capacity(&client.state().await.unwrap().unwrap()), 512, "no cut");
}

#[tokio::test]
async fn a_provider_twenty_seconds_to_its_first_token_keeps_its_capacity() {
    let (kit, _fake, proxy, mut client) = setup(&[("SN46_FAKE_TTFT_MS", "20000")]).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer = in_background(&kit, &proxy, &envelope(me, 25)).await.await.unwrap();
    assert!(sn46_proxy::devclient::read_hop(&answer).meta.unwrap().complete);
    assert_eq!(deepseek_capacity(&client.state().await.unwrap().unwrap()), 512, "no cut");
}

#[tokio::test]
async fn a_cached_prompt_slow_to_start_is_cut_when_its_usage_comes() {
    let (kit, _fake, proxy, mut client) = setup(&QUEUED).await;
    let me = ProxyIdentity(client.peer_spki);
    // The router's bound says 100,000 tokens: 40 s to read them is no queue. The provider's usage
    // then says it read about twenty: 30.3 s was.
    let long = |request| {
        let long = envelope(me, request);
        Envelope { billing: Billing { prompt_bound: 100_000, ..long.billing }, ..long }
    };
    let calls = queued(&kit, &proxy, long, 30).await;
    tokio::time::sleep(Duration::from_millis(31_000)).await;
    let state = client.state().await.unwrap().unwrap();
    assert_eq!((state.groups[0].in_flight, deepseek_capacity(&state)), (SLOW_CUT_AT, 512));
    for call in calls {
        let answer = call.await.unwrap();
        assert!(sn46_proxy::devclient::read_hop(&answer).meta.unwrap().complete);
    }
    assert_eq!(deepseek_capacity(&client.state().await.unwrap().unwrap()), 256);
}

#[tokio::test]
async fn a_router_leaving_a_call_queued_past_its_bound_cuts_the_group() {
    let (kit, _fake, proxy, mut client) = setup(&[("SN46_FAKE_TTFT_MS", "90000")]).await;
    let me = ProxyIdentity(client.peer_spki);
    let mut leaving = Vec::new();
    for request in 40..40 + u128::from(SLOW_CUT_AT) {
        let mut router = second(&kit, &proxy).await;
        let headers = attempt_headers(&kit.router_key, &envelope(me, request));
        let (status, body) = router
            .open(sn46_hop::http::PATH_CHAT, &headers, bytes::Bytes::from_static(BODY))
            .await
            .unwrap();
        assert_eq!(status, 200);
        leaving.push((router, body));
    }
    tokio::time::sleep(Duration::from_millis(30_300)).await;
    drop(leaving);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let state = client.state().await.unwrap().unwrap();
    assert_eq!((state.groups[0].in_flight, deepseek_capacity(&state)), (0, 256));
}

#[tokio::test]
async fn a_call_still_queued_at_its_bound_is_judged_then() {
    // 33 s to the first token: the group is cut at the 30 s bound, while the calls wait.
    let (kit, _fake, proxy, mut client) = setup(&[("SN46_FAKE_TTFT_MS", "33000")]).await;
    let me = ProxyIdentity(client.peer_spki);
    let calls = queued(&kit, &proxy, |r| envelope(me, r), 50).await;
    tokio::time::sleep(Duration::from_millis(30_800)).await;
    let state = client.state().await.unwrap().unwrap();
    let cut = (state.groups[0].in_flight, deepseek_capacity(&state));
    assert_eq!(cut, (SLOW_CUT_AT, 256), "cut while waiting");
    for call in calls {
        call.await.unwrap();
    }
    let line = proxy.logged("GroupCapacityChanged").unwrap();
    assert!(line.contains("reason=slow"), "{line}");
}

#[tokio::test]
async fn a_busy_refusal_names_the_group_of_the_slot_it_was_sent_to() {
    let kit = Kit::new(&Seeds::random().unwrap(), now()).unwrap();
    let fake = common::fake(&[("SN46_FAKE_BUSY_PERCENT", "100")]);
    let keys = "fake-key-0001,fake-key-0002".to_owned();
    let vars = [("SN46_KEYS_FAKE", keys), ("SN46_FAKE_URL", fake.url.clone())];
    let proxy = common::proxy(&hex(&kit.root_public()), &vars);
    let mut client = ready(&kit, proxy.addr).await;
    let me = ProxyIdentity(client.peer_spki);
    // Both keys refused by the provider and closed for its Retry-After: the proxy is busy.
    for request in [30, 31] {
        client.attempt(&kit.router_key, &envelope(me, request), BODY).await.unwrap();
    }
    // Both groups carry nothing: the fullest would be the last; the router asked for the first.
    let first = SlotNo::new(group_id(Provider::Fake, KeyId::new(0).unwrap())).unwrap();
    let to_first = Envelope { slot: first, ..envelope(me, 32) };
    let answer = client.attempt(&kit.router_key, &to_first, BODY).await.unwrap();
    let Ok(Refused::Busy { group }) = Refused::from_body(&answer.body) else {
        panic!("{:?}", String::from_utf8_lossy(&answer.body))
    };
    assert_eq!(group.id, first.get(), "the slot's own group, for the router to put on it");
    assert!(group.in_flight < group.capacity, "closed keys, not a full group");
}
