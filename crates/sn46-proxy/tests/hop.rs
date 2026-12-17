//! The proxy end to end: the dev binary, the fake provider, and a router side built from sn46-hop
//! and the dev key kit. Attestation is checked when the dstack simulator runs.
#![cfg(feature = "dev")]

mod common;

use std::time::Duration;

use sn46_groups::KeyId;
use sn46_hop::format::{CompletionStatus, EnvelopeWord};
use sn46_hop::head::{Head, ProxyWhy};
use sn46_hop::http::{ATTEST_DOMAIN, hex, report_data};
use sn46_hop::kit::{House, KIT_ROUTER, Kit, Seeds, sample_os};
use sn46_proxy::devclient::{Answer, Client, read_hop};
use sn46_proxy::upstream::group_id;
use sn46_types::attest::{Envelope, EnvelopeError, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Hotkey, Model, Payee, Provider, ProxyIdentity, RateVersion, RequestId,
    SlotNo, UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::trust::{RevocationList, SignedRevocations};
use sn46_types::upstream::Billing;

const BODY: &[u8] = br#"{"model":"deepseek-ai/DeepSeek-V4.1-Flash-1017","messages":[{"role":"user","content":"hi"}],"stream":true}"#;

fn now() -> UnixSecs {
    sn46_proxy::clock::now_secs()
}

fn kit_at(now: UnixSecs) -> Kit {
    Kit::new(&Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] }, now)
        .unwrap()
}

fn snapshot(kit: &Kit, version: u64) -> Vec<u8> {
    let house = House {
        version,
        now: now(),
        endpoint: "https://127.0.0.1:8443",
        providers: &[Provider::Fake],
        os: sample_os(1),
        image: [2; 32],
    };
    kit.house_snapshot(&house).unwrap().to_bytes()
}

fn fake_slot() -> SlotNo {
    SlotNo::new(group_id(Provider::Fake, KeyId::new(0).unwrap())).unwrap()
}

fn envelope(to: ProxyIdentity, request: u128, stream: bool, body: &[u8]) -> Envelope {
    Envelope {
        destination: to,
        route: Route::ChatCompletions,
        request: RequestId::from_random(request),
        attempt: AttemptNo::FIRST,
        slot: fake_slot(),
        limit_tokens: 64,
        stream,
        hedge: false,
        body_sha256: sn46_proxy::devclient::body_hash(body),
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

struct Stack {
    _fake: common::Fake,
    proxy: common::Proxy,
    kit: Kit,
}

fn stack(fake_vars: &[(&str, &str)], kit: Kit) -> Stack {
    let fake = common::fake(fake_vars);
    let root = hex(&kit.root_public());
    let vars =
        [("SN46_KEYS_FAKE", "fake-key-0001".to_owned()), ("SN46_FAKE_URL", fake.url.clone())];
    let proxy = common::proxy(&root, &vars);
    Stack { _fake: fake, proxy, kit }
}

async fn ready(stack: &Stack) -> Client {
    let mut client = match Client::connect(stack.proxy.addr).await {
        Ok(client) => client,
        Err(e) => panic!("connect {}: {e:?}", stack.proxy.addr),
    };
    assert_eq!(client.present(&stack.kit.issuer, &stack.kit.router).await.unwrap(), 204);
    assert_eq!(client.snapshot(snapshot(&stack.kit, 1)).await.unwrap(), 204);
    client
}

/// The envelope refusal `answer` is, read as a router reads it: by its status and its body.
fn word(answer: &Answer) -> EnvelopeWord {
    match Head::from_response(answer.status, &answer.body).unwrap() {
        Head::Envelope { error } => error,
        other => panic!("not an envelope refusal: {other:?}"),
    }
}

fn is(error: EnvelopeError) -> EnvelopeWord {
    EnvelopeWord::from(error)
}

#[tokio::test]
async fn a_streamed_and_a_json_answer_come_back_with_first_data_and_meta() {
    let stack = stack(&[("SN46_FAKE_TOKENS", "5"), ("SN46_FAKE_TOKEN_MS", "1")], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer =
        client.attempt(&stack.kit.router_key, &envelope(me, 1, true, BODY), BODY).await.unwrap();
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    let read = read_hop(&answer.body);
    assert!(read.first && !read.broken_comment);
    let contents = read.data.iter().filter(|d| d.windows(9).any(|w| w == b"\"content\"")).count();
    assert_eq!(contents, 5, "{read:?}");
    assert_eq!(read.data.last().map(Vec::as_slice), Some(&b"[DONE]"[..]));
    let meta = read.meta.unwrap();
    assert_eq!(meta.usage.unwrap().output, 5);
    assert!(meta.complete);
    assert!(
        read.data.iter().all(|d| !d.windows(4).any(|w| w == b"fake")),
        "the provider's id is ours"
    );
    let json = envelope(me, 2, false, BODY);
    let answer = client.attempt(&stack.kit.router_key, &json, BODY).await.unwrap();
    let read = read_hop(&answer.body);
    assert_eq!(read.data.len(), 1, "one document: {read:?}");
    let doc: serde_json::Value = serde_json::from_slice(&read.data[0]).unwrap();
    assert_eq!(doc["object"], "chat.completion");
    assert_eq!(doc["model"], "deepseek-ai/DeepSeek-V4.1-Flash-1017");
    assert!(read.first && read.meta.is_some());
}

#[tokio::test]
async fn replays_strangers_and_expired_envelopes_are_refused() {
    let stack = stack(&[("SN46_FAKE_TOKEN_MS", "1")], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let key = &stack.kit.router_key;
    let good = envelope(me, 10, true, BODY);
    assert_eq!(client.attempt(key, &good, BODY).await.unwrap().status, 200);
    let again = client.attempt(key, &good, BODY).await.unwrap();
    assert_eq!((again.status, word(&again)), (403, is(EnvelopeError::Replay)));
    let elsewhere =
        Envelope { destination: ProxyIdentity([9; 32]), ..envelope(me, 11, true, BODY) };
    assert_eq!(
        word(&client.attempt(key, &elsewhere, BODY).await.unwrap()),
        is(EnvelopeError::Destination)
    );
    let expired =
        Envelope { expires_at: UnixSecs::new(now().get() - 1), ..envelope(me, 12, true, BODY) };
    assert_eq!(
        word(&client.attempt(key, &expired, BODY).await.unwrap()),
        is(EnvelopeError::Expired)
    );
    let other_hotkey = Envelope {
        payee: Payee::Uid(sn46_types::ids::Uid::new(9)),
        ..envelope(me, 13, true, BODY)
    };
    assert_eq!(
        word(&client.attempt(key, &other_hotkey, BODY).await.unwrap()),
        is(EnvelopeError::Payee)
    );
    let stranger = sn46_hop::crypto::SigningKey::from_seed(&[42; 32]).unwrap();
    let forged = client.attempt(&stranger, &envelope(me, 14, true, BODY), BODY).await.unwrap();
    assert_eq!(word(&forged), is(EnvelopeError::Signature));
}

#[tokio::test]
async fn a_revoked_delegation_is_refused_on_the_next_envelope_of_an_open_connection() {
    let mut kit = kit_at(now());
    let stack = stack(&[("SN46_FAKE_TOKEN_MS", "1")], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    assert_eq!(
        client.attempt(&kit.router_key, &envelope(me, 20, true, BODY), BODY).await.unwrap().status,
        200
    );
    let list = RevocationList::new(2, vec![kit.router_key.public_key()]).unwrap();
    kit.revocations = SignedRevocations { signature: kit.issuer_key.sign(&list.to_bytes()), list };
    assert_eq!(client.snapshot(snapshot(&kit, 2)).await.unwrap(), 204);
    let after = client.attempt(&kit.router_key, &envelope(me, 21, true, BODY), BODY).await.unwrap();
    assert_eq!(word(&after), is(EnvelopeError::Delegation));
}

#[tokio::test]
async fn an_expired_delegation_is_refused_on_an_open_connection() {
    // A kit made almost seven days ago: its router delegation ends in two seconds.
    let lifetime = sn46_types::trust::DelegationKind::Router.lifetime_secs_max();
    let made = UnixSecs::new(now().get() - u32::try_from(lifetime).unwrap() + 2);
    let stack = stack(&[("SN46_FAKE_TOKEN_MS", "1")], kit_at(made));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    assert_eq!(
        client
            .attempt(&stack.kit.router_key, &envelope(me, 30, true, BODY), BODY)
            .await
            .unwrap()
            .status,
        200
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let late =
        client.attempt(&stack.kit.router_key, &envelope(me, 31, true, BODY), BODY).await.unwrap();
    assert_eq!(word(&late), is(EnvelopeError::Delegation));
}

#[tokio::test]
async fn too_large_no_key_and_provider_faults_are_typed() {
    let stack = stack(&[("SN46_FAKE_FAIL_PERCENT", "100")], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let key = &stack.kit.router_key;
    let fault = client.attempt(key, &envelope(me, 40, true, BODY), BODY).await.unwrap();
    let fault = Head::from_response(fault.status, &fault.body);
    assert!(matches!(fault, Ok(Head::Provider { status: 500, .. })), "{fault:?}");
    let head = br#"{"model":"deepseek-v4.1-flash-1017","messages":[],"pad":""#;
    let big = [head.as_slice(), &vec![b'a'; 5_000_000], b"\"}"].concat();
    let too_large = client.attempt(key, &envelope(me, 41, true, &big), &big).await.unwrap();
    let limit = sn46_providers::entry(Provider::Fake).unwrap().body_bytes_max;
    assert_eq!(
        Head::from_response(too_large.status, &too_large.body),
        Ok(Head::TooLarge { limit: u64::from(limit) })
    );
    let deepinfra = SlotNo::new(group_id(Provider::DeepInfra, KeyId::new(0).unwrap())).unwrap();
    let elsewhere = Envelope { slot: deepinfra, ..envelope(me, 42, true, BODY) };
    let no_key = client.attempt(key, &elsewhere, BODY).await.unwrap();
    assert_eq!(
        Head::from_response(no_key.status, &no_key.body),
        Ok(Head::NoKey { provider: Provider::DeepInfra })
    );
}

/// A body the router signed and the proxy cannot read as a chat request was answered as a
/// provider's 400, which the router gave the customer as an invalid parameter.
#[tokio::test]
async fn a_proxys_own_refusal_is_never_the_customers_parameter() {
    let stack = stack(&[], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let key = &stack.kit.router_key;
    let unreadable = Ok(Head::ProxyFault { why: ProxyWhy::RequestUnreadable });
    // The boot probes run beside the listener: once per model (one key), then nothing more.
    let probes = sn46_providers::entry(Provider::Fake).unwrap().models.len() as u64;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while common::requests(&stack._fake) < probes {
        assert!(std::time::Instant::now() < deadline, "the boot probes did not all ask");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = common::requests(&stack._fake);
    assert_eq!(before, probes, "only the probes have asked");
    let not_an_object: &[u8] = b"[]";
    let two_choices: &[u8] = br#"{"model":"deepseek-ai/DeepSeek-V4.1-Flash-1017","n":2}"#;
    for (request, body) in [(50, not_an_object), (51, two_choices)] {
        let answer = client.attempt(key, &envelope(me, request, true, body), body).await.unwrap();
        assert_eq!(answer.status, 500, "{:?}", answer.body);
        assert_eq!(Head::from_response(answer.status, &answer.body), unreadable);
    }
    assert_eq!(common::requests(&stack._fake), before, "no provider was called");
}

#[tokio::test]
async fn the_attestation_binds_the_pinned_key_the_nonce_and_the_hotkey() {
    if common::simulator().is_none() {
        eprintln!("SKIPPED: no dstack simulator socket");
        return;
    }
    let stack = stack(&[], kit_at(now()));
    let mut client = Client::connect(stack.proxy.addr).await.unwrap();
    let nonce = [7u8; 32];
    let doc = client.attestation(&nonce).await.unwrap().expect("an attestation");
    let raw: Vec<u8> = (0..doc.quote.len() / 2)
        .map(|i| u8::from_str_radix(&doc.quote[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let hotkey: Hotkey = common::HOTKEY.parse().unwrap();
    let expected = report_data(&client.peer_spki, &nonce, &hotkey);
    assert_eq!(&raw[568..632], &expected[..], "the quote's report data is the binding");
    let other = Hotkey::from_public_key([1; 32]);
    assert_ne!(
        report_data(&client.peer_spki, &nonce, &other),
        expected,
        "another hotkey does not match"
    );
    assert_eq!(doc.hotkey, hotkey);
    assert!(!doc.compose.is_empty() && ATTEST_DOMAIN.starts_with(b"sn46/"));
}

#[tokio::test]
async fn a_restarted_proxy_refuses_the_old_identity_and_serves_a_re_attested_client() {
    let kit = kit_at(now());
    let mut stack = stack(&[("SN46_FAKE_TOKEN_MS", "1")], kit);
    let mut client = ready(&stack).await;
    let old = ProxyIdentity(client.peer_spki);
    assert_eq!(
        client
            .attempt(&stack.kit.router_key, &envelope(old, 50, true, BODY), BODY)
            .await
            .unwrap()
            .status,
        200
    );
    let root = hex(&stack.kit.root_public());
    let fake_url = stack._fake.url.clone();
    let addr = stack.proxy.addr;
    let _ = stack.proxy.child.kill();
    let _ = stack.proxy.child.wait();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_sn46-proxy"));
    command
        .env_clear()
        .env("SN46_HOTKEY", common::HOTKEY)
        .env("SN46_LISTEN", addr.to_string())
        .env("SN46_DEV_ROOT", &root)
        .env("SN46_DSTACK_SOCKET", "/nonexistent")
        .env("SN46_KEYS_FAKE", "fake-key-0001")
        .env("SN46_FAKE_URL", &fake_url)
        .stdout(std::process::Stdio::null());
    stack.proxy.child = command.spawn().unwrap();
    assert!(common::settled(&mut stack.proxy.child, addr.port()), "the restarted proxy serves");
    let mut fresh = ready(&stack).await;
    let new = ProxyIdentity(fresh.peer_spki);
    assert_ne!(new, old, "a new boot key");
    let stale =
        fresh.attempt(&stack.kit.router_key, &envelope(old, 51, true, BODY), BODY).await.unwrap();
    assert_eq!(word(&stale), is(EnvelopeError::Destination));
    let ok =
        fresh.attempt(&stack.kit.router_key, &envelope(new, 52, true, BODY), BODY).await.unwrap();
    assert_eq!(ok.status, 200);
    let _ = CompletionStatus::Complete;
}

#[tokio::test]
async fn a_provider_ending_with_finish_reason_error_says_so_in_the_meta() {
    let stack = stack(&[("SN46_FAKE_TOKEN_MS", "1"), ("SN46_FAKE_FINISH", "error")], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer =
        client.attempt(&stack.kit.router_key, &envelope(me, 60, true, BODY), BODY).await.unwrap();
    let read = read_hop(&answer.body);
    let meta = read.meta.expect("a meta line");
    assert_eq!(meta.finish.as_deref(), Some("error"), "C8: the router bills by it");
    let customer: String =
        read.data.iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect();
    assert!(
        !customer.contains("\"error\""),
        "the customer never sees the provider's word: {customer}"
    );
    let ok = stack_finish_length().await;
    assert_eq!(ok.as_deref(), Some("length"));
}

async fn stack_finish_length() -> Option<String> {
    let stack = stack(&[("SN46_FAKE_TOKEN_MS", "1")], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer =
        client.attempt(&stack.kit.router_key, &envelope(me, 61, true, BODY), BODY).await.unwrap();
    read_hop(&answer.body).meta.and_then(|m| m.finish)
}

#[tokio::test]
async fn peers_that_reset_at_once_do_not_stop_the_server() {
    let stack = stack(&[("SN46_FAKE_TOKEN_MS", "1")], kit_at(now()));
    for _ in 0..200 {
        let tcp = tokio::net::TcpStream::connect(stack.proxy.addr).await.unwrap();
        tcp.set_linger(Some(Duration::ZERO)).unwrap();
        drop(tcp);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let answer =
        client.attempt(&stack.kit.router_key, &envelope(me, 70, true, BODY), BODY).await.unwrap();
    assert_eq!(answer.status, 200);
}

#[tokio::test]
async fn a_newer_snapshot_without_this_proxy_stops_its_envelopes() {
    use sn46_types::snapshot::{Snapshot, SnapshotParts};
    let stack = stack(&[("SN46_FAKE_TOKEN_MS", "1")], kit_at(now()));
    let mut client = ready(&stack).await;
    let me = ProxyIdentity(client.peer_spki);
    let key = &stack.kit.router_key;
    assert_eq!(client.attempt(key, &envelope(me, 80, true, BODY), BODY).await.unwrap().status, 200);
    // Version 2 names no proxy at all: neither this miner nor a house.
    let parts = SnapshotParts {
        version: 2,
        issued_at: now(),
        proxies: Vec::new(),
        policies: Vec::new(),
        whitelist: Vec::new(),
        excluded: Vec::new(),
        rates: Vec::new(),
        speed: Vec::new(),
        revocations: stack.kit.revocations.clone(),
    };
    let bytes = Snapshot::new(parts).unwrap().to_bytes();
    let signed = sn46_hop::signed::SignedSnapshot {
        issuer: stack.kit.issuer,
        control: stack.kit.control,
        signature: stack.kit.control_key.sign(&bytes),
        bytes,
    };
    assert_eq!(client.snapshot(signed.to_bytes()).await.unwrap(), 204);
    let after = client.attempt(key, &envelope(me, 81, true, BODY), BODY).await.unwrap();
    assert_eq!(word(&after), is(EnvelopeError::Payee), "fail closed");
}

/// A stack whose snapshot carries a card per model (rate version = model code).
async fn four_model_stack(fake_vars: &[(&str, &str)]) -> (Stack, Client) {
    let stack = stack(fake_vars, kit_at(now()));
    let mut client = Client::connect(stack.proxy.addr).await.unwrap();
    assert_eq!(client.present(&stack.kit.issuer, &stack.kit.router).await.unwrap(), 204);
    assert_eq!(client.snapshot(common::four_models(&stack.kit, 1)).await.unwrap(), 204);
    (stack, client)
}

fn for_model(to: ProxyIdentity, request: u128, model: Model, body: &[u8]) -> Envelope {
    let mut envelope = envelope(to, request, true, body);
    envelope.billing.rate = common::rate_of(model);
    envelope
}

const KIMI: &[u8] =
    br#"{"model":"moonshotai/Kimi-K3.1-Pro","messages":[{"role":"user","content":"hi"}]}"#;

#[tokio::test]
async fn a_thinking_model_streams_its_reasoning_and_the_meta_bills_it_as_output() {
    let vars =
        [("SN46_FAKE_TOKENS", "3"), ("SN46_FAKE_REASONING", "5"), ("SN46_FAKE_TOKEN_MS", "1")];
    let (stack, mut client) = four_model_stack(&vars).await;
    let me = ProxyIdentity(client.peer_spki);
    let key = &stack.kit.router_key;
    let kimi = for_model(me, 90, Model::KimiK31Pro, KIMI);
    let answer = client.attempt(key, &kimi, KIMI).await.unwrap();
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    let read = read_hop(&answer.body);
    let text: Vec<String> = read.data.iter().map(|d| String::from_utf8_lossy(d).into()).collect();
    let reasoning = text.iter().filter(|d| d.contains(r#""reasoning_content":"r"#)).count();
    let content = text.iter().filter(|d| d.contains(r#""content":"t"#)).count();
    assert_eq!((reasoning, content), (5, 3), "{text:?}");
    assert!(
        text.iter().all(|d| d == "[DONE]" || d.contains(r#""model":"moonshotai/Kimi-K3.1-Pro""#))
    );
    let meta = read.meta.unwrap();
    let usage = meta.usage.unwrap();
    assert_eq!((usage.output, usage.reasoning), (8, 5), "reasoning is billed as output");
    assert!(meta.complete && read.first);
    // A customer who did not stream gets the reasoning in the one document.
    let json = Envelope { stream: false, ..for_model(me, 91, Model::KimiK31Pro, KIMI) };
    let read = read_hop(&client.attempt(key, &json, KIMI).await.unwrap().body);
    let doc: serde_json::Value = serde_json::from_slice(&read.data[0]).unwrap();
    let message = &doc["choices"][0]["message"];
    assert_eq!(message["reasoning_content"], "r0 r1 r2 r3 r4 ", "{doc}");
    assert_eq!(message["content"], "t5 t6 t7 ", "{doc}");
}

#[tokio::test]
async fn a_rate_naming_another_model_or_no_card_is_refused_before_any_provider_call() {
    let (stack, mut client) = four_model_stack(&[("SN46_FAKE_TOKEN_MS", "1")]).await;
    let me = ProxyIdentity(client.peer_spki);
    let key = &stack.kit.router_key;
    let before = common::requests(&stack._fake);
    // The body asks for Kimi, the router signed DeepSeek's card.
    let crossed = for_model(me, 92, Model::DeepSeekV41Flash, KIMI);
    let refused = client.attempt(key, &crossed, KIMI).await.unwrap();
    assert_eq!((refused.status, word(&refused)), (403, is(EnvelopeError::Malformed)));
    assert!(stack.proxy.logged("EnvelopeRefused").unwrap().ends_with("why=model_mismatch"));
    let mut unknown = for_model(me, 93, Model::KimiK31Pro, KIMI);
    unknown.billing.rate = RateVersion::new(99);
    let refused = client.attempt(key, &unknown, KIMI).await.unwrap();
    assert_eq!((refused.status, word(&refused)), (403, is(EnvelopeError::Malformed)));
    assert_eq!(common::requests(&stack._fake), before, "no provider call");
    // The same body under its own card is served.
    let ok = client.attempt(key, &for_model(me, 94, Model::KimiK31Pro, KIMI), KIMI).await.unwrap();
    assert_eq!(ok.status, 200);
    assert_eq!(common::requests(&stack._fake), before + 1);
}
