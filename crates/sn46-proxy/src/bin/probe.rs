//! `sn46-proxy-probe` (dev only): drives a running proxy as a router would, with the dev key kit's
//! fixed throwaway seeds. `--root` prints the kit's root (hex) for the proxy's `SN46_DEV_ROOT`.
//! Otherwise: `--addr <ip:port> --providers a,b,...` attests (when the proxy has a guest agent),
//! pins, presents the chain, forwards a house snapshot, and sends one short streamed and one short
//! JSON request through each provider. One JSON line per check on standard output.

// A dev tool for runs, never in an image.
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use std::io::Write;

use sn46_groups::KeyId;
use sn46_hop::kit::{House, KIT_ROUTER, Kit, Seeds, sample_os};
use sn46_proxy::devclient::{Answer, Client, body_hash, read_hop};
use sn46_proxy::upstream::group_id;
use sn46_types::attest::{Envelope, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Payee, Provider, ProxyIdentity, RateVersion, RequestId, SlotNo,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

const SEEDS: Seeds =
    Seeds { root: [11; 32], issuer: [12; 32], router: [13; 32], control: [14; 32] };
const LIMIT: u32 = 20;
const BODY: &[u8] = concat!(
    r#"{"model":"deepseek-ai/DeepSeek-V4.1-Flash-1017","#,
    r#""messages":[{"role":"user","content":"Reply with the single word: ready"}]}"#
)
.as_bytes();

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn line(out: &serde_json::Value) {
    let _ = writeln!(std::io::stdout(), "{out}");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = sn46_proxy::clock::now_secs();
    let kit = Kit::new(&SEEDS, now)?;
    if std::env::args().any(|a| a == "--root") {
        line(&serde_json::json!(sn46_hop::http::hex(&kit.root_public())));
        return Ok(());
    }
    let addr: std::net::SocketAddr = arg("--addr").ok_or("--addr")?.parse()?;
    let providers: Vec<Provider> =
        arg("--providers").ok_or("--providers")?.split(',').filter_map(Provider::parse).collect();
    let mut client = Client::connect(addr).await?;
    let me = ProxyIdentity(client.peer_spki);
    let nonce = sn46_hop::crypto::random_32().map_err(|_| "random")?;
    let doc = client.attestation(&nonce).await?;
    let bound = doc.as_ref().map(|d| d.quote.contains(&sn46_hop::http::hex(&client.peer_spki)));
    let present = doc.is_some();
    line(&serde_json::json!({"check": "attestation", "present": present, "pin_in_quote": bound}));
    let presented = client.present(&kit.issuer, &kit.router).await?;
    let house = House {
        version: 1,
        now,
        endpoint: "https://127.0.0.1:8443",
        providers: &providers,
        os: sample_os(1),
        image: [2; 32],
    };
    let snapshot = client.snapshot(kit.house_snapshot(&house)?.to_bytes()).await?;
    line(&serde_json::json!({"check": "setup", "delegation": presented, "snapshot": snapshot}));
    for (i, provider) in providers.iter().enumerate() {
        let first = KeyId::new(0).ok_or("key 0")?;
        let slot = SlotNo::new(group_id(*provider, first)).ok_or("slot")?;
        for stream in [true, false] {
            let request = (u128::from(now.get()) << 32) | ((i as u128) << 1) | u128::from(stream);
            let envelope = envelope(me, slot, request, stream, now);
            let started = std::time::Instant::now();
            let answer = client.attempt(&kit.router_key, &envelope, BODY).await?;
            report(*provider, stream, &answer, started.elapsed().as_millis() as u64);
        }
    }
    Ok(())
}

/// One JSON line for one attempt: what came back on the hop.
fn report(provider: Provider, stream: bool, answer: &Answer, ms: u64) {
    let read = read_hop(&answer.body);
    let text: String = read.data.iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect();
    let meta = read.meta.as_ref();
    let refusal =
        (answer.status != 200).then(|| String::from_utf8_lossy(&answer.body).into_owned());
    line(&serde_json::json!({
        "check": "attempt", "provider": provider.as_str(), "stream": stream,
        "status": answer.status, "first": read.first, "events": read.data.len(),
        "has_content": text.contains("\"content\""),
        "reasoning_text": text.contains("\"reasoning\"") || text.contains("\"reasoning_content\""),
        "reasoning_tokens_field": text.contains("reasoning_tokens"),
        "usage": meta.and_then(|m| m.usage).map(|u| [u.prompt, u.cached, u.output]),
        "raw_model": meta.and_then(|m| m.raw_model.clone()),
        "complete": meta.map(|m| m.complete),
        "ttft_ms": meta.map(|m| m.timings.ttft_ms),
        "ms": ms,
        "refusal": refusal,
    }));
}

fn envelope(
    me: ProxyIdentity,
    slot: SlotNo,
    request: u128,
    stream: bool,
    now: sn46_types::ids::UnixSecs,
) -> Envelope {
    Envelope {
        destination: me,
        route: Route::ChatCompletions,
        request: RequestId::from_random(request),
        attempt: AttemptNo::FIRST,
        slot,
        limit_tokens: LIMIT,
        stream,
        hedge: false,
        body_sha256: body_hash(BODY),
        expires_at: sn46_types::ids::UnixSecs::new(
            now.get() + sn46_proxy::trust::ENVELOPE_LIFE_SECS,
        ),
        payee: Payee::House,
        billing: Billing {
            customer: CustomerId::new(1),
            rate: RateVersion::new(1),
            funding: Funding::Cash,
            router: KIT_ROUTER,
            prompt_bound: 64,
        },
    }
}
