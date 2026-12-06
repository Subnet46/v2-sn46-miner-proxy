//! One attempt, `POST /v1/chat/completions` (P0 §1-§3): the envelope check, the model its rate
//! names (ADR 0028), the provider and key, the one rewrite, the provider call, then the hop stream:
//! `: sn46-first` at the provider's first token, the cleaned `data:` events (or one assembled
//! document for a customer who did not stream), and `: sn46-meta v1` last. Refusals before any
//! provider call are typed bodies; a provider that fails before any answer byte gets a
//! [`ProviderFault`]. Every attempt that reached a provider is remembered (`sn46-recall`); a hop
//! lost mid-answer cancels the provider call and is remembered as `router_gone` with what came so
//! far (X13).

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::{HeaderMap, Response, StatusCode};
use sn46_groups::{Choice, KeyId, Outcome};
use sn46_hop::format::{CompletionStatus, EnvelopeWord, GroupNow, Refused};
use sn46_hop::http::{FAULT_MESSAGE_BYTES_MAX, PROVIDER_FAULT_STATUS, ProviderFault};
use sn46_log::Detail;
use sn46_log::events::ProxyEvent;
use sn46_types::attest::Envelope;
use sn46_types::ids::{Model, Provider, SlotNo};
use sn46_types::request::OutputLimit;
use sn46_wire::rewrite::{Outgoing, RewriteError};
use tokio::sync::OwnedSemaphorePermit;

use crate::admit::{Presented, admit, refused, why};
use crate::app::App;
use crate::model::ModelError;
use crate::pump::{Attempt, pump};
use crate::reservation::Reservation;
use crate::server::{UPLOAD_DEADLINE, json, read_body};
use crate::upload::{Claimed, Watch, read_attempt};
use crate::upstream::{ModelUpstream, Upstream, group_id, group_of};
use crate::{Body, clock};

/// A provider the miner gave keys for and one model it serves here.
pub type Served<'a> = (&'a Upstream, &'a ModelUpstream);

/// The most bytes read of a provider's error answer.
pub const ERROR_BODY_BYTES_MAX: usize = 64 * 1024;
/// How long a provider's error answer may take to arrive.
pub const ERROR_BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// `POST /v1/chat/completions`.
pub async fn chat(
    app: &Arc<App>,
    chain: Option<Presented>,
    headers: &HeaderMap,
    body: Incoming,
) -> Response<Body> {
    let started = Instant::now();
    let declared = headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    let max = declared.unwrap_or(usize::MAX).min(sn46_types::request::BODY_BYTES_MAX);
    let (_share, body) = match arrive(app, headers, body, (started, max)).await {
        Ok(arrived) => arrived,
        Err(refused) => return refusal(refused),
    };
    let envelope = match admit(&app.acceptor, chain.as_ref(), headers, &body, clock::now_secs()) {
        Ok(envelope) => envelope,
        Err(reason) => {
            app.counters.refused();
            app.log(&ProxyEvent::EnvelopeRefused { why: why(reason) });
            return refusal(refused(reason));
        }
    };
    let verified = started.elapsed();
    let (served, model) = match route(app, &envelope, &body) {
        Ok(routed) => routed,
        Err(response) => return *response,
    };
    let Ok(outgoing) = outgoing(&envelope, model) else {
        return fault(&ProviderFault { status: 400, message: "invalid output limit".into() });
    };
    let (up, mu) = served;
    let mut rewritten = Vec::new();
    match mu.rewrite.apply(&body, outgoing, &mut rewritten) {
        Ok(_) => {}
        Err(RewriteError::TooLarge) => {
            app.counters.refused();
            return refusal(Refused::TooLarge { limit_bytes: u64::from(up.entry.body_bytes_max) });
        }
        Err(_) => {
            return fault(&ProviderFault { status: 400, message: "unreadable request".into() });
        }
    }
    let body_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
    let attempt = Attempt { envelope, model, started, verified, body_bytes };
    call(app, served, attempt, Bytes::from(rewritten)).await
}

/// The model the attempt is for and the upstream that serves it, or the answer refusing it. A rate
/// this proxy has no card for, or a body naming another model than the card, is refused as a
/// malformed envelope before any provider call (ADR 0028): the router signed what it should not
/// have, or this proxy lacks its snapshot, and another attempt from the router is no use.
fn route<'a>(
    app: &'a App,
    envelope: &Envelope,
    body: &[u8],
) -> Result<(Served<'a>, Model), Box<Response<Body>>> {
    let rated = app.rates().model(envelope.billing.rate);
    let model = match crate::model::model_of(rated, body) {
        Ok(model) => model,
        Err(ModelError::Unreadable) => {
            let unreadable = ProviderFault { status: 400, message: "unreadable request".into() };
            return Err(Box::new(fault(&unreadable)));
        }
        Err(error) => {
            app.counters.refused();
            app.log(&ProxyEvent::EnvelopeRefused { why: error.why() });
            return Err(Box::new(refusal(Refused::Envelope { error: EnvelopeWord::Malformed })));
        }
    };
    let provider = group_of(envelope.slot).map(|(p, _)| p);
    let Some(served) = provider.and_then(|p| app.served(p, model)) else {
        app.counters.refused();
        return Err(Box::new(match provider {
            // No key for the provider, or it does not serve the model here.
            Some(provider) => refusal(Refused::NoKey { provider }),
            None => refusal(refused(sn46_hop::accept::Refusal::Malformed)),
        }));
    };
    Ok((served, model))
}

/// The attempt's share of the body budget and its whole body, or why it is refused. Watched
/// from arrival: a router that resets the stream while the attempt waits for its share or its body
/// has the handler dropped, and the watch logs the cancel (Codex pass 1).
async fn arrive(
    app: &App,
    headers: &HeaderMap,
    body: Incoming,
    (started, max): (Instant, usize),
) -> Result<(OwnedSemaphorePermit, Bytes), Refused> {
    let mut watch = Watch::new(app, headers, started);
    let Some(share) = app.budget.take(max, crate::budget::WAIT).await else {
        watch.done();
        app.counters.refused();
        return Err(Refused::Busy { group: GroupNow { id: 0, capacity: 0, in_flight: 0 } });
    };
    watch.reading();
    // Within the upload deadline: a stalled body gives its share of the budget back.
    let read = read_attempt(body, max, UPLOAD_DEADLINE, watch.progress()).await;
    watch.done();
    match read {
        Ok(body) => Ok((share, body)),
        Err(unread) => {
            app.log(&unread.event(Claimed::from_headers(headers), started.elapsed()));
            let limit_bytes = u64::try_from(max).unwrap_or(u64::MAX);
            Err(Refused::TooLarge { limit_bytes })
        }
    }
}

/// What the provider is asked for: the model's serving mode (ADR 0028), the envelope's limit,
/// always streamed.
fn outgoing(
    envelope: &Envelope,
    model: Model,
) -> Result<Outgoing, sn46_types::request::RequestError> {
    let limit = OutputLimit::new(envelope.limit_tokens, false)?;
    Ok(Outgoing { mode: model.mode(), limit, stream: true })
}

/// Chooses a key and calls the provider; streams its answer back, or says why not.
async fn call(app: &Arc<App>, served: Served<'_>, attempt: Attempt, body: Bytes) -> Response<Body> {
    let (up, mu) = served;
    let now_ms = clock::now_ms();
    let (choice, sent) = up.choose(mu, now_ms);
    let id = match choice {
        Choice::Key(id) => id,
        Choice::Busy => {
            app.counters.refused();
            let group = asked(up.entry.provider, mu, attempt.envelope.slot, now_ms);
            return refusal(Refused::Busy { group });
        }
        Choice::NoLiveKey => {
            app.counters.refused();
            return refusal(Refused::NoKey { provider: up.entry.provider });
        }
    };
    // From here every way out gives the key back, a dropped future included.
    let mut reservation =
        Reservation::new(app.clone(), (up.entry.provider, mu.model()), (id, sent), attempt);
    let Some(key) = up.key(id) else {
        reservation.finish(Outcome::Failed);
        return fault(&ProviderFault { status: 0, message: "no key".into() });
    };
    let wait = crate::pump::with_prefill(crate::egress::HEADERS_TIMEOUT, mu.model(), &attempt);
    reservation.dispatched();
    match headers(&reservation, app.egress.send(&up.url, key, body, wait)).await {
        Err(_) => {
            reservation.finish(Outcome::Failed);
            app.counters.provider_error();
            remember_failed(app, up, id, &attempt);
            fault(&ProviderFault { status: 0, message: "the provider could not be reached".into() })
        }
        Ok(response) if response.status() != StatusCode::OK => {
            provider_refused(app, (served, reservation), &attempt, response).await
        }
        Ok(response) => {
            let headers_at = attempt.started.elapsed();
            let (tx, body) = crate::channel::channel();
            tokio::spawn(pump(reservation, attempt, (response, headers_at), tx));
            sse(body)
        }
    }
}

/// The provider's response, judging the call late when it is still waiting for headers at its
/// bound, so a provider that queues before answering is caught then (Codex gate, 6 Dec).
async fn headers<F: std::future::Future>(reservation: &Reservation, send: F) -> F::Output {
    tokio::pin!(send);
    let started = reservation.started();
    if let Some(late) = reservation.slow_wait(started.elapsed()) {
        // A millisecond past the bound, so the call is judged late, not just at it.
        let at = late.saturating_add(std::time::Duration::from_millis(1));
        match tokio::time::timeout(at, &mut send).await {
            Ok(response) => return response,
            Err(_) => {
                let _ = reservation.slow_wait(started.elapsed());
            }
        }
    }
    send.await
}

/// The provider answered with an error status before any answer byte.
async fn provider_refused(
    app: &App,
    (served, reservation): (Served<'_>, Reservation),
    attempt: &Attempt,
    response: hyper::Response<Incoming>,
) -> Response<Body> {
    let (up, mu) = served;
    let id = reservation.id();
    let status = response.status().as_u16();
    let retry_after_ms = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|secs| secs.saturating_mul(1_000));
    let text = tokio::time::timeout(
        ERROR_BODY_TIMEOUT,
        read_body(response.into_body(), ERROR_BODY_BYTES_MAX),
    )
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    let message = scrub(served, id, &text);
    let group = mu
        .pool()
        .group_view(id, clock::now_ms())
        .map_or(0, |v| crate::upstream::view_id(up.entry.provider, &v));
    let provider = up.entry.provider;
    let outcome = match status {
        429 => Outcome::Refused { retry_after_ms, sent: reservation.sent() },
        401..=403 => {
            if status == 402 {
                // Unpaid: the account behind this key has nothing left (ADR 0027).
                up.balances().unpaid(id, clock::now_ms());
            }
            app.log(&ProxyEvent::KeyRefused { slot: group, provider, status });
            Outcome::Dead
        }
        _ => {
            let detail = Detail::from_untrusted(&message);
            app.log(&ProxyEvent::ProviderError { slot: group, provider, status, detail });
            Outcome::Failed
        }
    };
    reservation.finish(outcome);
    app.counters.provider_error();
    remember_failed(app, up, id, attempt);
    fault(&ProviderFault { status, message })
}

/// A provider's error text with the key cut out, then scrubbed of provider names and the model's
/// upstream id (ADR 0011).
fn scrub((up, mu): Served<'_>, id: KeyId, text: &[u8]) -> String {
    let raw = String::from_utf8_lossy(text);
    let raw = match up.key(id) {
        Some(key) => raw.replace(key.expose(), "[key]"),
        None => raw.into_owned(),
    };
    let scrubbed =
        sn46_types::error::Scrubbed::from_provider(&raw, mu.model(), mu.entry.upstream_model);
    let mut message = scrubbed.as_str().to_owned();
    let mut cut = message.len().min(FAULT_MESSAGE_BYTES_MAX);
    while !message.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    message.truncate(cut);
    message
}

/// A call through `id` ended: the model's pool learns from it.
pub fn done(app: &App, served: Served<'_>, id: KeyId, outcome: Outcome) {
    let learned = served.1.pool().done(id, outcome, clock::now_ms());
    log_learned(app, served, learned);
}

/// Logs what a call taught the model's pool.
pub fn log_learned(app: &App, (up, mu): Served<'_>, learned: Option<sn46_groups::Learned>) {
    let provider = up.entry.provider;
    match learned {
        Some(sn46_groups::Learned::Merged { kept, capacity, .. }) => {
            let group = group_id(provider, kept);
            let keys = u32::try_from(up.keys.len()).unwrap_or(u32::MAX);
            app.log(&ProxyEvent::GroupLearned { provider, group, keys });
            debug_assert!(capacity >= 1);
        }
        Some(sn46_groups::Learned::Capacity { group, before, after, in_flight, why }) => {
            app.log(&ProxyEvent::GroupCapacityChanged {
                provider,
                model: mu.model(),
                group: group_id(provider, group),
                before,
                capacity: after,
                in_flight,
                reason: why.as_str(),
            });
        }
        None => {}
    }
}

/// An attempt that reached the provider and failed before any answer byte.
fn remember_failed(app: &App, up: &Upstream, id: KeyId, attempt: &Attempt) {
    let group = group_id(up.entry.provider, id);
    let served = sn46_recall::Served {
        provider: up.entry.provider,
        group,
        usage: None,
        own_output: 0,
        raw_model: None,
        status: CompletionStatus::Failed,
        timings: sn46_log::trace::ProxyTimings::default(),
    };
    app.remember(sn46_recall::entry(&attempt.envelope, served, clock::now_ms()));
}

/// The group a `busy` refusal reports: the one the router's slot names (its key's group, merged or
/// not), whose numbers the router puts on that slot; else the fullest group of `mu`.
fn asked(provider: Provider, mu: &ModelUpstream, slot: SlotNo, now_ms: u64) -> GroupNow {
    let pool = mu.pool();
    let named = crate::upstream::group_of(slot)
        .filter(|(p, _)| *p == provider)
        .and_then(|(_, first)| pool.group_view(first, now_ms));
    let views = pool.groups(now_ms);
    let view = named.as_ref().or_else(|| views.iter().max_by_key(|v| v.in_flight));
    view.map_or(GroupNow { id: 0, capacity: 0, in_flight: 0 }, |v| GroupNow {
        id: crate::upstream::view_id(provider, v),
        capacity: v.capacity,
        in_flight: v.in_flight,
    })
}

/// A refusal before any provider call (P0 §2).
pub fn refusal(refused: Refused) -> Response<Body> {
    let status = StatusCode::from_u16(refused.status()).unwrap_or(StatusCode::FORBIDDEN);
    json(status, refused.to_body())
}

/// The provider failed before any answer byte.
fn fault(fault: &ProviderFault) -> Response<Body> {
    let status = StatusCode::from_u16(PROVIDER_FAULT_STATUS).unwrap_or(StatusCode::BAD_GATEWAY);
    json(status, fault.to_body())
}

fn sse(body: crate::channel::ChannelBody) -> Response<Body> {
    use http_body_util::BodyExt;
    let mut response = Response::new(body.boxed());
    if let Ok(value) = hyper::header::HeaderValue::from_str("text/event-stream") {
        response.headers_mut().insert(hyper::header::CONTENT_TYPE, value);
    }
    response
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests (STYLE.md)")]
    use std::convert::Infallible;
    use std::sync::Mutex;

    use hyper::Request;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use sn46_types::attest::Route;
    use sn46_types::ids::{
        AttemptNo, CustomerId, Payee, RateVersion, RequestId, RouterInstance, SlotNo, UnixSecs,
    };
    use sn46_types::money::Funding;
    use sn46_types::upstream::Billing;

    use super::*;

    /// What the logger wrote.
    #[derive(Debug, Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        /// The first line with `event=<name>`, waiting up to two seconds for the writer thread;
        /// on a blocking thread, so the connection's tasks go on meanwhile.
        async fn wait_for(&self, name: &'static str) -> Option<String> {
            let lines = self.clone();
            tokio::task::spawn_blocking(move || lines.wait_blocking(name)).await.unwrap()
        }

        fn wait_blocking(&self, name: &str) -> Option<String> {
            let field = format!("event={name} ");
            for _ in 0..200 {
                let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
                if let Some(line) = text.lines().find(|l| l.contains(&field)) {
                    return Some(line.to_owned());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            None
        }
    }

    /// A proxy with no providers whose log goes to `lines`.
    fn app(lines: Lines) -> Arc<App> {
        let (log, _writer) =
            sn46_log::sink::Logger::start(lines, sn46_log::Level::Info, 64).unwrap();
        let key = crate::tls::boot_key().unwrap();
        Arc::new(App {
            identity: key.identity,
            hotkey: HOTKEY.parse().unwrap(),
            boot_id: 1,
            dstack: crate::dstack::Dstack::new("/nonexistent"),
            log,
            root: [1; 32],
            acceptor: crate::trust::acceptor(key.identity, [1; 32]).unwrap(),
            snapshot_version: Mutex::new(0),
            rates: Mutex::default(),
            budget: crate::budget::Budget::new(crate::budget::TOTAL_KIB),
            upstreams: Vec::new(),
            egress: crate::egress::Egress::new().unwrap(),
            recall: Mutex::new(sn46_recall::Recall::new(16).unwrap()),
            counters: crate::app::Counters::default(),
        })
    }

    const HOTKEY: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

    fn envelope_hex() -> String {
        let envelope = Envelope {
            destination: sn46_types::ids::ProxyIdentity([5; 32]),
            route: Route::ChatCompletions,
            request: RequestId::from_random(0x77),
            attempt: AttemptNo::FIRST,
            slot: SlotNo::new(9).unwrap(),
            limit_tokens: 64,
            stream: true,
            hedge: false,
            body_sha256: [0; 32],
            expires_at: UnixSecs::new(clock::now_secs().get() + 60),
            payee: Payee::House,
            billing: Billing {
                customer: CustomerId::new(7),
                rate: RateVersion::new(1),
                funding: Funding::Cash,
                router: RouterInstance::new(1),
                prompt_bound: 40,
            },
        };
        sn46_hop::http::hex(&envelope.to_bytes())
    }

    /// The proxy's attempt route behind an in-process HTTP/2 connection; a router side that sends
    /// the envelope header and 1,000 body bytes, waits `pause`, then resets with `reset` (or not).
    async fn upload(app: Arc<App>, pause: Duration, reset: Option<h2::Reason>) {
        let (client, server) = tokio::io::duplex(1 << 20);
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            let app = app.clone();
            async move {
                let (parts, body) = request.into_parts();
                Ok::<_, Infallible>(chat(&app, None, &parts.headers, body).await)
            }
        });
        let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        tokio::spawn(async move { builder.serve_connection(TokioIo::new(server), service).await });
        let (sender, connection) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(connection);
        let mut sender = sender.ready().await.unwrap();
        let request = Request::post("http://proxy/v1/chat/completions")
            .header(sn46_hop::http::ENVELOPE_HEADER, envelope_hex())
            .body(())
            .unwrap();
        let (_response, mut stream) = sender.send_request(request, false).unwrap();
        stream.send_data(Bytes::from(vec![b' '; 1_000]), false).unwrap();
        tokio::time::sleep(pause).await;
        if let Some(reason) = reset {
            stream.send_reset(reason);
        }
        // The stream stays open (unless reset) while the test reads the log.
        std::mem::forget(stream);
    }

    fn ids() -> String {
        format!("rid={} attempt=1 slot=9", RequestId::from_random(0x77))
    }

    #[tokio::test]
    async fn a_router_cancelling_during_the_upload_is_logged_with_its_bytes_and_time() {
        let lines = Lines::default();
        upload(app(lines.clone()), Duration::from_millis(150), Some(h2::Reason::CANCEL)).await;
        let line = lines.wait_for("AttemptCancelled").await.unwrap();
        assert!(line.contains(&format!("{} stage=upload bytes=1000 elapsed_ms=", ids())), "{line}");
        let elapsed_ms: u32 = line.rsplit("elapsed_ms=").next().unwrap().parse().unwrap();
        assert!((100..5_000).contains(&elapsed_ms), "reset 150 ms after sending: {line}");
    }

    #[tokio::test]
    async fn a_stream_reset_with_an_error_during_the_upload_is_a_failed_body_read() {
        let lines = Lines::default();
        let reset = Some(h2::Reason::INTERNAL_ERROR);
        upload(app(lines.clone()), Duration::from_millis(10), reset).await;
        let line = lines.wait_for("BodyReadFailed").await.unwrap();
        assert!(line.contains(&format!("{} bytes=1000 elapsed_ms=", ids())), "{line}");
        assert!(line.ends_with(" why=stream_reset"), "{line}");
    }

    /// Codex pass 1: hyper drops the handler of a stream reset while it waits for its share.
    #[tokio::test]
    async fn a_router_cancelling_while_the_body_budget_is_full_is_logged() {
        let lines = Lines::default();
        let app = app(lines.clone());
        let all = app.budget.take(usize::MAX, Duration::from_secs(1)).await.unwrap();
        upload(app, Duration::from_millis(200), Some(h2::Reason::CANCEL)).await;
        let line = lines.wait_for("AttemptCancelled").await.unwrap();
        assert!(line.contains(&format!("{} stage=budget bytes=0 elapsed_ms=", ids())), "{line}");
        drop(all);
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_past_its_deadline_is_logged_with_what_had_come() {
        let lines = Lines::default();
        upload(app(lines.clone()), Duration::from_millis(10), None).await;
        tokio::time::sleep(UPLOAD_DEADLINE + Duration::from_secs(1)).await;
        let line = lines.wait_for("UploadTimedOut").await.unwrap();
        assert!(line.contains(&format!("{} bytes=1000 elapsed_ms=", ids())), "{line}");
    }
}
