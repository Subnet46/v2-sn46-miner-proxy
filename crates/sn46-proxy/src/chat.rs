//! One attempt, `POST /v1/chat/completions` (P0 §1-§3): the envelope check, the model its rate
//! names (ADR 0028), the provider and key, the one rewrite, the provider call, then the hop stream:
//! `: sn46-first` at the provider's first token, the cleaned `data:` events (or one assembled
//! document for a customer who did not stream), and `: sn46-meta v1` last. Every answer that is
//! not that stream is a [`Head`]: the refusals before any provider call, and a provider that
//! fails before any answer byte. Every attempt holding a key ends through its [`Reservation`]
//! ([`crate::ending`]): every attempt that reached a provider is remembered (`sn46-recall`); a hop
//! lost mid-answer cancels the provider call and is remembered as `router_gone` with what came so
//! far (X13).

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::{HeaderMap, Response, StatusCode};
use sn46_groups::{Choice, KeyId, Wish};
use sn46_hop::format::{EnvelopeWord, GroupNow};
use sn46_hop::head::{Head, ProxyWhy};
use sn46_hop::limits::UPLOAD_MAX;
use sn46_log::Detail;
use sn46_log::events::ProxyEvent;
use sn46_log::trace::ProxyTimings;
use sn46_types::attest::Envelope;
use sn46_types::ids::{Model, Provider, SlotNo};
use sn46_types::request::OutputLimit;
use sn46_wire::rewrite::{Outgoing, RewriteError};
use tokio::sync::OwnedSemaphorePermit;

use crate::admit::{Presented, admit, refused, why};
use crate::app::App;
use crate::attempt::{Attempt, with_prefill};
use crate::ending::{Ending, Refusal};
use crate::model::ModelError;
use crate::pump::pump;
use crate::reservation::{Report, Reservation};
use crate::server::{json, read_body};
use crate::upload::{Claimed, Watch, read_attempt};
use crate::upstream::{ModelUpstream, Upstream, group_of};
use crate::{Body, clock};

/// A provider the miner gave keys for and one model it serves here.
pub type Served<'a> = (&'a Upstream, &'a ModelUpstream);

/// The most bytes read of a provider's error answer.
pub const ERROR_BODY_BYTES_MAX: usize = 64 * 1024;
/// How long a provider's error answer may take to arrive.
pub const ERROR_BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long an attempt's body may take to arrive here: [`UPLOAD_MAX`], the router's own upload
/// deadline from its send, less [`UPLOAD_MARGIN`]. The router's clock starts before ours, so at
/// one deadline for both it always gave up first, and an unfinished upload was its own timeout,
/// never our `upload_unfinished` (deepen run, 16 Dec: our head 86 ms too late).
const UPLOAD_DEADLINE: Duration = UPLOAD_MAX.saturating_sub(UPLOAD_MARGIN);
/// What our upload deadline leaves before the router's: the wait for a share of the body budget,
/// which comes before our clock starts, then [`HOP_ANSWER_MAX`].
const UPLOAD_MARGIN: Duration = Duration::from_secs(5);
/// A slow hop's round trip plus the head's write. The deepen run's Phala hop, its uplink full
/// with a 12 MiB body, put our clock 86 ms behind the router's: this is over ten round trips.
const HOP_ANSWER_MAX: Duration = Duration::from_secs(2);

sn46_types::static_check!(
    UPLOAD_DEADLINE.as_millis() < UPLOAD_MAX.as_millis(),
    "the proxy answers an unfinished upload before the router gives up on it"
);
sn46_types::static_check!(
    UPLOAD_MARGIN.saturating_sub(crate::budget::WAIT).as_millis() >= HOP_ANSWER_MAX.as_millis(),
    "the margin covers the budget wait before our clock, a slow hop's round trip and the write"
);

/// `POST /v1/chat/completions`. Every refusal made before a provider is called passes here and
/// is counted here, once (Codex pass 2): what a provider did is counted where the call ends.
pub async fn chat(
    app: &Arc<App>,
    chain: Option<Presented>,
    headers: &HeaderMap,
    body: Incoming,
) -> Response<Body> {
    match serve(app, chain, headers, body).await {
        Ok(answer) => answer,
        Err(refusal) => {
            app.counters.refused();
            head(&refusal)
        }
    }
}

/// The provider's answer to the attempt, or the head it is refused with before any provider call.
async fn serve(
    app: &Arc<App>,
    chain: Option<Presented>,
    headers: &HeaderMap,
    body: Incoming,
) -> Result<Response<Body>, Head> {
    let started = Instant::now();
    let declared = headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    let max = declared.unwrap_or(usize::MAX).min(sn46_types::request::BODY_BYTES_MAX);
    let (_share, body) = arrive(app, headers, body, (started, max)).await?;
    let envelope = match admit(&app.acceptor, chain.as_ref(), headers, &body, clock::now_secs()) {
        Ok(envelope) => envelope,
        Err(reason) => {
            app.log(&ProxyEvent::EnvelopeRefused { why: why(reason) });
            return Err(refused(reason));
        }
    };
    let verified = started.elapsed();
    let (served, model) = route(app, &envelope, &body)?;
    let Some(outgoing) = outgoing(&envelope, model) else {
        return Err(refused(sn46_hop::accept::Refusal::Malformed));
    };
    let (up, mu) = served;
    let mut rewritten = Vec::new();
    match mu.rewrite.apply(&body, outgoing, &mut rewritten) {
        Ok(_) => {}
        Err(RewriteError::TooLarge) => {
            return Err(Head::TooLarge { limit: u64::from(up.entry.body_bytes_max) });
        }
        Err(_) => return Err(Head::ProxyFault { why: ProxyWhy::RequestUnreadable }),
    }
    let body_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
    let conversation = headers
        .get(sn46_hop::http::CONVERSATION_HEADER)
        .and_then(|value| sn46_hop::http::conversation_of(value.as_bytes()));
    let attempt = Attempt { envelope, model, started, verified, body_bytes, conversation };
    call(app, served, attempt, Bytes::from(rewritten)).await
}

/// The model the attempt is for and the upstream that serves it, or the head refusing it. A rate
/// this proxy has no card for, or a body naming another model than the card, is refused as a
/// malformed envelope before any provider call (ADR 0028): the router signed what it should not
/// have, or this proxy lacks its snapshot, and another attempt from the router is no use.
fn route<'a>(app: &'a App, envelope: &Envelope, body: &[u8]) -> Result<(Served<'a>, Model), Head> {
    let rated = app.rates().model(envelope.billing.rate);
    let model = match crate::model::model_of(rated, body) {
        Ok(model) => model,
        Err(ModelError::Unreadable) => {
            return Err(Head::ProxyFault { why: ProxyWhy::RequestUnreadable });
        }
        Err(error) => {
            app.log(&ProxyEvent::EnvelopeRefused { why: error.why() });
            return Err(Head::Envelope { error: EnvelopeWord::Malformed });
        }
    };
    let provider = group_of(envelope.slot).map(|(p, _)| p);
    let Some(served) = provider.and_then(|p| app.served(p, model)) else {
        return Err(match provider {
            // No key for the provider, or it does not serve the model here.
            Some(provider) => Head::NoKey { provider },
            None => refused(sn46_hop::accept::Refusal::Malformed),
        });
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
) -> Result<(OwnedSemaphorePermit, Bytes), Head> {
    let mut watch = Watch::new(app, headers, started);
    let Some(share) = app.budget.take(max, crate::budget::WAIT).await else {
        watch.done();
        return Err(Head::Full { group: None });
    };
    watch.reading();
    // Within the upload deadline: a stalled body gives its share of the budget back.
    let read = read_attempt(body, max, UPLOAD_DEADLINE, watch.progress()).await;
    watch.done();
    match read {
        Ok(body) => Ok((share, body)),
        Err(unread) => {
            app.log(&unread.event(Claimed::from_headers(headers), started.elapsed()));
            Err(unread.head(max))
        }
    }
}

/// What the provider is asked for: the model's serving mode (ADR 0028), the envelope's limit,
/// always streamed. `None` cannot happen: an envelope whose limit no request may have does not
/// read as an envelope, and admission refused it as malformed. The caller answers the same.
fn outgoing(envelope: &Envelope, model: Model) -> Option<Outgoing> {
    let limit = OutputLimit::new(envelope.limit_tokens, false).ok();
    debug_assert!(limit.is_some(), "admission takes no envelope with such a limit");
    Some(Outgoing { mode: model.mode(), limit: limit?, stream: true })
}

/// Chooses a key and calls the provider; streams its answer back, or says what the provider did.
/// `Err` when no provider was called.
async fn call(
    app: &Arc<App>,
    served: Served<'_>,
    attempt: Attempt,
    body: Bytes,
) -> Result<Response<Body>, Head> {
    let (up, mu) = served;
    let now_ms = clock::now_ms();
    // The slot names the group whose cache the router expects; the conversation its key there.
    let group = group_of(attempt.envelope.slot).filter(|(p, _)| *p == up.entry.provider);
    let wish = Wish { group: group.map(|(_, first)| first), conversation: attempt.conversation };
    let (choice, sent) = up.choose(mu, now_ms, wish);
    let id = match choice {
        Choice::Key(id) => id,
        Choice::Busy => {
            return Err(Head::busy(asked(up.entry.provider, mu, attempt.envelope.slot, now_ms)));
        }
        Choice::NoLiveKey => return Err(Head::NoKey { provider: up.entry.provider }),
    };
    // From here every way out gives the key back, a dropped future included.
    let mut reservation =
        Reservation::new(app.clone(), (up.entry.provider, mu.model()), (id, sent), attempt);
    let Some(key) = up.key(id) else {
        // Cannot happen: the pool chooses among exactly the keys held (`Upstream::new`).
        debug_assert!(false, "a chosen key is one of the keys held");
        reservation.end(Ending::NotCalled, Report::default());
        return Err(Head::NoKey { provider: up.entry.provider });
    };
    let wait = with_prefill(crate::egress::HEADERS_TIMEOUT, mu.model(), &attempt);
    reservation.dispatched();
    Ok(match app.egress.send(&up.url, key, body, wait).await {
        Err(error) => {
            let timed_out = matches!(error, crate::egress::EgressError::Timeout);
            reservation.end(Ending::Unreachable { timed_out }, Report::default());
            head(&Head::provider(0, "the provider could not be reached"))
        }
        Ok(response) if response.status() != StatusCode::OK => {
            provider_refused((served, reservation), &attempt, response).await
        }
        Ok(response) => {
            let headers_at = attempt.started.elapsed();
            let (tx, body) = crate::channel::channel();
            tokio::spawn(pump(reservation, attempt, (response, headers_at), tx));
            sse(body)
        }
    })
}

/// The provider answered with an error status before any answer byte. The refusal is kept before
/// its error text is read: a router that goes meanwhile leaves a refusal, not a lost answer.
async fn provider_refused(
    (served, mut reservation): (Served<'_>, Reservation),
    attempt: &Attempt,
    response: hyper::Response<Incoming>,
) -> Response<Body> {
    let id = reservation.id();
    let status = response.status().as_u16();
    let retry_after_ms = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|secs| secs.saturating_mul(1_000));
    let refusal = Refusal { status, retry_after_ms };
    reservation.refused(refusal);
    let headers_micros = u32::try_from(attempt.started.elapsed().as_micros()).unwrap_or(u32::MAX);
    let text = tokio::time::timeout(
        ERROR_BODY_TIMEOUT,
        read_body(response.into_body(), ERROR_BODY_BYTES_MAX),
    )
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    let message = scrub(served, id, &text);
    let timings =
        ProxyTimings { provider_status: status, headers_micros, ..ProxyTimings::default() };
    let detail = Some(Detail::from_untrusted(&message));
    reservation.end(Ending::Refused(refusal), Report { timings, detail, ..Report::default() });
    head(&Head::provider(status, &message))
}

/// A provider's error text with the key cut out, then scrubbed of provider names and the model's
/// upstream id (ADR 0011). The head cuts it to the length it carries.
fn scrub((up, mu): Served<'_>, id: KeyId, text: &[u8]) -> String {
    let raw = String::from_utf8_lossy(text);
    let raw = match up.key(id) {
        Some(key) => raw.replace(key.expose(), "[key]"),
        None => raw.into_owned(),
    };
    let scrubbed =
        sn46_types::error::Scrubbed::from_provider(&raw, mu.model(), mu.entry.upstream_model);
    scrubbed.as_str().to_owned()
}

/// The group a full or busy head reports: the one the router's slot names (its key's group, merged
/// or not), whose numbers the router puts on that slot; else the fullest group of `mu`.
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

/// The answer to an attempt that is not its stream (P0 §2).
pub fn head(head: &Head) -> Response<Body> {
    let (status, body) = head.to_response();
    json(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), body)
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
        crate::app::for_tests(lines, Vec::new())
    }

    fn envelope() -> Envelope {
        Envelope {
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
        }
    }

    /// What `outgoing` relies on: such a limit never reaches it, admission refuses the envelope
    /// as malformed (the router's to own, never the customer's parameter).
    #[test]
    fn an_output_limit_no_request_may_have_does_not_read_as_an_envelope() {
        let mut bytes = envelope().to_bytes();
        assert!(Envelope::from_bytes(&bytes).is_ok());
        for limit in [0, OutputLimit::MAX + 1] {
            bytes[8..12].copy_from_slice(&limit.to_be_bytes());
            assert!(Envelope::from_bytes(&bytes).is_err(), "{limit}");
        }
    }

    /// The proxy's attempt route behind an in-process HTTP/2 connection; a router side that sends
    /// the envelope header and 1,000 body bytes, waits `pause`, then resets with `reset` (or not).
    async fn upload(
        app: Arc<App>,
        pause: Duration,
        reset: Option<h2::Reason>,
    ) -> h2::client::ResponseFuture {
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
            .header(sn46_hop::http::ENVELOPE_HEADER, sn46_hop::http::hex(&envelope().to_bytes()))
            .body(())
            .unwrap();
        let (response, mut stream) = sender.send_request(request, false).unwrap();
        stream.send_data(Bytes::from(vec![b' '; 1_000]), false).unwrap();
        tokio::time::sleep(pause).await;
        if let Some(reason) = reset {
            stream.send_reset(reason);
        }
        // The stream stays open (unless reset) while the test reads the log.
        std::mem::forget(stream);
        response
    }

    fn refusals(app: &App) -> u64 {
        app.counters.refused.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The status and body the proxy answered an attempt with.
    async fn answered(response: h2::client::ResponseFuture) -> (u16, String) {
        let (parts, mut body) = response.await.unwrap().into_parts();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        (parts.status.as_u16(), String::from_utf8(bytes).unwrap())
    }

    /// Issue 04: an upload cut at the deadline was answered `too_large`, which the router gave
    /// the customer as a 413 with no retry.
    #[tokio::test(start_paused = true)]
    async fn an_unfinished_upload_is_retried_not_the_customers_fault() {
        use crate::upload::{Stop, Unread};
        use sn46_hop::head::UploadEnd;
        let app = app(Lines::default());
        let response = upload(app.clone(), Duration::from_millis(10), None).await;
        let (status, body) = answered(response).await;
        assert_eq!(
            (status, body.as_str()),
            (408, r#"{"head":"upload_unfinished","why":"deadline"}"#)
        );
        assert_eq!(refusals(&app), 1, "a refusal like any other in the heartbeat");
        let deadline = Head::UploadUnfinished { why: UploadEnd::Deadline };
        assert_eq!(Head::from_response(status, body.as_bytes()), Ok(deadline));
        // A reset and a protocol error end the stream under the answer: read where it is made.
        let most = sn46_types::request::BODY_BYTES_MAX;
        let head = |stop, max| Unread { stop, bytes: 1_000 }.head(max);
        for (stop, why) in [
            (Stop::Deadline, UploadEnd::Deadline),
            (Stop::Cancelled, UploadEnd::Reset),
            (Stop::Reset, UploadEnd::Reset),
            (Stop::ConnectionLost, UploadEnd::Reset),
            (Stop::Protocol, UploadEnd::Protocol),
        ] {
            assert_eq!(head(stop, most), Head::UploadUnfinished { why }, "{stop:?}");
            assert_eq!(head(stop, 2_000), Head::UploadUnfinished { why }, "{stop:?}");
        }
        // Too large only for more than any attempt may carry, not for more than was declared.
        let limit = u64::try_from(most).unwrap();
        assert_eq!(head(Stop::TooLarge, most), Head::TooLarge { limit });
        let longer_than_declared = Head::UploadUnfinished { why: UploadEnd::Protocol };
        assert_eq!(head(Stop::TooLarge, 2_000), longer_than_declared);
    }

    /// Issue 02 (deepen run): at one deadline for both ends the router's clock, started first,
    /// always won, and the router never read this head. Ours now comes before `UPLOAD_MAX`.
    #[tokio::test(start_paused = true)]
    async fn an_upload_slower_than_the_proxys_deadline_is_answered_before_the_routers() {
        let sent = tokio::time::Instant::now();
        let response = upload(app(Lines::default()), Duration::from_millis(10), None).await;
        let (status, body) = answered(response).await;
        let took = sent.elapsed();
        assert_eq!(
            (status, body.as_str()),
            (408, r#"{"head":"upload_unfinished","why":"deadline"}"#)
        );
        assert!(took < UPLOAD_MAX, "{took:?}");
        assert!(UPLOAD_MAX - took >= UPLOAD_MARGIN - crate::budget::WAIT, "{took:?}");
    }

    /// A provider's error text reaches a head, and the log, only without the key that was sent.
    #[tokio::test]
    async fn a_providers_error_text_is_put_in_a_head_without_the_key() {
        const KEY: &str = "sk-test-0000000000000000";
        let entry = sn46_providers::entry(Provider::DeepInfra).unwrap();
        let keys = crate::config::ProviderKeys {
            entry,
            keys: vec![crate::config::ApiKey::parse(KEY).unwrap()],
            models: vec![Model::KimiK31Pro],
        };
        let up = Upstream::new(keys, "http://127.0.0.1:1/".to_owned()).unwrap();
        let app = crate::app::for_tests(std::io::sink(), vec![up]);
        let served = app.served(Provider::DeepInfra, Model::KimiK31Pro).unwrap();
        let text = format!("Incorrect API key provided: {KEY}. {} {KEY}", "x".repeat(600));
        let message = scrub(served, KeyId::new(0).unwrap(), text.as_bytes());
        assert!(message.contains("Incorrect API key provided: [key]."), "{message}");
        let (status, body) = Head::provider(401, &message).to_response();
        let body = String::from_utf8(body).unwrap();
        assert_eq!(status, 502);
        assert!(body.contains("[key]") && !body.contains(KEY), "{body}");
        assert!(!format!("{:?}", Detail::from_untrusted(&message)).contains(KEY));
    }

    fn ids() -> String {
        format!("rid={} attempt=1 slot=9", RequestId::from_random(0x77))
    }

    #[tokio::test]
    async fn a_router_cancelling_during_the_upload_is_logged_with_its_bytes_and_time() {
        let lines = Lines::default();
        let _answer =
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
        let _answer = upload(app(lines.clone()), Duration::from_millis(10), reset).await;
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
        let _answer = upload(app, Duration::from_millis(200), Some(h2::Reason::CANCEL)).await;
        let line = lines.wait_for("AttemptCancelled").await.unwrap();
        assert!(line.contains(&format!("{} stage=budget bytes=0 elapsed_ms=", ids())), "{line}");
        drop(all);
    }

    /// It was a busy group with id 0 and capacity 0, which names no group of this proxy.
    #[tokio::test(start_paused = true)]
    async fn a_proxy_with_no_room_for_a_body_is_full_and_names_no_group() {
        let app = app(Lines::default());
        let all = app.budget.take(usize::MAX, Duration::from_secs(1)).await.unwrap();
        let response = upload(app.clone(), Duration::from_millis(10), None).await;
        let (status, body) = answered(response).await;
        assert_eq!((status, body.as_str()), (429, r#"{"head":"full","group":null}"#));
        assert_eq!(refusals(&app), 1, "counted once");
        assert_eq!(Head::from_response(status, body.as_bytes()), Ok(Head::Full { group: None }));
        drop(all);
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_past_its_deadline_is_logged_with_what_had_come() {
        let lines = Lines::default();
        let _answer = upload(app(lines.clone()), Duration::from_millis(10), None).await;
        tokio::time::sleep(UPLOAD_MAX + Duration::from_secs(1)).await;
        let line = lines.wait_for("UploadTimedOut").await.unwrap();
        assert!(line.contains(&format!("{} bytes=1000 elapsed_ms=", ids())), "{line}");
    }
}
