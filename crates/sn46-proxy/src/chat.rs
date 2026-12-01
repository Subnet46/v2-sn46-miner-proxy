//! One attempt, `POST /v1/chat/completions` (P0 §1-§3): the envelope check, the provider and key,
//! the one rewrite, the provider call, then the hop stream: `: sn46-first` at the provider's first
//! token, the cleaned `data:` events (or one assembled document for a customer who did not stream),
//! and `: sn46-meta v1` last. Refusals before any provider call are typed bodies; a provider that
//! fails before any answer byte gets a [`ProviderFault`]. Every attempt that reached a provider is
//! remembered (`sn46-recall`); a hop lost mid-answer cancels the provider call and is remembered
//! as `router_gone` with what came so far (X13).

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::{HeaderMap, Response, StatusCode};
use sn46_groups::{Choice, KeyId, Outcome};
use sn46_hop::format::{CompletionStatus, GroupNow, Refused};
use sn46_hop::http::{FAULT_MESSAGE_BYTES_MAX, PROVIDER_FAULT_STATUS, ProviderFault};
use sn46_log::Detail;
use sn46_log::events::ProxyEvent;
use sn46_types::attest::Envelope;
use sn46_types::ids::Model;
use sn46_types::request::{OutputLimit, ServingMode};
use sn46_wire::rewrite::{Outgoing, RewriteError};

use crate::admit::{Presented, admit, refused, why};
use crate::app::App;
use crate::pump::{Attempt, pump};
use crate::reservation::Reservation;
use crate::server::{json, read_body};
use crate::upstream::{Upstream, group_id, group_of};
use crate::{Body, clock};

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
    let Some(_share) = app.budget.take(max, crate::budget::WAIT).await else {
        app.counters.refused();
        return refusal(Refused::Busy { group: GroupNow { id: 0, capacity: 0, in_flight: 0 } });
    };
    // Within the upload deadline: a stalled body gives its share of the budget back.
    let Some(body) = read_body(body, max).await else {
        let limit_bytes = u64::try_from(max).unwrap_or(u64::MAX);
        return refusal(Refused::TooLarge { limit_bytes });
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
    let Some(up) = group_of(envelope.slot).and_then(|(provider, _)| app.upstream(provider)) else {
        let provider = group_of(envelope.slot).map(|(p, _)| p);
        app.counters.refused();
        return match provider {
            Some(provider) => refusal(Refused::NoKey { provider }),
            None => refusal(refused(sn46_hop::accept::Refusal::Malformed)),
        };
    };
    let Ok(outgoing) = outgoing(&envelope) else {
        return fault(&ProviderFault { status: 400, message: "invalid output limit".into() });
    };
    let mut rewritten = Vec::new();
    match up.rewrite.apply(&body, outgoing, &mut rewritten) {
        Ok(_) => {}
        Err(RewriteError::TooLarge) => {
            app.counters.refused();
            return refusal(Refused::TooLarge { limit_bytes: u64::from(up.entry.body_bytes_max) });
        }
        Err(_) => {
            return fault(&ProviderFault { status: 400, message: "unreadable request".into() });
        }
    }
    let attempt = Attempt { envelope, started, verified };
    call(app, up, attempt, Bytes::from(rewritten)).await
}

/// What the provider is asked for: thinking off, the envelope's limit, always streamed.
fn outgoing(envelope: &Envelope) -> Result<Outgoing, sn46_types::request::RequestError> {
    let limit = OutputLimit::new(envelope.limit_tokens, false)?;
    Ok(Outgoing { mode: ServingMode::ThinkingOff, limit, stream: true })
}

/// Chooses a key and calls the provider; streams its answer back, or says why not.
async fn call(app: &Arc<App>, up: &Upstream, attempt: Attempt, body: Bytes) -> Response<Body> {
    let now_ms = clock::now_ms();
    let choice = up.pool().choose(now_ms);
    let id = match choice {
        Choice::Key(id) => id,
        Choice::Busy => {
            app.counters.refused();
            return refusal(Refused::Busy { group: busiest(up, now_ms) });
        }
        Choice::NoLiveKey => {
            app.counters.refused();
            return refusal(Refused::NoKey { provider: up.entry.provider });
        }
    };
    // From here every way out gives the key back, a dropped future included.
    let reservation = Reservation::new(app.clone(), up.entry.provider, id, attempt.envelope);
    let Some(key) = up.key(id) else {
        reservation.finish(Outcome::Failed);
        return fault(&ProviderFault { status: 0, message: "no key".into() });
    };
    match app.egress.send(&up.url, key, body).await {
        Err(_) => {
            reservation.finish(Outcome::Failed);
            app.counters.provider_error();
            remember_failed(app, up, id, &attempt);
            fault(&ProviderFault { status: 0, message: "the provider could not be reached".into() })
        }
        Ok(response) if response.status() != StatusCode::OK => {
            provider_refused(app, (up, reservation), &attempt, response).await
        }
        Ok(response) => {
            let headers_at = attempt.started.elapsed();
            let (tx, body) = crate::channel::channel();
            tokio::spawn(pump(reservation, attempt, (response, headers_at), tx));
            sse(body)
        }
    }
}

/// The provider answered with an error status before any answer byte.
async fn provider_refused(
    app: &App,
    (up, reservation): (&Upstream, Reservation),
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
    let text = tokio::time::timeout(
        ERROR_BODY_TIMEOUT,
        read_body(response.into_body(), ERROR_BODY_BYTES_MAX),
    )
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    let message = scrub(up, id, &text);
    let group = up
        .pool()
        .group_view(id, clock::now_ms())
        .map_or(0, |v| crate::upstream::view_id(up.entry.provider, &v));
    let provider = up.entry.provider;
    let outcome = match status {
        429 => Outcome::Refused { retry_after_ms },
        401..=403 => {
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

/// A provider's error text with the key cut out, then scrubbed of provider names (ADR 0011).
fn scrub(up: &Upstream, id: KeyId, text: &[u8]) -> String {
    let raw = String::from_utf8_lossy(text);
    let raw = match up.key(id) {
        Some(key) => raw.replace(key.expose(), "[key]"),
        None => raw.into_owned(),
    };
    let scrubbed = sn46_types::error::Scrubbed::from_provider(
        &raw,
        Model::DeepSeekV41Flash,
        up.entry.upstream_model,
    );
    let mut message = scrubbed.as_str().to_owned();
    let mut cut = message.len().min(FAULT_MESSAGE_BYTES_MAX);
    while !message.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    message.truncate(cut);
    message
}

/// A call through `id` ended: the pool learns from it.
pub fn done(app: &App, up: &Upstream, id: KeyId, outcome: Outcome) {
    let learned = up.pool().done(id, outcome, clock::now_ms());
    if let Some(sn46_groups::Learned::Merged { kept, capacity, .. }) = learned {
        let group = group_id(up.entry.provider, kept);
        let keys = u32::try_from(up.keys.len()).unwrap_or(u32::MAX);
        app.log(&ProxyEvent::GroupLearned { provider: up.entry.provider, group, keys });
        debug_assert!(capacity >= 1);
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

/// The fullest group of `up`, as a `busy` refusal reports it.
fn busiest(up: &Upstream, now_ms: u64) -> GroupNow {
    let views = up.pool().groups(now_ms);
    let view = views.iter().max_by_key(|v| v.in_flight);
    view.map_or(GroupNow { id: 0, capacity: 0, in_flight: 0 }, |v| GroupNow {
        id: crate::upstream::view_id(up.entry.provider, v),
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
