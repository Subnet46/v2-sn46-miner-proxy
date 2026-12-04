//! `GET /v1/state` and `POST /v1/completions` (P0 §3), and the minute heartbeat.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use hyper::{HeaderMap, Response, StatusCode};
use sn46_groups::{GroupView, KEYS_MAX, KeyId};
use sn46_hop::format::{GroupRow, ModelRow, QUERY_LEN, State};
use sn46_hop::http::SIGNATURE_HEADER;
use sn46_log::events::ProxyEvent;
use sn46_types::ids::{Model, Provider};

use crate::admit::{Presented, header, refused};
use crate::app::App;
use crate::chat::refusal;
use crate::server::{json, status};
use crate::upstream::{ModelUpstream, Upstream, view_id};
use crate::{Body, IMAGE_VERSION, clock};

/// How often the heartbeat is logged.
pub const HEARTBEAT: Duration = Duration::from_secs(60);

/// Every group of every provider, as `/v1/state` shows them: each with the models it serves and
/// their own capacity (ADR 0028), its capacity and in-flight their totals.
pub fn groups(app: &App, now_ms: u64) -> Vec<GroupRow> {
    let mut rows = Vec::new();
    for up in &app.upstreams {
        let mut provider: Vec<(GroupRow, u8)> = Vec::new();
        for mu in &up.models {
            for view in serving(up, mu, now_ms) {
                add(&mut provider, up.entry.provider, mu.model(), &view);
            }
        }
        for (mut row, members) in provider {
            // The pools' locks are let go before the balances' is taken (one lock at a time).
            let runway = up.balances().group_runway(members, now_ms);
            row.runway_secs = runway.map(|(secs, _)| secs);
            row.runway_at_ms = runway.map(|(_, read_at)| read_at);
            rows.push(row);
        }
    }
    rows
}

/// The groups of `mu`'s pool with at least one key the model was not left out for.
fn serving(up: &Upstream, mu: &ModelUpstream, now_ms: u64) -> Vec<GroupView> {
    let left_out = mu.left_out();
    let pool = mu.pool();
    let mut members = [0u8; KEYS_MAX];
    for index in 0..up.keys.len() {
        let Some(id) = KeyId::new(u8::try_from(index).unwrap_or(u8::MAX)) else { continue };
        let first = pool.group_view(id, now_ms).map(|v| usize::from(v.first.get()));
        if let Some(mask) = first.and_then(|first| members.get_mut(first)) {
            *mask |= 1u8.checked_shl(u32::from(id.get())).unwrap_or(0);
        }
    }
    let serves =
        |v: &GroupView| members.get(usize::from(v.first.get())).is_some_and(|m| m & !left_out != 0);
    pool.groups(now_ms).into_iter().filter(serves).collect()
}

/// Adds one model's group to the provider's rows: a new row, or the model in the row of the same
/// id (the pools of two models may group the keys apart).
fn add(rows: &mut Vec<(GroupRow, u8)>, provider: Provider, model: Model, view: &GroupView) {
    let id = view_id(provider, view);
    let served = ModelRow {
        model,
        capacity: view.capacity,
        in_flight: view.in_flight,
        closed_until_ms: view.closed_until_ms,
    };
    let Some((row, members)) = rows.iter_mut().find(|(row, _)| row.id == id) else {
        let row = GroupRow {
            id,
            provider,
            keys: view.keys,
            keys_dead: view.keys_dead,
            capacity: view.capacity,
            in_flight: view.in_flight,
            closed_until_ms: view.closed_until_ms,
            runway_secs: None,
            runway_at_ms: None,
            models: vec![served],
        };
        rows.push((row, view.members));
        return;
    };
    if view.keys > row.keys {
        (row.keys, row.keys_dead) = (view.keys, view.keys_dead);
    }
    row.capacity = row.capacity.saturating_add(view.capacity);
    row.in_flight = row.in_flight.saturating_add(view.in_flight);
    // Closed only while every model's group is.
    row.closed_until_ms = match (row.closed_until_ms, view.closed_until_ms) {
        (0, _) | (_, 0) => 0,
        (a, b) => a.min(b),
    };
    *members |= view.members;
    row.models.push(served);
    debug_assert!(row.keys_dead <= row.keys);
}

/// `GET /v1/state`: who this proxy is and what each group can carry now. Also the heartbeat.
pub fn state(app: &App) -> Response<Body> {
    let state = State {
        boot_id: app.boot_id,
        image_version: IMAGE_VERSION.to_owned(),
        hotkey: Some(app.hotkey),
        revocation_version: app.acceptor.revocation_version(),
        groups: groups(app, clock::now_ms()),
        // This build reads snapshots with reference cards (ADR 0027): control waits for it.
        reads_reference: true,
        // This build reads the four-model snapshot and serves the model a rate names (ADR 0028).
        reads_multimodel: true,
    };
    match state.to_body() {
        Ok(body) => json(StatusCode::OK, body),
        Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// `POST /v1/completions`: a page of this router's remembered attempts, for a query signed by a
/// router key under the chain this connection presented, naming this proxy and not expired.
pub fn completions(
    app: &App,
    chain: Option<Presented>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response<Body> {
    let Ok(query) = <[u8; QUERY_LEN]>::try_from(body.as_ref()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some(signature) = header::<64>(headers, SIGNATURE_HEADER) else {
        return refusal(refused(sn46_hop::accept::Refusal::Signature));
    };
    let Some((issuer, instance)) = chain else {
        return refusal(refused(sn46_hop::accept::Refusal::Delegation(
            sn46_types::trust::DelegationError::Signature,
        )));
    };
    let asked = match app.acceptor.authorize_query(
        &query,
        &signature,
        (&issuer, &instance),
        clock::now_secs(),
    ) {
        Ok(asked) => asked,
        Err(reason) => return refusal(refused(reason)),
    };
    let page = app.recall().page(asked.router, asked.since_ms, asked.after, clock::now_ms());
    match page.to_body() {
        Ok(body) => json(StatusCode::OK, body),
        Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Logs the heartbeat every [`HEARTBEAT`] until the process ends.
pub async fn heartbeat(app: Arc<App>) {
    let started = std::time::Instant::now();
    let mut tick = tokio::time::interval(HEARTBEAT);
    loop {
        tick.tick().await;
        let in_flight = groups(&app, clock::now_ms())
            .iter()
            .map(|g| g.in_flight)
            .fold(0u32, u32::saturating_add);
        app.log(&ProxyEvent::ProxyHeartbeat {
            in_flight,
            served: app.counters.served.load(Ordering::Relaxed),
            refused: app.counters.refused.load(Ordering::Relaxed),
            provider_errors: app.counters.provider_errors.load(Ordering::Relaxed),
            replay_cache: u32::try_from(app.acceptor.live()).unwrap_or(u32::MAX),
            uptime_secs: started.elapsed().as_secs(),
        });
    }
}
