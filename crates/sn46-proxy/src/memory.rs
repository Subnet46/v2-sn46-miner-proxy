//! `GET /v1/state` and `POST /v1/completions` (P0 §3), and the minute heartbeat.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use hyper::{HeaderMap, Response, StatusCode};
use sn46_hop::format::{GroupRow, QUERY_LEN, State};
use sn46_hop::http::SIGNATURE_HEADER;
use sn46_log::events::ProxyEvent;

use crate::admit::{Presented, header, refused};
use crate::app::App;
use crate::chat::refusal;
use crate::server::{json, status};
use crate::upstream::view_id;
use crate::{Body, IMAGE_VERSION, clock};

/// How often the heartbeat is logged.
pub const HEARTBEAT: Duration = Duration::from_secs(60);

/// Every group of every provider, as `/v1/state` shows them.
pub fn groups(app: &App, now_ms: u64) -> Vec<GroupRow> {
    let mut rows = Vec::new();
    for up in &app.upstreams {
        let Some(launch) = up.model(sn46_types::ids::Model::DeepSeekV41Flash) else { continue };
        // The pool's lock ends here, before the balances' is taken (one lock at a time).
        let views = launch.pool().groups(now_ms);
        for view in views {
            let runway = up.balances().group_runway(view.members, now_ms);
            rows.push(GroupRow {
                id: view_id(up.entry.provider, &view),
                provider: up.entry.provider,
                keys: view.keys,
                keys_dead: view.keys_dead,
                capacity: view.capacity,
                in_flight: view.in_flight,
                closed_until_ms: view.closed_until_ms,
                runway_secs: runway.map(|(secs, _)| secs),
                runway_at_ms: runway.map(|(_, read_at)| read_at),
                models: Vec::new(),
            });
        }
    }
    rows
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
        reads_multimodel: false,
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
